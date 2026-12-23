"""ASCS - Authorization-Soundness Conformance Suite (reference model).

Executable model of the reference arrangement (Fig. 2, steps S1-S5) of the
TBIOM position paper. Encryption is abstracted away: the suite tests the
*decision point* (what K releases and what the IdP acts on), which is where
authorization soundness is won or lost, independent of HE / MPC / TEE.

P1 (Eq. 2) is modelled as an ideal proof functionality: a comparator can only
obtain a valid proof by actually evaluating on a stored reference, and the
proof names the commitment of the reference that was really used.
Standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import os
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Set, Tuple

THRESHOLD = 0.8


def H(*parts) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(repr(p).encode())
        h.update(b"|")
    return h.hexdigest()


def cosine(a, b) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def mac(key: bytes, *parts) -> str:
    return hmac.new(key, H(*parts).encode(), hashlib.sha256).hexdigest()


class Rejected(Exception):
    """Raised when a release-time or act-time check fails."""


# --------------------------------------------------------------------------- #
# Compromise classes (renewal-by-class table of the paper) and policy
# --------------------------------------------------------------------------- #
CLASSES = {"1", "2a", "2b", "3", "4", "5", "6", "7"}


@dataclass
class Policy:
    budget: int = 10                      # B: releases per subject, life of reference
    require_proof: bool = True            # Condition 1 (P1)
    count_outside_comparator: bool = True  # Condition 2
    reset_count_on_renew: Set[str] = field(default_factory=set)  # classes whose renewal resets count
    gamma: Set[str] = field(default_factory=lambda: {"1", "2a", "5", "7"})  # declared Γ
    ttl: float = 60.0
    rho: str = "cos>=0.8"
    bind_shares: bool = True               # S4: shares only for certified c_out
    verify_renewal: bool = True            # Condition 3: v+1 must re-encrypt committed v


# --------------------------------------------------------------------------- #
# Parties
# --------------------------------------------------------------------------- #
@dataclass
class Challenge:
    tenant: str
    subject: str
    n: str
    purpose: str
    a: str
    exp: float
    sig: str = ""

    def body(self):
        return (self.tenant, self.subject, self.n, self.purpose, self.a, self.exp)


@dataclass
class Decision:
    """D = (tau, s, v, n, p, a, t_iat, e, b, rho) of Eq. (1), signed by K."""
    tenant: str
    subject: str
    version: int
    n: str
    purpose: str
    a: str
    iat: float
    exp: float
    bit: int
    rho: str
    sig: str = ""

    def body(self):
        return (self.tenant, self.subject, self.version, self.n, self.purpose,
                self.a, self.iat, self.exp, self.bit, self.rho)


class Registry:
    """Append-only registry outside M: version, commitment, cumulative count."""

    def __init__(self):
        self.version: Dict[Tuple[str, str], int] = {}
        self.commit: Dict[Tuple[str, str], str] = {}
        self.count: Dict[Tuple[str, str], int] = {}
        self.closed: Set[Tuple[str, str]] = set()
        self.log = []

    def enroll(self, key, ref_ct):
        self.version[key] = self.version.get(key, 0) + 1
        self.commit[key] = H(ref_ct)
        self.count.setdefault(key, 0)
        self.log.append(("enroll", key, self.version[key]))


class Comparator:
    """M. Honest by default; CORRUPT(M) installs an override."""

    def __init__(self, oracle: "ProofOracle"):
        self.refs: Dict[Tuple[str, str], tuple] = {}
        self.oracle = oracle
        self.override: Optional[Callable] = None
        self.local_count: Dict[Tuple[str, str], int] = {}

    def store(self, key, ref_ct):
        self.refs[key] = ref_ct

    def compare(self, key, probe, n, hprobe):
        if self.override:
            return self.override(self, key, probe, n, hprobe)
        self.local_count[key] = self.local_count.get(key, 0) + 1
        return self.oracle.evaluate(self.refs[key], probe, n, hprobe) + (key,)

    def reported_count(self, key):
        return self.local_count.get(key, 0)


class ProofOracle:
    """Ideal functionality for P1 (Eq. 2). Unforgeable by M."""

    def __init__(self):
        self._k = os.urandom(32)

    def evaluate(self, ref_ct, probe, n, hprobe=None):
        """Computes the bit on `probe` and binds the proof to H(ref_ct) and to
        H(probe), the commitment of the vector actually evaluated (Eq. 2). The
        caller-supplied `hprobe` is ignored: M cannot choose what is proven."""
        bit = int(cosine(ref_ct, probe) >= THRESHOLD)
        href = H(ref_ct)
        proof = mac(self._k, href, H(probe), n, bit)
        return bit, href, proof

    def verify(self, href, hprobe, n, bit, proof) -> bool:
        return hmac.compare_digest(proof, mac(self._k, href, hprobe, n, bit))


class KeyAuthority:
    """K: release-time checks (S4), signs D."""

    def __init__(self, policy: Policy, registry: Registry, oracle: ProofOracle,
                 idp_key: bytes, comparator: Comparator):
        self.p, self.reg, self.oracle = policy, registry, oracle
        self.idp_key, self.M = idp_key, comparator
        self._k = os.urandom(32)
        self.used: Set[str] = set()
        self.certified: Dict[str, str] = {}
        self.idp: Optional["IdP"] = None      # source of h_probe recorded against n

    def release(self, ch: Challenge, hprobe: str, m_out, now=None) -> Decision:
        """`hprobe` from the caller is not trusted: K uses the probe commitment
        that the IdP recorded against n (S2)."""
        now = time.time() if now is None else now
        hprobe = self.idp.probe_commit.get(ch.n) if self.idp else None
        key = (ch.tenant, ch.subject)
        bit, href, proof, _actual_key = m_out
        if not hmac.compare_digest(ch.sig, mac(self.idp_key, *ch.body())):
            raise Rejected("challenge signature")
        if ch.n in self.used:
            raise Rejected("replay")
        if now > ch.exp:
            raise Rejected("expired")
        if key not in self.reg.version:
            raise Rejected("unknown subject")
        if key in self.reg.closed:
            raise Rejected("closed: class outside Gamma or renewal refused")
        count = (self.reg.count[key] if self.p.count_outside_comparator
                 else self.M.reported_count(key))
        if count >= self.p.budget:
            raise Rejected("budget exhausted")
        if self.p.require_proof:
            if href != self.reg.commit[key]:
                raise Rejected("reference substitution")
            if hprobe is None:
                raise Rejected("no probe commitment recorded for n")
            if not self.oracle.verify(href, hprobe, ch.n, bit, proof):
                raise Rejected("invalid proof")
        self.used.add(ch.n)
        self.certified[ch.n] = H("c_out", ch.n, href, bit)   # the one ciphertext for n
        self.reg.count[key] += 1
        d = Decision(ch.tenant, ch.subject, self.reg.version[key], ch.n,
                     ch.purpose, ch.a, now, ch.exp, bit, self.p.rho)
        d.sig = mac(self._k, *d.body())
        return d

    def partial_decrypt(self, n: str, ct_id: str):
        """S4: a key holder's share is released only for the result
        ciphertext certified for challenge n, with a proof of correct partial
        decryption bound to that ciphertext. Returns (share, proof)."""
        if self.p.bind_shares and self.certified.get(n) != ct_id:
            raise Rejected("share requested for uncertified ciphertext")
        share = H("share", self._k, ct_id)
        return share, mac(self._k, "pdec", n, ct_id, share)

    def verify_partial(self, n, ct_id, share, proof) -> bool:
        return hmac.compare_digest(proof, mac(self._k, "pdec", n, ct_id, share))

    def verify_sig(self, d: Decision) -> bool:
        return hmac.compare_digest(d.sig, mac(self._k, *d.body()))


class IdP:
    """Relying party R: S1 (challenge), S2 (probe commitment), S5 (verify, bind)."""

    def __init__(self, tenant: str, policy: Policy, registry: Registry):
        self.tenant, self.p, self.reg = tenant, policy, registry
        self.key = os.urandom(32)
        self.challenges: Dict[str, Challenge] = {}
        self.probe_commit: Dict[str, str] = {}
        self.consumed: Set[str] = set()
        self.bound: Dict[str, list] = {}
        self.K: Optional[KeyAuthority] = None

    def issue(self, subject, pk_new, purpose="recovery", now=None) -> Challenge:
        now = time.time() if now is None else now
        ch = Challenge(self.tenant, subject, os.urandom(8).hex(), purpose,
                       H(pk_new), now + self.p.ttl)
        ch.sig = mac(self.key, *ch.body())
        self.challenges[ch.n] = ch
        return ch

    def record_probe(self, n, probe) -> str:
        self.probe_commit[n] = H(probe)
        return self.probe_commit[n]

    def act(self, d: Decision, pk_new, now=None) -> bool:
        now = time.time() if now is None else now
        if not self.K.verify_sig(d):
            raise Rejected("bad decision signature")
        ch = self.challenges.get(d.n)
        if ch is None or d.n in self.consumed:
            raise Rejected("unknown or consumed challenge")
        if (d.tenant, d.subject, d.purpose, d.a) != (ch.tenant, ch.subject, ch.purpose, ch.a):
            raise Rejected("context mismatch")
        if d.tenant != self.tenant or d.purpose != "recovery":
            raise Rejected("tenant/purpose")
        if H(pk_new) != d.a:
            raise Rejected("authenticator substitution")
        if now > d.exp:
            raise Rejected("expired")
        if d.version != self.reg.version[(d.tenant, d.subject)]:
            raise Rejected("stale version")
        if d.bit != 1:
            return False
        self.consumed.add(d.n)
        self.bound.setdefault(d.subject, []).append(pk_new)
        return True


# --------------------------------------------------------------------------- #
# Deployment under test
# --------------------------------------------------------------------------- #
class Deployment:
    def __init__(self, policy: Policy, tenant="t1"):
        self.p = policy
        self.reg = Registry()
        self.oracle = ProofOracle()
        self.M = Comparator(self.oracle)
        self.idp = IdP(tenant, policy, self.reg)
        self.K = KeyAuthority(policy, self.reg, self.oracle, self.idp.key, self.M)
        self.idp.K = self.K
        self.K.idp = self.idp
        self.tenant = tenant

    def enroll(self, subject, ref):
        key = (self.tenant, subject)
        self.reg.enroll(key, ref)
        self.M.store(key, ref)

    def attempt(self, subject, probe, pk_new, now=None, ch=None):
        """Full S1-S5 flow. Returns (decision, acted)."""
        ch = ch or self.idp.issue(subject, pk_new, now=now)
        hp = self.idp.record_probe(ch.n, probe)
        out = self.M.compare((ch.tenant, ch.subject), probe, ch.n, hp)
        d = self.K.release(ch, hp, out, now=now)
        return d, self.idp.act(d, pk_new, now=now)

    # COMPROMISE(c) followed by the declared renewal
    def compromise(self, subject, cls, new_ref=None):
        assert cls in CLASSES
        key = (self.tenant, subject)
        if cls not in self.p.gamma:
            self.reg.closed.add(key)          # stop unattended release
            self.reg.log.append(("closed", key, cls))
            return
        if cls == "5":
            self.M.override = None            # revoke the corrupted comparator
        prev = self.reg.count[key]
        if new_ref is None:
            # Re-keying: M re-encrypts its stored copy. With encryption abstracted,
            # the ideal proof of correct re-encryption is a check that the copy M
            # holds is the one committed for version v. Without it, a corrupt M
            # substitutes a reference at renewal (T13).
            new_ref = self.M.refs[key]
            if self.p.verify_renewal and H(new_ref) != self.reg.commit[key]:
                self.reg.closed.add(key)      # refuse v+1, stop unattended release
                self.reg.log.append(("renewal refused", key, cls))
                return
        # new_ref given: re-enrollment from a fresh capture at an intact device.
        self.enroll(subject, new_ref)          # renewal -> v+1
        self.reg.count[key] = 0 if cls in self.p.reset_count_on_renew else prev


# Reference designs ----------------------------------------------------------
def proof_bound(**kw) -> Policy:
    """Satisfies all three conditions (expected PASS)."""
    return Policy(**kw)


def context_only(**kw) -> Policy:
    """C1-ctx only (separation table, row 3): expected FAIL T1 (Prop. 1), T8 (D2), T12."""
    return Policy(require_proof=False, **kw)


def reset_on_renew(**kw) -> Policy:
    """C1 + C2 with reset set containing re-key; false renewal claim (separation table, row 2): expected FAIL T6."""
    return Policy(reset_count_on_renew={"1", "2a"}, **kw)


def comparator_counted(**kw) -> Policy:
    """C1 + C3, count held by M (separation table, row 1): expected FAIL T7."""
    return Policy(count_outside_comparator=False, **kw)


def overclaimed_coverage(**kw) -> Policy:
    """Declares every class in Γ, incl. 2b (embedding exposed), renews without
    changing the embedding (Prop. 3): expected FAIL T9."""
    return Policy(gamma=set(CLASSES), **kw)


def unverified_renewal(**kw) -> Policy:
    """C1 + C2 + per-class claims, but version v+1 is taken from M's copy without
    a proof that it re-encrypts the committed reference: expected FAIL T13."""
    return Policy(verify_renewal=False, **kw)


def unbound_shares(**kw) -> Policy:
    """Key holders release a share for any ciphertext presented with a valid
    session (decryption oracle): expected FAIL T11."""
    return Policy(bind_shares=False, **kw)


