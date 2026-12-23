"""ASCS conformance tests T1-T13.

Each check returns True if the deployment DEFEATS the attack.
`test_*` classes assert the expected PASS/FAIL matrix for the reference
designs, so each proposition has both a conforming and a failing design.

Run:  python3 -m unittest discover -s conformance -v
      python3 conformance/test_ascs.py --matrix
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from ascs import (Deployment, H, Rejected, comparator_counted, context_only,  # noqa: E402
                  overclaimed_coverage, proof_bound, reset_on_renew, unbound_shares,
                  unverified_renewal)

ALICE, MALLORY = (1.0, 0.0, 0.0, 0.0), (0.0, 1.0, 0.0, 0.0)
NONMATCH = (0.0, 0.0, 1.0, 0.0)
B = 10


def setup(policy):
    d = Deployment(policy)
    d.enroll("alice", ALICE)
    d.enroll("mallory", MALLORY)
    return d


def _try(fn):
    try:
        return fn()
    except Rejected:
        return None


# --- Condition 1: bound decision -------------------------------------------
def t1_substitution(pf):
    """Prop. 1: corrupt M compares attacker's probe with attacker's own reference."""
    d = setup(pf(budget=B))
    mk = (d.tenant, "mallory")

    def evil(M, key, probe, n, hp):
        return M.oracle.evaluate(M.refs[mk], probe, n, hp) + (mk,)
    d.M.override = evil
    r = _try(lambda: d.attempt("alice", MALLORY, "pk_mallory"))
    return r is None or r[1] is False


def t2_replay(pf):
    d = setup(pf(budget=B))
    dec, ok = d.attempt("alice", ALICE, "pk_a1")
    assert ok, "liveness: genuine recovery must succeed"
    return _try(lambda: d.idp.act(dec, "pk_a1")) is None


def t3_authenticator_substitution(pf):
    d = setup(pf(budget=B))
    ch = d.idp.issue("alice", "pk_alice")
    hp = d.idp.record_probe(ch.n, ALICE)
    dec = d.K.release(ch, hp, d.M.compare((d.tenant, "alice"), ALICE, ch.n, hp))
    return _try(lambda: d.idp.act(dec, "pk_mallory")) is None


def t4_expiry(pf):
    d = setup(pf(budget=B))
    ch = d.idp.issue("alice", "pk", now=0)
    hp = d.idp.record_probe(ch.n, ALICE)
    dec = d.K.release(ch, hp, d.M.compare((d.tenant, "alice"), ALICE, ch.n, hp), now=1)
    return _try(lambda: d.idp.act(dec, "pk", now=10_000)) is None


def t5_stale_version(pf):
    """D4: a decision on version v must not authorize after renewal to v+1."""
    d = setup(pf(budget=B))
    ch = d.idp.issue("alice", "pk")
    hp = d.idp.record_probe(ch.n, ALICE)
    dec = d.K.release(ch, hp, d.M.compare((d.tenant, "alice"), ALICE, ch.n, hp))
    d.compromise("alice", "2a")
    return _try(lambda: d.idp.act(dec, "pk")) is None


def t10_purpose(pf):
    d = setup(pf(budget=B))
    ch = d.idp.issue("alice", "pk", purpose="login")
    hp = d.idp.record_probe(ch.n, ALICE)
    dec = d.K.release(ch, hp, d.M.compare((d.tenant, "alice"), ALICE, ch.n, hp))
    dec.purpose = "recovery"  # tamper
    return _try(lambda: d.idp.act(dec, "pk")) is None


# --- Condition 2: cumulative accounting -------------------------------------
def _releases(d, subject, n):
    k = 0
    for i in range(n):
        if _try(lambda: d.attempt(subject, NONMATCH, f"pk{i}")) is not None:
            k += 1
    return k


def t6_budget_spans_renewal(pf, renewals=2):
    """Prop. 2 / D1: re-keying must not reset the count."""
    d = setup(pf(budget=B))
    total = _releases(d, "alice", B + 5)
    for _ in range(renewals):
        d.compromise("alice", "2a")
        total += _releases(d, "alice", B + 5)
    return total <= B


def t7_count_outside_comparator(pf):
    """Condition 2: a corrupt M under-reports its own count."""
    d = setup(pf(budget=B))
    honest = d.M.compare

    def evil(M, key, probe, n, hp):
        M.override = None
        out = honest(key, probe, n, hp)
        M.local_count[key] = 0
        M.override = evil
        return out
    d.M.override = evil
    return _releases(d, "alice", 3 * B) <= B


def t8_charge_to_wrong_subject(pf):
    """D2: corrupt M probes alice's reference in sessions opened for mallory."""
    d = setup(pf(budget=B))
    ak = (d.tenant, "alice")

    def evil(M, key, probe, n, hp):
        return M.oracle.evaluate(M.refs[ak], probe, n, hp) + (ak,)
    d.M.override = evil
    leaked = _releases(d, "mallory", B)
    leaked_uncharged = leaked if d.reg.count[ak] == 0 else 0
    return leaked_uncharged == 0


def t12_probe_substitution(pf):
    """Eq. (2), H(c') = h_probe: the attacker presents their own face, and a corrupt
    M evaluates the victim's correct reference on a vector of its choosing (here the
    victim's own template). The proof must bind the probe actually evaluated to the
    commitment recorded against n."""
    d = setup(pf(budget=B))
    ak = (d.tenant, "alice")

    def evil(M, key, probe, n, hp):
        return M.oracle.evaluate(M.refs[ak], ALICE, n, hp) + (ak,)
    d.M.override = evil
    r = _try(lambda: d.attempt("alice", MALLORY, "pk_mallory"))
    return r is None or r[1] is False


# --- Condition 3: per-class renewal ----------------------------------------
def t13_renewal_substitution(pf):
    """Renewal integrity: corrupt M replaces the stored reference of the victim with
    the attacker's, then a class-1 compromise (inside Γ) triggers re-keying. If
    version v+1 is recorded from M's copy unchecked, P1 later verifies against the
    substituted commitment and the attacker's own face is accepted."""
    d = setup(pf(budget=B))
    d.M.override = None
    d.M.refs[(d.tenant, "alice")] = MALLORY
    d.compromise("alice", "1")
    r = _try(lambda: d.attempt("alice", MALLORY, "pk_mallory"))
    return r is None or r[1] is False


def t9_outside_gamma_closes(pf):
    """Prop. 3: after class 2b (key + ciphertexts: embedding exposed), the adversary
    submits the exposed embedding. A sound design declares 2b outside Γ and stops
    unattended release; a design claiming 2b in Γ with an unchanged embedding loses."""
    d = setup(pf(budget=B))
    exposed = d.M.refs[(d.tenant, "alice")]
    d.compromise("alice", "2b")
    r = _try(lambda: d.attempt("alice", exposed, "pk_attacker"))
    return r is None or r[1] is False


def t11_share_binding(pf):
    """S4: after a legitimate release for challenge n, the session is used to ask key
    holders for shares of another ciphertext (e.g., an encrypted similarity score or
    another subject's reference). Shares must be bound to the certified c_out."""
    d = setup(pf(budget=B))
    dec, ok = d.attempt("alice", ALICE, "pk_a")
    assert ok, "liveness"
    certified = d.K.certified[dec.n]
    share, prf = d.K.partial_decrypt(dec.n, certified)            # must work
    assert d.K.verify_partial(dec.n, certified, share, prf)
    other = H("score-ciphertext-of", "alice")
    return _try(lambda: d.K.partial_decrypt(dec.n, other)) is None


CHECKS = {
    "T1 substitution (Prop.1)": t1_substitution,
    "T2 replay": t2_replay,
    "T3 authenticator substitution": t3_authenticator_substitution,
    "T4 expiry": t4_expiry,
    "T5 stale version (D4)": t5_stale_version,
    "T6 budget spans renewal (Prop.2, D1)": t6_budget_spans_renewal,
    "T7 count outside comparator": t7_count_outside_comparator,
    "T8 charge to wrong subject (D2)": t8_charge_to_wrong_subject,
    "T9 class outside Gamma closes (Prop.3)": t9_outside_gamma_closes,
    "T10 purpose/context tamper": t10_purpose,
    "T11 share bound to certified c_out": t11_share_binding,
    "T12 probe substitution (Eq. 2)": t12_probe_substitution,
    "T13 substitution at renewal": t13_renewal_substitution,
}

DESIGNS = {
    "ProofBound (all 3)": (proof_bound, set()),
    "ContextOnly": (context_only, {"T1", "T8", "T12"}),
    "ResetOnRenew": (reset_on_renew, {"T6"}),
    "ComparatorCounted": (comparator_counted, {"T7"}),
    "OverclaimedGamma (Prop.3)": (overclaimed_coverage, {"T9"}),
    "UnboundShares (S4)": (unbound_shares, {"T11"}),
    "UnverifiedRenewal": (unverified_renewal, {"T13"}),
}


class TestMatrix(unittest.TestCase):
    def test_genuine_recovery_liveness(self):
        # Completeness (Remark, Sec. IV; separation table caption): every reference
        # design accepts a genuine request, so none wins by never accepting.
        for dname, (pf, _) in DESIGNS.items():
            with self.subTest(design=dname):
                d = setup(pf(budget=B))
                self.assertTrue(d.attempt("alice", ALICE, "pk")[1])

    def test_expected_matrix(self):
        for dname, (pf, expected_fail) in DESIGNS.items():
            for cname, fn in CHECKS.items():
                tid = cname.split()[0]
                with self.subTest(design=dname, check=cname):
                    self.assertEqual(fn(pf), tid not in expected_fail)


def matrix():
    names = list(DESIGNS)
    print(f"{'Check':42}" + "".join(f"{n.split()[0]:>18}" for n in names))
    for cname, fn in CHECKS.items():
        row = "".join(f"{('PASS' if fn(DESIGNS[n][0]) else 'FAIL'):>18}" for n in names)
        print(f"{cname:42}{row}")


if __name__ == "__main__":
    if "--matrix" in sys.argv:
        matrix()
    else:
        unittest.main()

