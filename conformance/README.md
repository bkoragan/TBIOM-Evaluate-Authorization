# ASCS: Authorization-Soundness Conformance Suite

Executable companion to Sec. V of the paper. Tests the **decision point** (release
authority K and relying party R) of a delegated biometric comparison, independent of
the protection mechanism (HE / MPC / TEE). Standard library only, Python ≥ 3.9.

```
python3 -m unittest discover -s conformance -v   # asserts the expected matrix
python3 conformance/test_ascs.py --matrix        # prints PASS/FAIL per design
```

## Tests

| ID | Condition | Attack | Paper |
|---|---|---|---|
| T1 | Binding | Corrupt M compares attacker's probe with attacker's own reference, reports victim context | Prop. 1 |
| T2 | Binding | Replay of a consumed decision | Prop. 1b |
| T3 | Binding | Decision for authenticator *a* spent on another key | Eq. (1), *a* |
| T4 | Binding | Decision used after expiry *e* | Eq. (1), *e* |
| T5 | Binding/Renewal | Decision on version *v* used after renewal to *v+1* | D4 |
| T6 | Counting/Renewal | Count reset at re-keying → (r+1)B probes | Prop. 2, D1 |
| T7 | Counting | Corrupt M under-reports its own count | Cond. 2 |
| T8 | Counting/Binding | Victim's reference probed in sessions charged to attacker's account | D2 |
| T9 | Renewal | Exposed embedding (class 2b) replayed after a renewal that kept it | Prop. 3 |
| T10 | Binding | Purpose/context tampered in D | Eq. (1), τ, pur |
| T11 | Binding (release) | Valid session used to obtain decryption shares of a ciphertext other than the certified c_out | S4, P1 |
| T12 | Binding (probe) | Attacker presents their own face; corrupt M evaluates the victim's reference on a vector of its choosing | Eq. (2), h_probe |
| T13 | Renewal (integrity) | Corrupt M swaps the stored reference; a class-1 compromise (inside Γ) triggers re-keying from M's copy; the attacker's face is then accepted | Cond. 3 |

## Reference designs and expected results

| Design | Fails | Role |
|---|---|---|
| `proof_bound` | none | All three conditions |
| `context_only` | T1, T8, T12 | Counting + renewal, no proof-bound decision (separation table) |
| `reset_on_renew` | T6 | Binding + counting, reset set contains re-key, false renewal claim (separation table) |
| `comparator_counted` | T7 | Binding + renewal, count held by M (separation table) |
| `overclaimed_coverage` | T9 | Declares class 2b inside Γ (Prop. 3) |
| `unbound_shares` | T11 | Key holders decrypt any ciphertext presented in a valid session |
| `unverified_renewal` | T13 | Records version v+1 from M's copy without a proof that it re-encrypts the committed reference |

T5 passes for every reference design: D4 is near-definitional (the paper says so).

## Testing a real deployment

Implement an adapter with the same surface as `ascs.Deployment`:
`enroll`, `attempt(subject, probe, pk_new, now=None, ch=None)`, `compromise(subject, cls)`,
plus access to `idp.issue/record_probe/act`, `K.release`, and a hook to install a
corrupt comparator (`M.override`). Only the comparator hook needs to be test-only; no
cooperation from the production comparator is required, since the lab substitutes it.

## Limits

- P1 (Eq. 2) is modelled as an **ideal proof functionality** (`ProofOracle`). The suite
  tests *where* checks sit, not the cryptography that discharges P1.
- Encryption is abstracted; biometrics are toy vectors with a cosine threshold.
- Probe commitments are hashes of the plaintext probe vector, where Eq. (2) commits to
  the probe ciphertext c'; with encryption abstracted the two play the same role.
- The count at K covers released decisions only; attempts that K rejects (for example
  a failed proof) are not charged.
- Classes 5–7 are capabilities, not secrets. Class 5 is modelled as `Corrupt(M)` and
  its renewal revokes the override; class 6 is not modelled beyond the probe model;
  class 7 (registry write access) is not modelled, so the claim for it is untested.
- With encryption abstracted, a corrupt M already holds reference vectors, so the
  combination of `Corrupt(M)` with a leak of the HE key (which the paper treats as
  class 2b) cannot be tested here. Undetected compromise is not modelled.
- Not tested: capture integrity (Precondition 0), K–M collusion, relay, proofing errors.

