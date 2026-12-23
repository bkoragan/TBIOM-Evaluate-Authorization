"""Per-subject FNMR and budget exhaustion from real comparison scores.

Input: a CSV of comparison scores from a public benchmark and an open extractor
(e.g., ArcFace/InsightFace embeddings on IJB-C or LFW-derived pairs):

    subject_a,subject_b,score[,group]

Rows with subject_a == subject_b are genuine pairs; others are impostor pairs.
`group` (optional) is a demographic label of subject_a.

Steps
1. Threshold t at the target FMR (default 1e-4) from the impostor distribution.
2. Per-subject FNMR f_i = fraction of that subject's genuine scores below t.
3. Per-subject exhaustion Pr[Bin(B, 1 - f_i) < R] (independent-attempt model with
   the measured f_i), plus a within-subject clustered estimate that resamples a
   subject's own genuine scores.
4. Report by group; optionally write a CSV for the paper figure.

Usage:
    python3 analysis/per_subject_fnmr.py scores.csv --fmr 1e-4 --B 15 --R 5 --out exhaust.csv
No result in the paper may be reported until this script is run on real data.
"""
import argparse
import csv
import random
import sys
from collections import defaultdict

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from budget import exhaust  # noqa: E402


def load(path):
    gen, imp = defaultdict(list), []
    groups = {}
    with open(path) as fh:
        for r in csv.DictReader(fh):
            s = float(r["score"])
            if r["subject_a"] == r["subject_b"]:
                gen[r["subject_a"]].append(s)
                if r.get("group"):
                    groups[r["subject_a"]] = r["group"]
            else:
                imp.append(s)
    return gen, imp, groups


def threshold_at_fmr(imp, fmr):
    imp = sorted(imp, reverse=True)
    if len(imp) < 1 / fmr:
        print(f"warning: {len(imp)} impostor scores cannot resolve FMR={fmr:g}",
              file=sys.stderr)
    k = max(int(fmr * len(imp)), 1)
    return imp[k - 1]


def clustered_exhaust(scores, t, B, R, trials=20000, rng=random.Random(0)):
    """Resample the subject's own genuine scores: captures within-person clustering."""
    fails = 0
    for _ in range(trials):
        ok = sum(rng.choice(scores) >= t for _ in range(B))
        fails += ok < R
    return fails / trials


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scores")
    ap.add_argument("--fmr", type=float, default=1e-4)
    ap.add_argument("--B", type=int, default=15)
    ap.add_argument("--R", type=int, default=5)
    ap.add_argument("--out")
    a = ap.parse_args()

    gen, imp, groups = load(a.scores)
    t = threshold_at_fmr(imp, a.fmr)
    rows = []
    for subj, sc in gen.items():
        f = sum(s < t for s in sc) / len(sc)
        rows.append({"subject": subj, "group": groups.get(subj, "all"), "n_genuine": len(sc),
                     "fnmr": f, "exhaust_iid": exhaust(a.B, f, a.R),
                     "exhaust_clustered": clustered_exhaust(sc, t, a.B, a.R)})

    print(f"threshold={t:.4f} at FMR={a.fmr:g}; subjects={len(rows)}; B={a.B}, R={a.R}")
    by = defaultdict(list)
    for r in rows:
        by[r["group"]].append(r)
    for g, rs in sorted(by.items()):
        ex = sorted(r["exhaust_clustered"] for r in rs)
        print(f"{g:>12}: n={len(rs)} meanFNMR={sum(r['fnmr'] for r in rs)/len(rs):.4f} "
              f"exhaust mean={sum(ex)/len(ex):.2e} p95={ex[int(.95*(len(ex)-1))]:.2e} max={ex[-1]:.2e}")
    if a.out:
        with open(a.out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)


if __name__ == "__main__":
    main()

