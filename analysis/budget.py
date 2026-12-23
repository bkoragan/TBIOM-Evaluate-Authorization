"""Reproduce every numeric claim.

python3 analysis/budget.py
Per-subject error rates from comparison scores: see per_subject_fnmr.py.
"""
from math import comb


def recon_queries(fmr, d=512, P=20):          # Rahimi et al., IJCB 2025
    return 1 / fmr + P * (d + 1)


def success(p, B):
    return 1 - (1 - p) ** B


def max_pstar(eps, B):                        # largest p* with 1-(1-p*)^B <= eps
    return 1 - (1 - eps) ** (1 / B)


def exhaust(B, f, R):                         # Pr[Bin(B, 1-f) < m], m recoveries (R here)
    q = 1 - f
    return sum(comb(B, k) * q**k * f**(B - k) for k in range(R))


def min_budget(f, R=5, target=1e-4):
    B = R
    while exhaust(B, f, R) >= target:
        B += 1
    return B


def report():
    print("Reconstruction cost, Rahimi et al. IJCB 2025 (P=20, d=512):")
    for fmr in (1e-2, 1e-3, 1e-4):
        print(f"  FMR={fmr:g}: {recon_queries(fmr):,.0f} queries")
    print(f"PAD bound, p*=0.01, B=10: {success(0.01, 10):.1%}")
    print(f"PAD bound, p*=0.01, B=20: {success(0.01, 20):.1%}")
    print("PAD bound as a function of p* (B=10; B=20):",
          {p: f"{success(p, 10):.1%}; {success(p, 20):.1%}" for p in (1e-4, 1e-3, 1e-2)})
    print("Largest p* keeping attacker success <= eps at B=20:",
          {eps: f"{max_pstar(eps, 20):.2g}" for eps in (0.01, 0.05)})
    print(f"Zero-effort, FMR=1e-4, B=100: {success(1e-4, 100):.2%}")
    print("Min B with exhaustion < 1e-4 (m=5 recoveries):",
          {f: min_budget(f) for f in (0.01, 0.05, 0.10, 0.20)})
    print("Residual budget 4, m=3:",
          {f: f"{exhaust(4, f, 3):.2g}" for f in (0.01, 0.20)})


if __name__ == "__main__":
    report()

