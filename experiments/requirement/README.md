# Requirement-comparison experiment (synthetic, 104 policies)
- gen.py builds 20 workloads (AWS 12, Azure 4, GCP 4) and policy variants. Ground truth (which items are excess) is fixed by construction in truth.json BEFORE any tool is run.
- Variants: v0 exact, v1 extra unrelated action, v2 service wildcard, v3 wildcard resource (AWS), v4 extra resource (AWS), v5 split/reordered (no excess). 104 policies, 64 with excess, 40 without.
- run.py runs `compare` (requirement comparison) and the 12-rule scan on every policy. Policy-level detection of excess.
- results_firstrun.json / comparator_firstrun.py: first run. compare P 0.914, R 1.000, F1 0.955 (6 FP: a required resource that itself ends in /* was called broad). Rules only: P 0.774, R 0.641, F1 0.701.
- results.json: after fixing that bug (resource identical to a required one is not excess): P=R=1.0. This fix was made after seeing the first run on this same benchmark, so do NOT report the post-fix numbers as accuracy.
- Caveat: synthetic and easy by construction; it shows what the comparator adds to the rules (extra non-dangerous actions and extra resources), not accuracy on real policies.
