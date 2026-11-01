# Independent tests of escalation detection
1. iam-vulnerable (31 author-defined paths): see README_iam-vulnerable.md and the two json files.
2. pathfinding.cloud catalogue (DataDog, 92 AWS paths, commit ecc3d09): run `python experiments/independent/run_pathfinding.py <path to clone>`.
   Result at rules-v1 + combos: positives n=92 R07=71, combos=40, either=77; negatives n=75 R07=48, combos=2, either=49.
   The combination patterns (iamrules/lists/combos.yml) were written from earlier public research BEFORE the catalogue was opened.
   The 2 combo hits on negatives are where our pattern needs fewer permissions than the catalogue lists (C22 without ActivatePipeline, C30 without DescribeInstances).
