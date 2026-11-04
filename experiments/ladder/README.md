E1-E4 ladder on a near-miss benchmark (AWS, pathfinding.cloud commit ecc3d09 as base).
  python experiments/ladder/gen_cases.py . experiments/ladder/aws_paths.json experiments/ladder/cases.json
  python experiments/ladder/run_ladder.py . experiments/ladder/cases.json
prereg_sha256.txt holds the hashes of gen_cases.py and cases.json recorded BEFORE any tool was run on them.
Near-miss labels hold by construction: regression-style test, not an accuracy estimate.
E3-dagger (post hoc) is in ladder_E3k.json.
