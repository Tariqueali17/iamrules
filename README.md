# iamrules

A lightweight, vendor-neutral, rule-based detector for over-permissive access in AWS, Azure and GCP IAM policies
(research prototype for the paper *Design and Evaluation of a Lightweight, Explainable Rule-Based Approach for Detecting
Over-Permissive Access in Multi-Cloud IAM Policies*). Licence: MIT (see `LICENSE`).

It reads policy files offline (no cloud account, no credentials), applies 12 rules (R01-R12), scores each
finding 0-100 and reports text, JSON or SARIF. Extra commands: `compare` (required vs granted access),
`explain` (one explainable report per finding) and `paths` (combination escalation paths, optional role-context check).

**Status.** The 12 rules and their lists are frozen at the git tag `rules-v1` (used for all reported results).
Later commits on `main` only add: a Terraform parse cache (speed, same findings), a comparator fix, the requirement experiment,
the `explain` command, the `paths` module and an optional context validator for PassRole paths, the live-demonstration files,
the audit files and this README. Candidate rule changes made after the evaluation (for example R02, R10 and a GCP breadth rule)
live on separate branches and are **not** part of the reported results.
`python -m pytest -q` runs the unit tests; all of them should pass.

**AI assistance.** An AI assistant (Claude, Anthropic) helped develop the tool, draft the first labels and draft the paper text;
both authors checked and corrected every label. Results are measured against these reference labels, so they are not
a fully independent evaluation. A 50-statement audit done by the two authors without AI help agreed with each other on
36 of 50 statements (72%, Cohen's kappa 0.654) and matched the reference labels only in part (see `corpus/Audit/README.md`).

## Reported results (frozen `rules-v1`)

Evaluated on 350 public statements labelled by the authors (CloudGoat 104, Azure built-in roles 100, GCP predefined roles 100,
iam-vulnerable 43, TerraGoat 3; final labels in `corpus/Labels/merged_final.csv`). F1 is counted over (statement, rule) pairs.

| Cloud | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| AWS | 82 | 17 | 12 | 0.828 | 0.872 | 0.850 |
| Azure | 34 | 26 | 22 | 0.567 | 0.607 | 0.586 |
| GCP | 5 | 7 | 23 | 0.417 | 0.179 | 0.250 |
| All | 121 | 50 | 57 | 0.708 | 0.680 | 0.693 |

* Performance is uneven. With the four cloud-specific lists emptied, F1 is 0.683 on AWS, 0.505 on Azure and 0.000 on GCP, so
  GCP detection depends on the lists.
* On 92 AWS identity statements the tool scores F1 0.923 and Cloudsplaining (broad) 0.911; on 150 AWS Terraform statements
  the tool scores 0.914 and Checkov's IAM checks 0.729. The tools differ in scope and unit, so these are descriptive and
  not like-for-like.
* Rules R06, R09, R11 and R12 have no or almost no labelled positives and cannot be assessed.
* The live demonstration on real AWS, Azure and GCP test accounts (`examples/live_test`) shows that the scan path works; it is
  not an accuracy test.

See the paper for the full evaluation and its limitations.

## Data, labels and audit

* `corpus/Labels/merged_final.csv`: the 350 statements with both authors' labels and the final label.
* `corpus/Audit/`: the 50-statement audit (first-pass labels of each author, labels after discussion, and a README that explains
  the difference).

## Prerequisites

Check these on the machine before you run anything:

| Needed | Why | How to check |
|---|---|---|
| Python 3.10 or newer (64-bit) | the tool and the tests | `python --version` |
| pip (comes with Python) | installs the packages below | `pip --version` |
| Git | clone the repo, use the `rules-v1` tag | `git --version` |
| Windows PowerShell (or any shell) | the commands in this file | |
| Internet, once | `pip install` and `git clone` (the tool itself runs offline) | |

Python packages (installed by `pip install -r requirements.txt`): `pyyaml` (lists and combination patterns),
`python-hcl2>=7` (Terraform files), `pytest` (tests). No cloud account or credentials are needed.

Optional (only to repeat the baseline comparison, not to run the tool): `cloudsplaining` 0.9.1 and `checkov` 3.4.0
(`pip install cloudsplaining==0.9.1 checkov==3.4.0`, preferably in a separate virtual environment), and a clone of
`DataDog/pathfinding.cloud` for `experiments/independent/run_pathfinding.py`. The spreadsheet/PDF report generator (`generate_iam_report.py`) also
needs `openpyxl` and `reportlab`. LaTeX is only needed to build the paper, not the tool.

## Installation (step by step)

**1. Get the code**

```
git clone https://github.com/Tariqueali17/iamrules.git
cd iamrules
git checkout rules-v1      # optional: the exact version used for the reported results (skip to use the latest)
```

**2. Create a virtual environment and install the packages**

Windows PowerShell:

```
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Linux / macOS:

```
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

**3. Check that it works**

```
python -m pytest -q                      # all tests should pass
python -m iamrules rules                 # prints the 12 rules
python -m iamrules scan corpus/samples   # scans the sample policies (13 findings)
```

**Common problems**

* *PowerShell says scripts are disabled:* run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` once in that window, then activate again.
* *`python` is not found:* install Python 3.10+ and tick "Add Python to PATH", or use `py -3` on Windows.
* *`No module named hcl2` or `yaml`:* the virtual environment is not active, or `pip install -r requirements.txt` did not finish; run it again.
* *Terraform file is skipped with a `[WARN]`:* the HCL could not be parsed; the rest of the scan continues.
* *`git checkout rules-v1` shows a "detached HEAD" notice:* normal; return with `git checkout main`.

## Use

```
python -m iamrules rules                                   # list the 12 rules
python -m iamrules scan corpus\samples                     # scan a folder (or one file)
python -m iamrules scan corpus\samples --format json -o report.json
python -m iamrules scan corpus\samples --format sarif -o report.sarif
python -m iamrules scan policies --fail-on high            # exit code 1 if a High/Critical finding exists (CI)
python -m iamrules scan policies --disable R03,R08         # skip rules
python -m iamrules scan policies --trusted-accounts 111122223333   # accounts that are NOT external (R09)
python -m iamrules scan policies --suppressions suppress.yml
```

Input formats (the adapter is auto-detected from the file):

- AWS-style JSON policies (`--adapter aws`)
- **Terraform `.tf` files** (`--adapter terraform`, needs `python-hcl2`). Reads `aws_iam_policy`, `aws_iam_role` (assume-role
  policy), `aws_iam_*_policy`, bucket/queue/topic policies etc. written as `jsonencode({...})`, heredoc JSON,
  `file("x.json")` or `data "aws_iam_policy_document"`. Values only known at deploy time (`var.x`, other resources)
  are kept as opaque text. A policy that cannot be read is reported as a `[WARN]` and skipped. Policy-document data
  blocks are counted only when a resource uses them, so nothing is counted twice.
- A neutral format (`--adapter native`) that any IAM system can be exported into. See `corpus/samples/native_bindings.yml`.

When you scan a whole repository, files that are not policies (package.json, CI config) are skipped silently,
and the folders `.git`, `.terraform`, `node_modules`, `venv` are ignored.

Statement ids in Terraform results look like `aws_iam_policy.my_policy#0` (resource address, then Sid or position).

Native format:

```yaml
statements:
  - id: org-owner
    kind: binding              # policy | trust | binding
    principals: ["user:alice@example.com"]
    role: roles/owner
    scope: organizations/123456
```

Suppressions file (YAML list): `rule`, optional `source` glob, optional `statement`, required `reason`, optional `expires` (YYYY-MM-DD).

## Supported inputs (AWS, Azure, GCP)

| Cloud | JSON | Terraform |
|---|---|---|
| AWS | identity/resource/trust policies (`Statement`) | `aws_*` `policy` / `assume_role_policy`, `aws_iam_policy_document` |
| Azure | role definitions and role assignments (`az role definition list`, `az role assignment list`) | `azurerm_role_definition`, `azurerm_role_assignment` |
| GCP | allow policies with `bindings` (add `"scope": "projects/x"` / `folders/..` / `organizations/..`), custom roles (`includedPermissions`) | `google_*_iam_binding`, `_member`, `_policy` (+ `data.google_iam_policy`) |

The format is detected automatically. Notes and known limits:
* Azure `NotActions` are not subtracted from `Actions`, so a role with `Actions: ["*"]` and many `NotActions` is still reported (the finding can overstate it).
* In Terraform, `data.azurerm_subscription.*.id` is read as a whole subscription and `azurerm_management_group.*.id` as a management group (rule R12). Other references stay opaque.
* The Azure/GCP lists in `iamrules/lists/` (escalation, sensitive, privileged roles) are short. Their entries were checked for existence against the official documentation (record-only; see `docs\validation\` if present). The lists are still small, which is the main reason recall is lower on Azure and GCP.

## Rules and data files

Rule code is in `iamrules/rules.py`. The lists the rules use are plain YAML in `iamrules/lists/`
(`escalation.yml`, `sensitive.yml`, `dataread.yml`, `roles.yml`, `principals.yml`, `conditions.yml`); edit them without touching code.

Severity: `S = 100 * (0.4a + 0.3r + 0.1p + 0.2c) / 3`; finding severity = `max(S, base severity of the rule)`,
with base Critical=90, High=70, Medium=40, Low=10. Bands used for labels: Critical >= 80, High >= 60, Medium >= 30, else Low.

## Experiments

```
python -m pytest -q                                                       # unit tests
python experiments/mutate.py corpus/seeds corpus/mutants                  # D4: generate labelled mutants
python experiments/evaluate.py --dir corpus/mutants --labels corpus/mutants_labels.json --recall-only
python experiments/evaluate.py --dir corpus/samples --labels corpus/labels.json
python experiments/timing.py corpus/mutants --runs 5                      # speed and memory (RQ2)
```

## Real experiments: labelling workflow (paper Section VII)

Read `LABELING_GUIDE.md` first; both reviewers follow it. Work from the project root.

```
# 1. Export the statements to a sheet (no tool findings in it). One command per dataset; --prefix keeps keys unique.
python experiments/export_for_labeling.py datasets/iam-vulnerable --prefix iam-vulnerable/ --out labeling/iamvuln_sheet.csv
python experiments/export_for_labeling.py datasets/cloudgoat      --prefix cloudgoat/      --out labeling/cloudgoat_sheet.csv
python experiments/export_for_labeling.py datasets/terragoat      --prefix terragoat/      --out labeling/terragoat_sheet.csv
#    (add --sample 150 --seed 42 to label only a random sample of a big dataset; write the seed in the paper)

# 2. Each reviewer gets their OWN copy and fills the 'labels' column (R01,R03 / NONE / OTHER). No discussion yet.

# 3. Agreement (report this kappa), then discuss each 'agree = no' row and fill the 'final' column
python experiments/agreement.py labeling/cloudgoat_tarique.csv labeling/cloudgoat_ziaullah.csv --out labeling/cloudgoat_merged.csv

# 4. Final labels
python experiments/finalize_labels.py labeling/cloudgoat_merged.csv --out labeling/cloudgoat_labels.json

# 5. Evaluate (statement level, with 95% bootstrap intervals)
python experiments/evaluate.py --dir datasets/cloudgoat --prefix cloudgoat/ --labels labeling/cloudgoat_labels.json --csv cloudgoat_results.csv
```

To evaluate a baseline the same way, map its findings to rule ids (R01..R12) in a JSON file
(`[{"source": "...", "statement_id": "...", "rule_id": "R03"}, ...]`) and run
`evaluate.py --findings baseline.json --labels ... --statement-level --prefix ...`.

Notes: Deny statements are not exported (they cannot widen access). A `data "aws_iam_policy_document"` block is
counted only through the resource that uses it. Vulnerable-by-design repositories are full of deliberate problems,
so they test recall well but say little about precision on normal code; add realistic repositories (D3).

### External synthetic dataset (Mendeley, CC BY 4.0)

`experiments/eval_profiles_dataset.py` scores the tool on *AWS IAM Policy Configuration Profiles Dataset for Cloud
Misconfiguration Detection* (Shubho, Mendeley Data v1, 2026, DOI 10.17632/3pddspdv4v.1; download `iam_dataset.json`
yourself, it is not bundled). It reports profile-level precision/recall with bootstrap intervals and recall per
weakness type, using a mapping from the 11 weakness types to rules that was fixed from the meaning of each type.

```
python experiments/eval_profiles_dataset.py path\to\iam_dataset.json --csv per_profile.csv --json summary.json
```

Read its results with care: the data is synthetic, the flaws are injected in textbook form, labels are per profile,
and some weakness types (missing encryption, MFA, general missing conditions) are not visible in policy text. Do not
change rules or lists after looking at this dataset without saying so in the paper (post-hoc tuning), and re-test on
data the change was not based on.

### Important: smoke tests and mutants are not accuracy results

The sample corpus was written by the authors of the rules and the mutants are built to trigger the rules, so perfect
scores there only show that the code works. The accuracy evaluation is the 350-statement labelled set described above,
plus the checks against escalation paths published by others (`experiments/independent/`).

## Experimental workload-requirement comparison (new prototype)

This adds a separate `compare` command alongside the existing 12-rule scanner. It compares parsed Allow statements with an explicit workload requirement file and reports potentially excess action/resource patterns and unmatched requirements. It is intentionally conservative and **does not prove effective permissions**; provider-specific conditions, role expansion, inheritance, boundaries, and full wildcard containment require further work.

Example (offline; no cloud credentials needed):

```
python -m iamrules compare examples/requirement_comparison/aws_storage_policy.json --requirements dataset/requirements/aws_storage_reader.json
python -m iamrules compare examples/requirement_comparison/aws_storage_policy.json --requirements dataset/requirements/aws_storage_reader.json --format json -o comparison.json
```

Requirement file schema:

```
{
  "workload_id": "example",
  "provider": "aws",
  "required_actions": ["s3:GetObject"],
  "required_resources": ["arn:aws:s3:::application-data/*"]
}
```

For research use, treat findings as candidates for expert review, label the test cases independently, and report limitations. The comparator's current simple glob matching is a prototype and should not be presented as full AWS/Azure/GCP policy-semantic equivalence.

## Explainable report (`explain`)

Shows each finding in one fixed form: Required / Granted / Finding / Reason / Evidence / Recommendation. The requirement
file is optional (same format as for `compare`). Without it, Required is "not declared".

```
python -m iamrules explain policy.json
python -m iamrules explain policy.json --requirements req.json
python -m iamrules explain policy.json --requirements req.json --format json -o explain.json
```

With a requirement file, access beyond the declared need is also listed when no rule fired (type `REQ`).

## Combination escalation paths (`paths`, prototype)

A policy can be harmless action by action and still allow escalation when permissions are granted together
(for example `iam:PassRole` with `ec2:RunInstances`). `paths` checks whether one policy grants every permission of a
known pattern. Patterns are in `iamrules/lists/combos.yml` (editable): 30 AWS patterns (C01-C30) and 23 GCP patterns
(G01-G23, for example `iam.serviceAccounts.actAs` with `compute.instances.create`; GCP custom roles are checked as well).
The 14 Azure patterns (A01-A14) are a small pilot set written from public Azure RBAC escalation knowledge. The module is separate from the 12 rules and does not evaluate conditions.

```
python -m iamrules paths policies
python -m iamrules paths policies --format json
```

### Optional context validator (AWS PassRole paths, prototype)

For the ten PassRole execution paths, `--context` adds evidence from a small JSON file that lists roles, their permissions
and who may assume them (`examples/context/`). Each finding gets a state: `context_supported` (a matching role has
privileged permissions and trusts the expected service), `potential_only` (not confirmed), or `manual_review_required`
(PassRole has a condition; condition logic is not evaluated). Missing data means *unknown*, not *safe*.

```
python -m iamrules paths examples/context/passrole_ec2_policy.json --context examples/context/aws_roles.example.json
```

This labels findings; it does not remove them, and it has not been evaluated on real data yet. Supporting evidence is
not proof that a path can be exploited (no boundaries, SCPs, session policies or resource policies are considered).

### Independent GCP check

`experiments/independent/run_gcp.py` scores R07 and the GCP patterns on 24 escalation paths from the Rhino Security Labs
GCP privilege-escalation scanner and pathfinding.cloud (clone both yourself). Only positives are scored. We obtained
R07 18/24, patterns 20/24, either 21/24. The GCP patterns were written before those sources were opened.

## Requirement-comparison experiment and independent checks

* `experiments/requirement/` holds a small synthetic benchmark (20 workloads, 104 policies, ground truth fixed before the run).
  `python experiments/requirement/run.py` prints the results. It is synthetic and easy; it shows what `compare` adds to the rules, not accuracy on real policies.
* `experiments/independent/` holds tests against ground truth defined by others: the 31 iam-vulnerable escalation paths
  and the 92 AWS paths of the DataDog pathfinding.cloud catalogue (`run_pathfinding.py`; clone the catalogue yourself, we used commit ecc3d09).
  The combination patterns were written before the catalogue was opened.

## Azure and GCP test cases (mutants)

Public vulnerable data for Azure and GCP is sparse, so `experiments/mutate.py` also builds mutants for them:

```
python experiments/mutate.py corpus/seeds_azure corpus/mutants_azure --cloud azure      # 28 mutants
python experiments/mutate.py corpus/seeds_gcp   corpus/mutants_gcp   --cloud gcp        # 16 mutants
python experiments/evaluate.py --dir corpus/mutants_azure --labels corpus/mutants_azure_labels.json --recall-only
```

The seeds are least-privilege policies (the tool reports nothing on them). Each mutation adds one over-permission and
records the rule that should fire.

**What these mutants are and are not.** They are designed from the rule list, so every rule fires on its own case
(recall 1.000). This is a regression check, not a result. It cannot show accuracy on real policies and says nothing about
false positives. The paper's numbers come from the labelled real policies, not from these mutants.
Not covered for Azure/GCP: R06 (negated grant) and R09 (trust), which have no direct equivalent in the seeds.
Note: Azure and GCP role definitions have no resource list of their own, so they are read as kind `role_definition`
and rule R03 is not applied to them (the `*` resource is only a placeholder).

## Licence and citation

MIT licence (see `LICENSE`). If you use the tool, please cite the paper above (details to be added once it is published).
