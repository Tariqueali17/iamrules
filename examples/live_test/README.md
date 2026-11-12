# Live demonstration (controlled, not an accuracy test)

What was done: test policies and role definitions were created in personal AWS and Azure test accounts
(IAM policies and roles only; no workload resources; no access keys; the policies were not attached to any
principal), exported with the providers' command lines, and scanned with iamrules at commit 819cb53 (main).
The documents were written around the rules, so "all expected rules found" shows that the path from a live
account to a finding works. It is not a measurement of precision, recall or accuracy.

Results: see results.csv (transcribed from the console output of the scans).
- AWS: 11 exported documents (9 identity policies, 2 role trust policies) -> 13 findings in 11 statements.
  The two trust roles name the tester's own account, because AWS rejects trust policies that name an account
  that does not exist. A09 (public principal) was scanned from the local file only.
- Azure: 6 custom role definitions -> 6 findings in 6 statements. Role assignments (R11, R12) were not tested live.
- GCP: files are included, but GCP was not run against a live project.

## Files
- aws/      AWS test documents (A01-A09 targets, S01-S03 safe controls). In A08 and S03 the placeholder
            account 999988887777 was replaced by the tester's own account before creating the roles.
- azure/    Azure custom role definitions in `az role definition create` format. Replace SUBSCRIPTION_ID.
- gcp/      GCP custom roles and bindings (local scan only).

## How to repeat (read-only export, then offline scan)
AWS (example, one policy):
    aws iam create-policy --policy-name iamrules-test-A01 --policy-document file://aws/A01_admin_star.json
    aws iam get-policy-version --policy-arn <arn> --version-id v1 --query PolicyVersion.Document > a01.json
    python -m iamrules scan a01.json
AWS role trust policy:
    aws iam get-role --role-name <role> --query Role.AssumeRolePolicyDocument > trust.json
Azure:
    az role definition create --role-definition @azure/Z02_namespace_wildcard.json   (after replacing SUBSCRIPTION_ID)
    az role definition list --custom-role-only true -o json > roles.json
    python -m iamrules scan roles.json
Never put the exported files in the repository: they contain account or subscription identifiers.

## Clean up
Delete the test policies, roles and users in each account when finished. Use only test users with no access keys.

## Limits
Three safe controls per cloud cannot establish a false-positive rate. Note: compute.instances.delete (GCP G03)
is reported as R08 only on the rules-v1.1-dev branch, not on main.
