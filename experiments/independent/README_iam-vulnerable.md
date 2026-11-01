# Independent check: iam-vulnerable privilege-escalation paths (31 paths)
Ground truth = the 31 paths defined by the iam-vulnerable authors (one Terraform file per path; each file contains the policy that enables the escalation). Not our labels.
Unit: one path (file). Detected = the tool raises its escalation-specific signal on a policy statement of that file.
- iamrules (rules-v1): rule R07 -> 24/31 (77.4%). R07 or R01/R02/R04 -> 25/31.
- Cloudsplaining 0.9.1: PrivilegeEscalation -> 19/31; any strict category (escalation, perm. mgmt, credentials, service wildcard, exfiltration) -> 26/31.
- Checkov 3.4.0: CKV_AWS_286 (privilege escalation) -> 20/31.
- iamrules misses (7): AssumeRole (trust chain), CloudFormationUpdateStack, EC2InstanceConnect, SageMakerPresignedNotebookURL, SSM SendCommand, SSM StartSession, Glue UpdateDevEndpoint = newer service-based paths not in the escalation list.
Caveat: our escalation list was built from public privesc research that overlaps these paths, so this tests list coverage, not independent discovery. Any list change made after seeing the 7 misses is post-hoc and must be reported as such.
