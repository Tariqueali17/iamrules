# Validation record for the Azure and GCP lists

Pass 1, 25 Oct 2026. Pages were opened through a web-fetch tool; entries are only marked "checked" if the exact string appeared on the page.
The paper must say which entries are checked and which are not. Do not report Azure/GCP detection results until Pass 2 (below) is done.

## Checked in this pass

| List | Entry | Source |
|---|---|---|
| roles | Owner, Contributor, User Access Administrator, Role Based Access Control Administrator (name + GUID) | Microsoft built-in roles page, and the "Privileged" category page (docs.azure.cn mirror) |
| roles | Reservations Administrator (GUID a8889054-...) | Same "Privileged" category page |
| escalation (Azure) | microsoft.authorization/roleassignments/write, roledefinitions/write, policyassignments/write, elevateaccess/action | Azure permissions for Management and governance (docs.azure.cn mirror) |
| escalation (Azure) | storageaccounts/regeneratekey/action, localusers/write, localusers/regeneratepassword/action | HackTricks Azure storage privesc page (community source) |
| escalation (GCP) | iam.serviceaccounts.actas, getaccesstoken, implicitdelegation, signblob, signjwt, iam.serviceaccountkeys.create, iam.roles.update, deploymentmanager.deployments.create | Rhino Security Labs, "Privilege Escalation in Google Cloud Platform, Part 1" |
| escalation (GCP) | iam.serviceaccounts.setiampolicy, getopenidtoken, iam.roles.create | HackTricks GCP IAM privesc page (community source) |
| sensitive (Azure) | microsoft.authorization/roleassignments/delete, locks/delete | Management and governance page |
| dataread (Azure) | storageaccounts/listkeys/action, restoreblobranges/action | HackTricks Azure storage privesc page |

## NOT checked (kept from the starter list)

* GCP role names in roles.yml (roles/owner, roles/editor, roles/iam.securityadmin, roles/iam.serviceaccountuser, roles/iam.serviceaccountadmin, roles/resourcemanager.organizationadmin, roles/resourcemanager.projectiamadmin, roles/iam.serviceaccounttokencreator).
* resourcemanager.projects.setiampolicy and organizations.setiampolicy.
* sensitive.yml GCP and the older Azure entries; dataread.yml GCP entries and the Azure blob/Key Vault entries.
* The AWS entries (checked indirectly through the Mendeley and iam-vulnerable runs, not against AWS documentation).

## Design decisions

* Permissions that escalate only in combination (cloudfunctions.functions.create/update, compute.instances.create, run.services.create, cloudscheduler.jobs.create need iam.serviceAccounts.actAs) are not in the list, because alone they would flag ordinary developer roles. Combination rules are future work and a stated limitation.
* Two of the sources are community pages (HackTricks) and one is a company blog (Rhino). They are used for names of permissions, not as proof of impact. Cite them as such.

## Pass 2 (to do)

1. Check the NOT-checked entries against Google's IAM role and permission reference and Microsoft's operation reference (needs a browser; those pages were not reachable from this session).
2. Add Azure Managed Identity assignment (Microsoft.ManagedIdentity/userAssignedIdentities/assign/action) and Key Vault operations only after confirming the exact strings.
3. Freeze the lists with a git commit before any labelling starts.
