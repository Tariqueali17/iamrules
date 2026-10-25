# Labelling guide (for the two reviewers)

Goal: decide, for each policy statement in the sheet, **what is over-permissive about it**. These labels are the
ground truth the tool is measured against, so they must come from your own judgement, **not from the tool**.

## Rules of the process

1. **Do not run `iamrules` on the sheet's policies before you finish labelling**, and do not look at its rules in `rules.py`.
   Use only the definitions below.
2. **Label independently.** Each reviewer works in their own copy of the sheet. Do not discuss individual statements
   until both sheets are finished and the agreement (kappa) has been computed.
3. Fill only the `labels` column (and `notes` if you were unsure). Never edit other columns or reorder/delete rows.
4. Every row must get a label. A blank row is treated as "not labelled" and is left out.
5. Judge the statement **as written**. Values only known at deploy time appear as `${var.something}`: treat them as
   unknown, do not assume they are wildcards, and do not assume they are safe either; label only what you can see.
6. Judge each statement on its own. Do not combine it with other statements or policies (the tool cannot either; that
   limit is discussed in the paper).

## How to write a label

- One or more categories separated by commas: `R01,R03`
- `NONE` if you see no over-permissive access in the statement
- `OTHER` if the statement is over-permissive in a way none of R01 to R12 describes (add a note saying how)
- `OTHER` can be combined with rules: `R03,OTHER`

Label **every** category that clearly applies, not only the most serious one.

## Categories

Think of a *restricting condition* as one that really limits **who** can use the grant or **from where / how**:
requiring MFA, a source network or VPC, a specific organisation, source account or external ID, or a specific principal.
Conditions that only limit something unimportant (a region, a tag that anyone can set, an easily forged header)
do not count; if you are unsure, decide, and say why in `notes`.

| ID | Label it when the statement (effect Allow) ... |
| --- | --- |
| R01 | allows **every action** (action `*`) |
| R02 | allows a **whole service or namespace** of actions (for example `s3:*`, `iam:*`), but not every action |
| R03 | allows actions that **change something** (not just read/list/describe) on **every resource** (`*`) |
| R04 | allows **every action on every resource** (full administrator) |
| R05 | grants access to **anyone**: a public, anonymous or all-authenticated principal, and there is no restricting condition |
| R06 | is written as "**everything except** ..." (a NotAction or NotResource style statement), which grants far more than it shows |
| R07 | allows an action that can **change permissions, create credentials or act as another identity** (for example attach/put policies, pass or assume roles, create access keys, update a role's trust, set an IAM policy), and the resource scope is wide (`*` or a whole-prefix wildcard) |
| R08 | allows a **sensitive or destructive action** (deleting users, roles, keys, secrets, buckets, logs; decrypting; changing network or bucket access) with **no restricting condition** |
| R09 | lets **another account / tenant** assume a role (a trust statement) with **no condition** proving who is calling (such as an external ID or organisation) |
| R10 | allows **reading stored data or secrets** (objects, table items, secret values, parameters, key decrypt) on **every resource** |
| R11 | gives a principal a **privileged role** such as Owner, Contributor, Administrator or an editor/owner role |
| R12 | attaches a role at a **very broad scope** such as the whole organisation, a folder, a management group, a subscription or the root |

Not every statement type has every category. Role bindings (a principal, a role and a scope) can only get R05, R11, R12 or OTHER;
ordinary permission statements are the ones that get R01 to R04, R06 to R08, R10.

## When you finish

Save the sheet as CSV (UTF-8) and send it back. Then the two sheets are compared with
`python experiments/agreement.py`, the disagreements are discussed together, and the agreed label is written in the
`final` column of the merged sheet. Report the kappa from **before** the discussion.
