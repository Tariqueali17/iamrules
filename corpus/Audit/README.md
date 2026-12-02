# Independent 50-statement audit (raw labels)

This folder holds the raw labels of an independent audit of 50 statements from the 350-statement reference set (`corpus/Labels/merged_final.csv`). The audit was done without the AI-drafted labels: each reviewer labelled the statements alone, without seeing the draft, the final labels, the other reviewer's sheet, or the tool's output.

## Files

| File | Content |
|---|---|
| `Audit50_Tariq_original.xlsx` | First-pass labels and notes by reviewer 1 (Tarique Ali Leghari), made alone |
| `Audit50_Zia_original.xlsx` | First-pass labels and notes by reviewer 2 (Ziaullah Wagho), made alone |
| `Audit50_Tariq_after_discussion.xlsx`, `Audit50_Zia_after_discussion.xlsx` | The same sheets after the two reviewers discussed the 14 differences; the labels are now identical, so they are **not** independent labels |

The two `_original` files are the first-pass sheets and must not be edited. The agreement figures below are computed from them only. The `_after_discussion` files record the settled labels (50 of 50 identical) and are not used for any agreement figure.

## Protocol

- **Sample:** 50 statements (AWS 21, Azure 14, GCP 15). Selection method: not recorded.
- **Guide:** the category definitions are in the `Categories` sheet of each audit file. For unclear cases the reviewers relied on the official provider documentation (AWS, Azure and Google Cloud websites). The guide version was not recorded.
- **Labels:** one label per statement (NONE, R02, R03, R07, R08, R09, R10 or OTHER). The audit sheets allowed one label per row, while the final reference labels can hold several labels per statement.
- **Dates:** 24 November 2026 to 1 December 2026.
- **Independence:** both reviewers are the paper's authors, and neither used AI assistance for the audit. The authors wrote the rules and the guide, so this is not an audit by outside reviewers.

## Results (as computed from the two sheets)

| Measure | Value |
|---|---|
| Statements labelled by both | 50 |
| Exact agreement between reviewers | 36 / 50 (72.0%) |
| Cohen's kappa (single label) | 0.654 |
| Disagreements | 14 (Azure 5, AWS 8, GCP 1) |

Agreement is high for R02, R07, R09 and R10 (one-vs-rest kappa 0.79 to 0.88) and low for OTHER (kappa -0.09) and R03 (0.38).

## Comparison with the final reference labels

| Reviewer | Same label set as final | Consistent with final (audit label inside the final set, or both NONE) |
|---|---|---|
| Reviewer 1 | 21 / 50 | 28 / 50 |
| Reviewer 2 | 20 / 50 | 26 / 50 |

Both reviewers flagged a problem on 16 statements that the final labels mark NONE (reviewer 1 flagged 33 statements, reviewer 2 flagged 35, the final labels 19). The reason is not yet established: the final labels may be too strict, or the audit sheets may have applied the guide differently. The 14 reviewer disagreements are not yet resolved.

## Status

- The 14 reviewer disagreements were resolved jointly by the two authors, who went through each one together and corrected the labels that were wrong (see the `_after_discussion` files). Per-row reasons were not recorded in the sheets.
- `corpus/Labels/merged_final.csv` and the `rules-v1` results are **unchanged** by this audit.
- Any corrected labels will be stored as a separate file with its own version and will be reported separately from the frozen results.

## Limits

Two reviewers, 50 statements, one label per statement, and both are authors of the rules. The kappa values describe these 50 statements only.
