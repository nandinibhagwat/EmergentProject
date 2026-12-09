# Trained models

Shipgate loads these three files at startup and uses them for every scan. An
environment variable (`SECRET_MODEL_PATH`, `IMPACT_MODEL_PATH`,
`IMPORTANCE_MODEL_PATH`) can point to a different file. The built-in rules are
only a fallback if a file is missing, and every report says which engine ran
(`report.engine`). The training code is in `../../ml/`.

| File | What it decides | Trained on | Held-out result |
|---|---|---|---|
| `secret.json` (secret-v2) | Is this string a real secret? Logistic model, 12 features. | 5,227 strings from public repos, labelled by Qwen2.5-Coder-32B, plus 18,830 simulated strings with known truth | Real strings: AUC 0.725 vs 0.663 for the old rule. Simulated: F1 0.90 vs 0.69. |
| `impact.json` (impact-v1) | If feature A breaks, how likely is feature B to break too? Logistic model over 5 link signals. | Pairs of features changed together in bug-fix commits of public repos (about 2% of pairs are positive) | AUC 0.634 vs 0.721 for the old rule. Brier 0.038 vs 0.261, so its probabilities are far better calibrated. |
| `importance.json` (importance-sim-v1) | How much does each feature matter to the business? Bradley-Terry weights over criticality, reach, blast radius and data sensitivity. | 35,234 simulated founder judgements over 3,000 simulated apps (`ml/importance/simulate_labels.py`) | 78.3% of held-out pairs ranked correctly vs 76.5% for the old rule, on 750 unseen apps. |

## Known limits

- The secret model is better at ranking than the rule on real code, but on
  real strings it finds fewer secrets than the rule at its threshold (recall
  0.20 vs 0.51). The benchmark repo still scores 100% recall.
- The impact model ranks less well than the old rule. The label is the limit:
  "fixed together in a bug-fix commit" is rare and noisy. A v3 with richer
  signals scored AUC 0.61 to 0.635 and was not shipped. Next steps are longer
  history per repo, per-repo normalisation and a second label from static
  import and call resolution.
- Impact probabilities are calibrated to the 2% base rate, so the app shows
  them relative to the strongest link the model can produce.
- The importance labels are simulated, not real founder judgements.
