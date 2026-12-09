# Shipgate models

Shipgate works without any trained model: every score has a transparent
heuristic. These scripts learn better weights from real data. Each model is
exported as a few numbers in a JSON file, so the deployed API loads it with no
ML library, no GPU and no extra latency.

| Model | Learns | Label source | Served via |
|---|---|---|---|
| Impact | P(feature B breaks when A breaks) from edge signals (API calls, shared tables, shared code, same file) | Bug-fix commits in public repos: features fixed together break together | `IMPACT_MODEL_PATH` |
| Secret classifier | Whether a `name = "value"` pair is a real credential | A code LLM (Qwen2.5-Coder) reads each candidate on the GPU; its judgement is distilled into a logistic model | `SECRET_MODEL_PATH` |
| Importance | Weights of criticality, reach, blast radius and data sensitivity | Pairwise "which feature matters more?" answers from the app's *Teach Shipgate* tab | `IMPORTANCE_MODEL_PATH` |

Every trainer reports its score next to the heuristic it would replace (AUC and
Brier for impact, precision/recall/F1 for secrets, cross-validated pairwise
accuracy for importance), so a model ships only if it beats the default.

## Running on the GPU servers

All work happens in `~/rmtemp`, which is deleted when the project is done.

```bash
mkdir -p ~/rmtemp && cd ~/rmtemp
git clone https://github.com/nandinibhagwat/EmergentProject.git
cd EmergentProject/ml
# If the server reaches the internet through a proxy:
export HTTPS_PROXY=http://<proxy-host>:<port> HTTP_PROXY=$HTTPS_PROXY
export GITHUB_TOKEN=...            # optional: higher GitHub search rate limit
export HF_HOME=~/rmtemp/hf-cache   # keep model downloads inside rmtemp
CUDA_VISIBLE_DEVICES=0 ./run_all.sh
```

Step by step (each step can be re-run alone):

```bash
python -m common.corpus --out data/corpus --per-query 40
python -m impact.generate_cochange --corpus data/corpus --out data/impact_rows.jsonl
python -m impact.train_impact --rows data/impact_rows.jsonl --out models/impact.json
python -m secretmodel.build_candidates --corpus data/corpus --out data/secret_candidates.jsonl
python -m secretmodel.label_with_llm --inp data/secret_candidates.jsonl --out data/secret_labels.jsonl
python -m secretmodel.train_secret_model --labels data/secret_labels.jsonl --out models/secret.json
python -m importance.train_importance --labels data/labels.json --out models/importance.json
```

Export importance labels from the app (team owner or admin) with
`GET /api/teams/<team_id>/labels` and save them as `data/labels.json`.

## Shipping a model

Copy the JSON files into `api/models/` and set the paths, for example on Render:

```
IMPACT_MODEL_PATH=/app/models/impact.json
SECRET_MODEL_PATH=/app/models/secret.json
IMPORTANCE_MODEL_PATH=/app/models/importance.json
```

Then run `python examples/evaluate.py` to confirm the benchmark still passes.

## Safety

- Corpus repositories are cloned and read, never built or executed.
- Candidate secret values never leave the training machine: `data/` is
  git-ignored and removed with `~/rmtemp`. Only aggregate weights are exported.
- Downloaded model weights are cached under `~/rmtemp` too.

## Later

- Mutation testing in a sandbox (break one feature, run the app's own tests,
  record which features fail) as a second, causal label source for impact.
- A graph neural network over the import graph once the corpus is large enough
  for it to beat the logistic model.
