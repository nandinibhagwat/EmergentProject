#!/usr/bin/env bash
# Full training run inside ~/rmtemp on a GPU server. Everything it creates stays
# under ~/rmtemp, which is deleted when the project is finished.
set -euo pipefail
cd "$(dirname "$0")"

python3 -m venv .venv
. .venv/bin/activate
pip install -q -r requirements-gpu.txt -r ../api/requirements.txt

# 1. Corpus of public web apps (cloned, never executed).
python -m common.corpus --out data/corpus --per-query "${PER_QUERY:-40}"

# 2. Impact model from bug-fix co-change history.
python -m impact.generate_cochange --corpus data/corpus --out data/impact_rows.jsonl
python -m impact.train_impact --rows data/impact_rows.jsonl --out models/impact.json

# 3. Secret classifier: LLM teacher on the GPU, distilled to a tiny model.
python -m secretmodel.build_candidates --corpus data/corpus --out data/secret_candidates.jsonl
python -m secretmodel.label_with_llm --inp data/secret_candidates.jsonl --out data/secret_labels.jsonl \
  --model "${TEACHER:-Qwen/Qwen2.5-Coder-7B-Instruct}"
python -m secretmodel.train_secret_model --labels data/secret_labels.jsonl --out models/secret.json

# 4. Importance weights, once a team has labelled pairs in the app.
if [ -f data/labels.json ]; then
  python -m importance.train_importance --labels data/labels.json --out models/importance.json
fi
ls -l models/
