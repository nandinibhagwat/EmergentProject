"""Fit feature-importance weights from a team's pairwise labels (Bradley-Terry).

Export labels from the app (team owners/admins):
    GET /api/teams/<team_id>/labels  ->  [{"a", "b", "winner", "signals": {a: {...}, b: {...}}}]

Model: P(a beats b) = sigmoid(w . (s_a - s_b)), no intercept, weights kept
non-negative and normalised to sum to 1 so the 0-100 score keeps its meaning.
Writes the JSON loaded via IMPORTANCE_MODEL_PATH.

    python -m importance.train_importance --labels labels.json --out models/importance.json
"""

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import KFold

KEYS = ["criticality", "reach", "blast", "sensitivity"]
DEFAULT = {"criticality": 0.45, "reach": 0.20, "blast": 0.20, "sensitivity": 0.15}


def pairs(labels: list[dict]) -> tuple[np.ndarray, np.ndarray]:
    X, y = [], []
    for row in labels:
        sa, sb = row["signals"][row["a"]], row["signals"][row["b"]]
        d = np.array([sa[k] - sb[k] for k in KEYS])
        win = row["winner"] == row["a"]
        X += [d, -d]  # mirrored rows keep the model symmetric
        y += [int(win), int(not win)]
    return np.array(X), np.array(y)


def fit(X: np.ndarray, y: np.ndarray) -> dict[str, float]:
    m = LogisticRegression(fit_intercept=False, C=1.0, max_iter=1000).fit(X, y)
    w = np.clip(m.coef_[0], 0.0, None)
    if w.sum() == 0:
        return dict(DEFAULT)
    w = w / w.sum()
    return {k: round(float(v), 4) for k, v in zip(KEYS, w, strict=True)}


def accuracy(w: dict, X: np.ndarray, y: np.ndarray) -> float:
    score = X @ np.array([w[k] for k in KEYS])
    decided = score != 0
    return float(((score > 0) == (y == 1))[decided].mean()) if decided.any() else 0.5


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", required=True)
    ap.add_argument("--out", default="models/importance.json")
    args = ap.parse_args()
    labels = json.loads(Path(args.labels).read_text())
    X, y = pairs(labels)
    print(f"{len(labels)} judgements")
    accs, base = [], []
    n_folds = min(5, max(2, len(labels) // 10))
    idx = np.arange(len(labels))
    for tr, te in KFold(n_splits=n_folds, shuffle=True, random_state=7).split(idx):
        rows = lambda ids: np.concatenate([[2 * i, 2 * i + 1] for i in ids])  # noqa: E731
        w = fit(X[rows(tr)], y[rows(tr)])
        accs.append(accuracy(w, X[rows(te)], y[rows(te)]))
        base.append(accuracy(DEFAULT, X[rows(te)], y[rows(te)]))
    weights = fit(X, y)
    metrics = {"labels": len(labels), "cv_pairwise_accuracy": round(float(np.mean(accs)), 3),
               "default_weights_accuracy": round(float(np.mean(base)), 3)}
    print(json.dumps({"weights": weights, **metrics}, indent=2))
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps({"weights": weights, "metrics": metrics}, indent=2))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
