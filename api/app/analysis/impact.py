"""Correlated-break prediction: if feature A is broken, which features break with it?

Default model: noisy-OR propagation over the feature graph (up to two hops).
Each edge weight is the chance that a break in the source reaches the target.

A trained model (see ml/impact) can replace the hand-set edge weights: it learns
a logistic weight per edge signal from mutation-testing data and is loaded from
IMPACT_MODEL_PATH as JSON, so serving needs no ML libraries.
"""

import json
import math
import os
from dataclasses import dataclass
from functools import lru_cache

from app.analysis.features import Edge, FeatureGraph
from app.analysis.models import model_path


@dataclass
class Impact:
    feature: str
    probability: float
    path: list[str]  # feature keys from the broken one to this one
    reasons: list[str]


def edge_signals(edge: Edge) -> dict[str, float]:
    """Numeric signals of an edge, shared by the heuristic and the trained model."""
    r = " | ".join(edge.reasons)
    return {
        "calls_api": 1.0 if "calls the" in r else 0.0,
        "shared_tables": float(
            sum(len(x.split(",")) for x in edge.reasons if x.startswith("both use table"))
        ),
        "shared_specific_code": 1.0 if "share code in" in r else 0.0,
        "shared_common_code": 1.0 if "share common modules" in r else 0.0,
        "same_file": 1.0 if "same file" in r else 0.0,
    }


@lru_cache
def _trained_weights(path: str | None) -> dict | None:
    if not path or not os.path.isfile(path):
        return None
    with open(path) as fh:
        return json.load(fh)


def _sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z))


def _strongest(model: dict) -> float:
    """The model's output for the strongest link it can express (every positive
    signal present, every negative one absent)."""
    return _sigmoid(model.get("bias", 0.0) + sum(max(0.0, w) for w in model["weights"].values()))


def edge_probability(edge: Edge) -> float:
    """Chance that a break in edge.source reaches edge.target.

    The trained model is calibrated to how often two features are fixed in the
    same bug-fix commit, which is rare (about 2% of pairs), so its raw outputs
    are small. They are shown relative to the strongest link the model can
    express: 100% means "as tightly coupled as two features can be".
    """
    model = _trained_weights(model_path("impact"))
    if model is None:
        return edge.weight
    z = model.get("bias", 0.0) + sum(
        model["weights"].get(k, 0.0) * v for k, v in edge_signals(edge).items()
    )
    return min(0.95, _sigmoid(z) / _strongest(model))


def predict_impact(
    graph: FeatureGraph, broken: str, max_hops: int = 2, min_prob: float = 0.1
) -> list[Impact]:
    out_edges: dict[str, list[Edge]] = {}
    for e in graph.edges:
        out_edges.setdefault(e.source, []).append(e)

    best: dict[str, Impact] = {}
    frontier = [(broken, 1.0, [broken], [])]
    for _ in range(max_hops):
        nxt = []
        for node, p_node, path, reasons in frontier:
            for e in out_edges.get(node, []):
                if e.target == broken or e.target in path:
                    continue
                p = p_node * edge_probability(e)
                if p < min_prob:
                    continue
                cur = best.get(e.target)
                # Independent paths combine by noisy-OR.
                combined = p if cur is None else 1 - (1 - cur.probability) * (1 - p)
                if cur is None or p > 0:
                    best[e.target] = Impact(
                        e.target,
                        round(min(combined, 0.99), 3),
                        path + [e.target] if cur is None or p > cur.probability else cur.path,
                        (reasons + e.reasons)
                        if cur is None or p > cur.probability
                        else cur.reasons,
                    )
                nxt.append((e.target, p, path + [e.target], reasons + e.reasons))
        frontier = nxt
    return sorted(best.values(), key=lambda i: -i.probability)


def blast_radius(graph: FeatureGraph, feature: str) -> float:
    """Expected number of other features that break when this one does."""
    return round(sum(i.probability for i in predict_impact(graph, feature)), 3)
