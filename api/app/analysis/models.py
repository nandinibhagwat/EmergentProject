"""Where the trained models live, and which ones are in charge of a scan.

A model is used when its JSON file exists: the path in its environment
variable, or by default the file shipped in api/models/. The hand-set rules
only run when a model file is missing.
"""

import os
from pathlib import Path

MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"

MODELS = {
    "secret": ("SECRET_MODEL_PATH", "secret.json"),
    "impact": ("IMPACT_MODEL_PATH", "impact.json"),
    "importance": ("IMPORTANCE_MODEL_PATH", "importance.json"),
}


def model_path(name: str) -> str | None:
    env, filename = MODELS[name]
    path = os.environ.get(env) or str(MODELS_DIR / filename)
    return path if os.path.isfile(path) else None


def engines() -> dict[str, str]:
    """For each decision, whether a trained model or the fallback rules made it."""
    return {name: "model" if model_path(name) else "rules" for name in MODELS}
