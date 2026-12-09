"""Import Shipgate's analysis engine from ../api without installing it."""

import os
import sys
from pathlib import Path

API = Path(__file__).resolve().parents[2] / "api"
sys.path.insert(0, str(API))
os.environ.setdefault("SECRET_KEY", "training-only-" + "x" * 32)

from app.analysis.features import build_feature_graph  # noqa: E402,F401
from app.analysis.impact import edge_signals  # noqa: E402,F401
from app.analysis.importance import feature_importance  # noqa: E402,F401
from app.analysis.repo import Repo  # noqa: E402,F401
from app.analysis.routes import extract_routes  # noqa: E402,F401
from app.analysis.secrets import GENERIC_ASSIGN, secret_features  # noqa: E402,F401


SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next", "vendor", "__pycache__", ".venv", "venv"}
MAX_FILE = 400_000


def load_checkout(root: Path) -> "Repo":
    """A Repo snapshot of a working tree (text files only, size-capped)."""
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                if p.is_symlink() or p.stat().st_size > MAX_FILE:
                    continue
                text = p.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            files[p.relative_to(root).as_posix()] = text
            if len(files) > 4000:
                return Repo.from_dict(files)
    return Repo.from_dict(files)
