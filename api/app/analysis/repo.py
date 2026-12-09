"""A repository snapshot loaded into memory as text files.

Nothing from the repository is ever executed: analysis is static. Archives are
extracted with path, size and count limits, and only text source files are kept.
"""

import io
import posixpath
import re
import tarfile
from dataclasses import dataclass, field

SKIP_DIRS = {
    "node_modules",
    ".git",
    "dist",
    "build",
    ".next",
    "out",
    "coverage",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    ".turbo",
    ".vercel",
    ".cache",
    "site-packages",
    "bower_components",
}
TEXT_EXTENSIONS = {
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".py",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".env",
    ".sql",
    ".html",
    ".vue",
    ".svelte",
    ".md",
    ".txt",
    ".cfg",
    ".ini",
    ".rules",
    ".sh",
    ".prisma",
    ".lock",
    ".example",
    ".sample",
    ".local",
    ".development",
    ".production",
}
TEXT_FILENAMES = {
    "Dockerfile",
    "Procfile",
    "requirements.txt",
    "package.json",
    "package-lock.json",
    ".env",
    ".gitignore",
    "Pipfile",
    "firebase.json",
    "firestore.rules",
    "vercel.json",
    "netlify.toml",
    "render.yaml",
    "fly.toml",
    "railway.json",
    "docker-compose.yml",
}
MAX_FILE_BYTES = 512_000
MAX_TOTAL_BYTES = 40_000_000
MAX_FILES = 6_000


class RepoTooLargeError(ValueError):
    pass


def _wanted(path: str) -> bool:
    parts = path.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return False
    name = parts[-1]
    if name.endswith((".min.js", ".map")):
        return False
    if name in TEXT_FILENAMES or name.startswith(".env"):
        return True
    return posixpath.splitext(name)[1].lower() in TEXT_EXTENSIONS


@dataclass
class Repo:
    files: dict[str, str] = field(default_factory=dict)
    skipped_large: int = 0
    root: str | None = None  # top folder of a GitHub archive, "<owner>-<repo>-<sha>"

    @classmethod
    def from_dict(cls, files: dict[str, str]) -> "Repo":
        return cls(files={k.lstrip("/"): v for k, v in files.items() if _wanted(k.lstrip("/"))})

    @classmethod
    def from_tarball(cls, data: bytes, subpath: str = "") -> "Repo":
        repo = cls()
        total = 0
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
            for member in tar:
                if len(repo.files) >= MAX_FILES:
                    raise RepoTooLargeError(f"More than {MAX_FILES} source files")
                if not member.isfile():
                    continue  # skips links, devices and directories
                # GitHub archives wrap everything in "<repo>-<sha>/"; drop that prefix.
                if repo.root is None and "/" in member.name:
                    repo.root = member.name.split("/", 1)[0]
                path = member.name.split("/", 1)[1] if "/" in member.name else member.name
                path = posixpath.normpath(path)
                if subpath:
                    if not path.startswith(subpath.rstrip("/") + "/"):
                        continue
                    path = path[len(subpath.rstrip("/")) + 1 :]
                if path.startswith(("../", "/")) or path == ".." or not _wanted(path):
                    continue
                if member.size > MAX_FILE_BYTES:
                    repo.skipped_large += 1
                    continue
                total += member.size
                if total > MAX_TOTAL_BYTES:
                    raise RepoTooLargeError("Repository source is larger than 40 MB")
                fh = tar.extractfile(member)
                if fh is None:
                    continue
                raw = fh.read(MAX_FILE_BYTES + 1)
                if b"\x00" in raw[:4096]:
                    continue  # binary
                repo.files[path] = raw.decode("utf-8", "replace")
        return repo

    # --- helpers used by analysers ---------------------------------------------

    def iter(self, *extensions: str):
        for path, text in self.files.items():
            if not extensions or path.lower().endswith(extensions):
                yield path, text

    def has(self, *names: str) -> bool:
        return any(self.find(n) for n in names)

    def find(self, name: str) -> list[str]:
        """Paths whose file name (or full path) matches `name` exactly."""
        return [p for p in self.files if p == name or p.rsplit("/", 1)[-1] == name]

    def get(self, path: str) -> str | None:
        return self.files.get(path)

    @property
    def total_lines(self) -> int:
        return sum(t.count("\n") + 1 for p, t in self.iter(*CODE_EXTENSIONS))


CODE_EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".vue", ".svelte")
CLIENT_HINT = re.compile(
    r"(^|/)(src/(components|pages|app|hooks|lib|views)|frontend|client|web|public|static|app/\(.*?\))/"
)


def is_client_file(path: str, text: str = "") -> bool:
    """Best guess whether a file ends up in the browser bundle."""
    lower = path.lower()
    if lower.endswith((".py", ".sql")):
        return False
    if any(s in lower for s in ("/api/", "server", "backend", "/functions/", "supabase/")):
        return '"use client"' in text or "'use client'" in text
    if '"use client"' in text or "'use client'" in text:
        return True
    return lower.endswith((".jsx", ".tsx", ".vue", ".svelte")) or bool(CLIENT_HINT.search(lower))


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1
