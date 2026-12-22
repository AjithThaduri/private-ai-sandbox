"""Model and inference-engine pinning. Both are checked at every start.

Model: the GGUF file must match its manifest, and the manifest's hash must be
one of PINNED_MODEL_SHA256 in app/config.py, so editing the manifest alone
cannot admit a different model.

Engine (trust on first use): llama.cpp comes from Homebrew, which can upgrade
it at any time. `make init` (outside the sandbox) records the SHA-256 of the
llama-server binary, every non-system library it links, and the ggml compute
backends it loads at run time, in models/ENGINE.lock.json. The sandboxed
runtime cannot write that file. At start the runtime re-hashes the same files
and refuses to run on any difference or on an extra, unpinned backend.
This pins whatever was installed when `make init` ran; it does not prove that
build was trustworthy. Re-pin deliberately after reviewing an upgrade:
`.venv/bin/python -m app.cli pin-engine`.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TypedDict

from app import config

ENGINE_LOCK = config.MODEL_DIR / "ENGINE.lock.json"
_SYSTEM_LIBS = ("/usr/lib/", "/System/")


class ModelIntegrityError(RuntimeError):
    """The model file is missing, unpinned or altered."""


class EngineIntegrityError(RuntimeError):
    """llama.cpp differs from the fingerprint recorded at `make init`."""


@dataclass(frozen=True)
class ModelInfo:
    name: str
    file: str
    sha256: str
    source: str
    revision: str
    license: str
    engine: str


class EnginePin(TypedDict):
    engine: str     # version string recorded when the engine was pinned
    files: int
    pinned_at: str


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(8 << 20), b""):
            h.update(block)
    return h.hexdigest()


def engine_version() -> str:
    out = subprocess.run([config.LLAMA_SERVER, "--version"], capture_output=True, text=True, timeout=20)
    first = (out.stderr or out.stdout).strip().splitlines()
    return "llama.cpp " + (first[0].replace("version: ", "") if first else "unknown")


# ------------------------------------------------------------------ model
def verify_model(engine: str, manifest_path: Path | None = None) -> tuple[ModelInfo, Path]:
    """Fail closed unless the model file matches a pinned SHA-256. `engine` names the verified engine."""
    manifest_path = manifest_path or config.MODEL_MANIFEST
    if not manifest_path.exists():
        raise ModelIntegrityError("model manifest missing; run scripts/fetch_model.sh")
    try:
        m = json.loads(manifest_path.read_text())
        path = (manifest_path.parent / m["file"]).resolve()
        info = ModelInfo(m["name"], m["file"], m["sha256"], m["source"], m["revision"], m["license"], engine)
        if not all(isinstance(v, str) for v in vars(info).values()):
            raise TypeError("manifest values must be text")
    except (ValueError, KeyError, TypeError) as e:
        raise ModelIntegrityError(f"model manifest unreadable ({type(e).__name__})") from None
    if config.MODEL_DIR.resolve() not in path.parents:
        raise ModelIntegrityError("model path escapes the models directory")
    if not path.exists():
        raise ModelIntegrityError(f"model file {info.file} missing")
    if info.sha256 not in config.PINNED_MODEL_SHA256:
        raise ModelIntegrityError("manifest names a model that is not pinned in app/config.py")
    if sha256_file(path) != info.sha256:
        raise ModelIntegrityError(f"model hash mismatch for {info.file}")
    return info, path


# ------------------------------------------------------------------ engine
def _linked(binary: Path) -> list[Path]:
    """Non-system libraries a Mach-O file links (resolving @rpath/@loader_path)."""
    out = subprocess.run(["/usr/bin/otool", "-L", str(binary)], capture_output=True, text=True, check=True).stdout
    loader = binary.parent
    deps = []
    for line in out.splitlines()[1:]:
        name = line.strip().split(" (")[0]
        if not name or name.startswith(_SYSTEM_LIBS):
            continue
        if name.startswith("@rpath/"):
            candidate = loader.parent / "lib" / name.removeprefix("@rpath/")
        elif name.startswith("@loader_path/"):
            candidate = loader / name.removeprefix("@loader_path/")
        else:
            candidate = Path(name)
        if candidate.exists():
            deps.append(Path(os.path.realpath(candidate)))
    return deps


def _backend_files(dirs: Iterable[str]) -> list[Path]:
    files = []
    for d in map(Path, dirs):
        if d.is_dir():
            files += [f.resolve() for f in sorted(d.iterdir())
                      if f.suffix in (".so", ".dylib") and f.is_file() and not f.is_symlink()]
    return files


def _fingerprint(binary: Path) -> tuple[dict[str, str], list[str]]:
    """Hash the binary, its library closure and the ggml backends (needs otool: outside the sandbox)."""
    seen: dict[str, str] = {}
    queue = [Path(os.path.realpath(binary))]
    while queue:
        f = queue.pop()
        if str(f) not in seen:
            seen[str(f)] = sha256_file(f)
            queue += [d for d in _linked(f) if str(d) not in seen]
    # ggml loads its compute backends (Metal, CPU variants) with dlopen.
    roots = sorted({Path(p).parent.parent for p in seen if Path(p).name.startswith("libggml")})
    dirs = [str(r / sub) for r in roots for sub in ("lib", "libexec") if (r / sub).is_dir()]
    for f in _backend_files(dirs):
        seen.setdefault(str(f), sha256_file(f))
    return dict(sorted(seen.items())), dirs


def pin_engine(binary: Path, version: str) -> dict:
    files, dirs = _fingerprint(binary)
    lock = {"engine": version, "binary": os.path.realpath(binary),
            "pinned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "backend_dirs": dirs, "files": files}
    ENGINE_LOCK.write_text(json.dumps(lock, indent=2) + "\n")
    return lock


def verify_engine(binary: Path, lock_file: Path = ENGINE_LOCK) -> EnginePin:
    """Fail closed unless the engine on disk matches the lock file."""
    if not lock_file.exists():
        raise EngineIntegrityError("engine not pinned; run `make init` (or `python -m app.cli pin-engine`)")
    try:
        return _compare(binary, json.loads(lock_file.read_text()))
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as e:
        raise EngineIntegrityError(f"engine lock or files unreadable ({type(e).__name__})") from None


def _compare(binary: Path, lock: dict) -> EnginePin:
    if os.path.realpath(binary) != lock["binary"]:
        raise EngineIntegrityError(f"llama-server path changed: {os.path.realpath(binary)} != pinned {lock['binary']}")
    for path, digest in lock["files"].items():
        if not Path(path).exists():
            raise EngineIntegrityError(f"pinned engine file missing: {path}")
        if sha256_file(Path(path)) != digest:
            raise EngineIntegrityError(f"engine file changed since pinning: {path}")
    extra = [str(f) for f in _backend_files(lock["backend_dirs"]) if str(f) not in lock["files"]]
    if extra:
        raise EngineIntegrityError(f"unpinned engine library present: {extra[0]}")
    return EnginePin(engine=lock["engine"], files=len(lock["files"]), pinned_at=lock["pinned_at"])
