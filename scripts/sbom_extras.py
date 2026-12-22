#!/usr/bin/env python3
"""Finish the CycloneDX SBOM using only local files (standard library only, no network).

1. Keep only the *runtime* Python closure: the packages named in requirements.txt and
   everything they depend on (the dev tools installed in the same .venv are dropped).
   The closure is taken from pip-audit's resolution of requirements.txt when its JSON is
   given (--resolved); otherwise from the SBOM's own dependency graph, which also follows
   optional extras and so may keep a few packages the application never loads.
2. Add the two components the Python tooling cannot see:
     - the llama.cpp inference engine, from models/ENGINE.lock.json
     - the language model, from models/MANIFEST.json
   Values are copied from those files; nothing is invented. If a file is missing or
   unreadable the component is skipped and said so, and the SBOM is otherwise left as is.

usage: sbom_extras.py SBOM.json [--requirements requirements.txt] [--resolved pip-audit.json] [--models-dir models]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ENGINE_RE = re.compile(r"^(?P<name>\S+)\s+(?P<version>\S+)(?:\s+\(build\s+(?P<build>[^,)]+),\s*commit\s+(?P<commit>[^)]+)\))?\s*$")
CELLAR_RE = re.compile(r"/Cellar/(?P<formula>[^/]+)/(?P<version>[^/]+)/")


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_names(path: Path) -> set[str]:
    names = set()
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if m and not line.startswith("-"):
            names.add(norm(m.group(1)))
    return names


def runtime_closure(bom: dict, roots: set[str]) -> tuple[dict, list[str]]:
    """Restrict components/dependencies to what `roots` need, following the dependency graph."""
    by_ref = {c["bom-ref"]: c for c in bom.get("components", [])}
    edges = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}
    start = [r for r, c in by_ref.items() if norm(c["name"]) in roots]
    missing = sorted(roots - {norm(by_ref[r]["name"]) for r in start})
    keep, todo = set(), list(start)
    while todo:
        ref = todo.pop()
        if ref in keep or ref not in by_ref:
            continue
        keep.add(ref)
        todo.extend(edges.get(ref, []))
    bom["components"] = sorted((by_ref[r] for r in keep), key=lambda c: c["bom-ref"].lower())
    bom["dependencies"] = [{"ref": r, "dependsOn": sorted(set(edges.get(r, [])) & keep)} for r in sorted(keep, key=str.lower)]
    return bom, missing


def resolved_names(path: Path) -> set[str] | None:
    try:
        return {norm(d["name"]) for d in json.loads(path.read_text())["dependencies"]}
    except (OSError, ValueError, KeyError):
        return None


def load_json(path: Path, what: str) -> dict | None:
    if not path.is_file():
        print(f"  {what}: {path} not found - component not added")
        return None
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
        return data
    except (OSError, ValueError) as e:
        print(f"  {what}: {path} unreadable ({e}) - component not added")
        return None


def engine_component(lock: dict) -> tuple[dict, list[dict]] | None:
    m = ENGINE_RE.match(str(lock.get("engine", "")))
    files = lock.get("files")
    if not m or not isinstance(files, dict):
        print("  engine: models/ENGINE.lock.json has no recognisable 'engine'/'files' fields - component not added")
        return None
    version = m["version"]
    comp = {"type": "application", "bom-ref": f"engine:{m['name']}@{version}", "name": m["name"], "version": version,
            "description": "Local inference engine (llama-server), pinned by models/ENGINE.lock.json",
            "properties": []}
    if m["build"]:
        comp["properties"].append({"name": "pas:build", "value": m["build"].strip()})
    if m["commit"]:
        comp["properties"].append({"name": "pas:commit", "value": m["commit"].strip()})
    binary = lock.get("binary")
    if binary:
        comp["properties"].append({"name": "pas:binary-path", "value": str(binary)})
        if files.get(binary):
            comp["hashes"] = [{"alg": "SHA-256", "content": files[binary]}]
    # Every other pinned file is attributed to its package ("Cellar/<name>/<version>") as a nested component.
    nested: dict[tuple[str, str], dict] = {}
    for path, digest in sorted(files.items()):
        cm = CELLAR_RE.search(path)
        if cm and not (cm["formula"] == m["name"] and cm["version"] == version):
            key = (cm["formula"], cm["version"])
            nested.setdefault(key, {"type": "library", "bom-ref": f"engine-dep:{key[0]}@{key[1]}", "name": key[0],
                                    "version": key[1], "properties": []})["properties"].append(
                {"name": f"pas:file-sha256:{path}", "value": digest})
        else:
            comp["properties"].append({"name": f"pas:file-sha256:{path}", "value": digest})
    deps = list(nested.values())
    comp["components"] = deps
    return comp, deps


def model_component(man: dict) -> dict | None:
    need = ("name", "sha256", "source", "revision", "license")
    if not all(isinstance(man.get(k), str) and man[k] for k in need):
        print("  model: models/MANIFEST.json lacks one of " + ", ".join(need) + " - component not added")
        return None
    spdx = re.fullmatch(r"[A-Za-z0-9.+-]+", man["license"]) is not None
    lic = {"license": {"id": man["license"]}} if spdx else {"license": {"name": man["license"]}}
    comp = {"type": "machine-learning-model", "bom-ref": f"model:{man['sha256']}", "name": man["name"],
            "version": man["revision"], "licenses": [lic],
            "hashes": [{"alg": "SHA-256", "content": man["sha256"]}],
            "externalReferences": [{"type": "distribution", "url": "https://" + man["source"], "comment": "source recorded in MANIFEST.json"}],
            "properties": [{"name": "pas:source", "value": man["source"]}]}
    for k in ("file", "installed_at"):
        if isinstance(man.get(k), str):
            comp["properties"].append({"name": f"pas:{k}", "value": man[k]})
    return comp


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sbom", type=Path)
    ap.add_argument("--requirements", type=Path, default=Path("requirements.txt"))
    ap.add_argument("--resolved", type=Path, help="pip-audit JSON listing the resolved runtime closure")
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    args = ap.parse_args()

    bom = json.loads(args.sbom.read_text())
    before = len(bom.get("components", []))
    bom, missing = runtime_closure(bom, requirement_names(args.requirements))
    resolved = resolved_names(args.resolved) if args.resolved else None
    if resolved:
        bom["components"] = [c for c in bom["components"] if norm(c["name"]) in resolved]
        keep = {c["bom-ref"] for c in bom["components"]}
        bom["dependencies"] = [{"ref": d["ref"], "dependsOn": [r for r in d["dependsOn"] if r in keep]}
                               for d in bom["dependencies"] if d["ref"] in keep]
        extra = sorted(resolved - {norm(c["name"]) for c in bom["components"]})
        if extra:
            print("  python: WARNING resolved by pip-audit but not installed in .venv: " + ", ".join(extra))
    elif args.resolved:
        print("  python: pip-audit result unavailable; closure follows the SBOM graph (may include optional extras)")
    print(f"  python: {len(bom['components'])} runtime components kept (of {before} installed in the environment)")
    if missing:
        print("  python: WARNING requirements not found in the environment: " + ", ".join(missing))

    added, new_refs = [], []
    lock = load_json(args.models_dir / "ENGINE.lock.json", "engine")
    eng = engine_component(lock) if lock else None
    if eng:
        bom["components"].append(eng[0])
        added.append(f"{eng[0]['name']} {eng[0]['version']} (+{len(eng[1])} linked libraries)")
        new_refs.append(eng[0]["bom-ref"])
    man = load_json(args.models_dir / "MANIFEST.json", "model")
    mod = model_component(man) if man else None
    if mod:
        bom["components"].append(mod)
        added.append(f"{mod['name']} @ {mod['version'][:12]}")
        new_refs.append(mod["bom-ref"])
    if new_refs:
        bom.setdefault("dependencies", []).extend({"ref": r, "dependsOn": []} for r in new_refs)
        app = bom.get("metadata", {}).get("component", {}).get("bom-ref")
        for d in bom["dependencies"]:
            if app and d["ref"] == app:
                d.setdefault("dependsOn", []).extend(new_refs)
    args.sbom.write_text(json.dumps(bom, indent=2, sort_keys=True) + "\n")
    print("  added from local files: " + ("; ".join(added) if added else "nothing"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
