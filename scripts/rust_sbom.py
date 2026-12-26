"""Emit a CycloneDX 1.5 inventory of locked Rust build and runtime dependencies.

Use after fetching dependencies. Includes proc macros and build scripts,
excludes development-only edges. This is a source graph, not an image scan.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tomllib
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]


def inventory(target):
    data = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
        "--filter-platform", target,
    ], cwd=ROOT))
    packages = {p["id"]: p for p in data["packages"]}
    graph = data["resolve"]
    root = graph["root"]
    edges = {
        node["id"]: {
            edge["pkg"] for edge in node["deps"]
            if any(k["kind"] != "dev" for k in edge["dep_kinds"])
        }
        for node in graph["nodes"]
    }
    reachable = set()
    remaining = [root]
    while remaining:
        item = remaining.pop()
        if item not in reachable:
            reachable.add(item)
            remaining.extend(edges[item] - reachable)
    locked = tomllib.loads((ROOT / "Cargo.lock").read_text())
    hashes = {(p["name"], p["version"], p["source"]): p["checksum"]
              for p in locked["package"] if "checksum" in p}
    components = {}
    for item in sorted(reachable):
        package = packages[item]
        name, version = package["name"], package["version"]
        purl = f"pkg:cargo/{quote(name, safe='')}@{quote(version, safe='')}"
        part = {"type": "application" if item == root else "library",
                "bom-ref": purl, "name": name, "version": version, "purl": purl}
        if item != root:
            source = package["source"]
            if source != "registry+https://github.com/rust-lang/crates.io-index":
                raise ValueError(f"Cannot represent non-crates.io dependency {name} as crates.io")
            part["hashes"] = [{"alg": "SHA-256", "content": hashes[name, version, source]}]
        components[item] = part
    refs = {key: part["bom-ref"] for key, part in components.items()}
    if len(set(refs.values())) != len(refs):
        raise ValueError("Ambiguous package reference")
    application = components.pop(root)
    application["properties"] = [{"name": "opslink:target", "value": target}]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": application},
        "components": list(components.values()),
        "dependencies": [{"ref": refs[i], "dependsOn": sorted(refs[d] for d in edges[i])}
                         for i in sorted(reachable, key=refs.get)],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="x86_64-unknown-linux-gnu")
    args = parser.parse_args()
    json.dump(inventory(args.target), sys.stdout, ensure_ascii=False, indent=2)
    print()
