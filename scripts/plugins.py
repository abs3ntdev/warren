#!/usr/bin/env python3
"""Plugin inventory/build tooling. Requires Python 3.11+, standard library only."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parent.parent
TARGET = "wasm32-wasip2"


def load(root=ROOT):
    data = json.loads((root / "scripts/plugins.json").read_text())
    names = []
    for entry in data["plugins"]:
        name = entry["name"]
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name) or name in names:
            raise ValueError(f"invalid or duplicate plugin name: {name}")
        names.append(name)
        for flag in ("bundle", "publish"):
            if type(entry[flag]) is not bool:
                raise ValueError(f"{name}: {flag} must be boolean")
        if entry["publish"] and not entry["bundle"]:
            raise ValueError(f"{name}: published plugins must be bundled")
        package = tomllib.loads((root / f"plugins/{name}/Cargo.toml").read_text())["package"]
        if package["name"] != f"warren-plugin-{name}":
            raise ValueError(f"{name}: unexpected crate name")
    discovered = {p.parent.name for p in (root / "plugins").glob("*/Cargo.toml")}
    if discovered != set(names):
        raise ValueError(f"plugin inventory mismatch: {discovered ^ set(names)}")
    fixtures = data["rust_fixtures"]
    discovered_fixtures = {str(p.parent.relative_to(root)) for p in (root / "tests/plugins").glob("*/Cargo.toml")}
    if set(fixtures) != discovered_fixtures or len(fixtures) != len(set(fixtures)):
        raise ValueError("Rust fixture inventory mismatch")
    if not (root / data["rust_sdk"] / "Cargo.toml").is_file():
        raise ValueError("missing Rust SDK")
    if not (root / data["go_example"] / "main.go").is_file():
        raise ValueError("missing Go example")
    return data


def selected(data, group):
    return [p["name"] for p in data["plugins"] if group == "build" or p[group]]


def build(root, names, output):
    output.mkdir(parents=True, exist_ok=True)
    for name in names:
        crate = root / "plugins" / name
        subprocess.run(["cargo", "build", "--release", "--locked", "--target", TARGET], cwd=crate, check=True)
        artifact = f"warren_plugin_{name.replace('-', '_')}.wasm"
        shutil.copy2(crate / "target" / TARGET / "release" / artifact, output / f"{name}.wasm")


def build_fixtures(root, fixtures, output):
    output.mkdir(parents=True, exist_ok=True)
    for rel in fixtures:
        crate = root / rel
        name = crate.name
        subprocess.run(["cargo", "build", "--release", "--locked", "--target", TARGET], cwd=crate, check=True)
        artifact = f"warren_plugin_{name.replace('-', '_')}.wasm"
        shutil.copy2(crate / "target" / TARGET / "release" / artifact, output / f"{name}.wasm")


def stage(source, output, names):
    # Do not reuse a dirty staging directory: stale example/fixture artifacts must not ship.
    if output.exists() and any(output.iterdir()):
        raise ValueError(f"staging directory must be empty: {output}")
    output.mkdir(parents=True, exist_ok=True)
    for name in names:
        shutil.copy2(source / f"{name}.wasm", output / f"{name}.wasm")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "list", "build", "build-fixtures", "stage", "workspaces", "version", "go-build"])
    parser.add_argument("--group", choices=["build", "bundle", "publish"], default="build")
    parser.add_argument("--output", type=Path, default=ROOT / "plugins/dist")
    parser.add_argument("--source", type=Path, default=ROOT / "plugins/dist")
    parser.add_argument("--name")
    args = parser.parse_args()
    data = load()
    names = selected(data, args.group)
    if args.command == "list":
        print("\n".join(names))
    elif args.command == "build":
        build(ROOT, names, args.output.resolve())
    elif args.command == "build-fixtures":
        build_fixtures(ROOT, data["rust_fixtures"], args.output.resolve())
    elif args.command == "stage":
        stage(args.source.resolve(), args.output.resolve(), names)
    elif args.command == "workspaces":
        print("\n".join([".", data["rust_sdk"], *[f"plugins/{n}" for n in selected(data, "build")], *data["rust_fixtures"]]))
    elif args.command == "version":
        if args.name not in names:
            parser.error("--name must name a plugin in the selected group")
        print(tomllib.loads((ROOT / f"plugins/{args.name}/Cargo.toml").read_text())["package"]["version"])
    elif args.command == "go-build":
        output = args.output.resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tinygo", "build", "-target=wasip2", "-no-debug", "--wit-package", "../../wit", "--wit-world", "plugin", "-o", str(output), "."], cwd=ROOT / data["go_example"], check=True)


if __name__ == "__main__":
    main()
