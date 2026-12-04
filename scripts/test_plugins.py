"""Release inventory contracts, exercised without compiling plugins or using network."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import plugins


class InventoryTests(unittest.TestCase):
    def test_inventory_matches_repository(self):
        data = plugins.load()
        built = set(plugins.selected(data, "build"))
        bundled = set(plugins.selected(data, "bundle"))
        published = set(plugins.selected(data, "publish"))
        self.assertEqual(built - bundled, {"example-leases"})
        self.assertEqual(bundled, published)

    def test_invalid_inventory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Copy only metadata, not targets or sources.
            for path in [plugins.ROOT / "scripts/plugins.json", *plugins.ROOT.glob("plugins/*/Cargo.toml"), *plugins.ROOT.glob("tests/plugins/*/Cargo.toml"), plugins.ROOT / "sdk/rust/Cargo.toml", plugins.ROOT / "sdk/go/examples/blocklist/main.go"]:
                dest = root / path.relative_to(plugins.ROOT)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest)
            path = root / "scripts/plugins.json"
            original = json.loads(path.read_text())
            for mutate in (
                lambda d: d["plugins"].append(d["plugins"][0].copy()),
                lambda d: d["plugins"].pop(),
                lambda d: d["plugins"][0].update(bundle="yes"),
                lambda d: d["plugins"][0].update(bundle=False),
                lambda d: d["rust_fixtures"].pop(),
            ):
                data = json.loads(json.dumps(original))
                mutate(data)
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    plugins.load(root)

    def test_bundle_staging_excludes_unselected_and_rejects_stale_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, output = Path(tmp) / "source", Path(tmp) / "bundle"
            source.mkdir()
            data = plugins.load()
            for name in [*plugins.selected(data, "build"), "go-blocklist", "hotprobe"]:
                (source / f"{name}.wasm").write_bytes(name.encode())
            names = plugins.selected(data, "bundle")
            subprocess.run([
                sys.executable, str(plugins.ROOT / "scripts/plugins.py"), "stage",
                "--group", "bundle", "--source", str(source), "--output", str(output),
            ], check=True, cwd=plugins.ROOT)
            self.assertEqual({p.stem for p in output.iterdir()}, set(names))
            for name in names:
                self.assertEqual((output / f"{name}.wasm").read_bytes(), name.encode())
            with self.assertRaises(ValueError):
                plugins.stage(source, output, names)

    def test_build_stops_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp, patch("plugins.subprocess.run", side_effect=subprocess.CalledProcessError(1, "cargo")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                plugins.build(Path(tmp), ["first", "second"], Path(tmp) / "out")
            self.assertEqual(run.call_count, 1)

    def test_hyphenated_artifact_is_copied(self):
        with tempfile.TemporaryDirectory() as tmp, patch("plugins.subprocess.run"):
            root = Path(tmp)
            artifact = root / "plugins/test-plugin/target" / plugins.TARGET / "release/warren_plugin_test_plugin.wasm"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b"component")
            plugins.build(root, ["test-plugin"], root / "out")
            self.assertEqual((root / "out/test-plugin.wasm").read_bytes(), b"component")


if __name__ == "__main__":
    unittest.main()
