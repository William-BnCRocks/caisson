"""Run on a clean checkout before Zig resolves any optional packages."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import os

import public_deps as gate


class PackagePolicy(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in gate.MANIFESTS:
            dest = self.root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(Path(name).read_bytes())

    def test_changed_manifest(self):
        gate.verify(self.root, "default")
        manifest = self.root / "build.zig.zon"
        manifest.write_bytes(manifest.read_bytes().replace(b"/sluice/", b"/example/"))
        with self.assertRaisesRegex(SystemExit, "manifest"):
            gate.verify(self.root, "default")

    def test_unreviewed_example(self):
        folder = self.root / "examples" / "another"
        folder.mkdir()
        (folder / "build.zig.zon").touch()
        with self.assertRaisesRegex(SystemExit, "manifest"):
            gate.verify(self.root, "default")

    def test_sdk_build_inputs(self):
        for name in (path for path in gate.MANIFESTS if path.startswith("sdk/")):
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with self.assertRaisesRegex(SystemExit, "manifest"):
                    gate.verify(self.root, "default")
                path.write_bytes(original)

    def test_unexpected_sdk_dependency_sources(self):
        extra = self.root / "sdk" / "additional"
        extra.mkdir()
        for name in ("pyproject.toml", "requirements.txt", "package.json", ".npmrc", "npm-shrinkwrap.json"):
            with self.subTest(name=name):
                (extra / name).touch()
                with self.assertRaisesRegex(SystemExit, "manifest"):
                    gate.verify(self.root, "default")
                (extra / name).unlink()

    def test_unreadable_subtree_fails_closed(self):
        blocked = self.root / "examples" / "unreadable"
        (blocked / "zig-pkg" / "unreviewed").mkdir(parents=True)
        scan = os.scandir

        def scan_or_error(path):
            if path == blocked:
                raise PermissionError(path)
            return scan(path)

        with patch.object(os, "scandir", scan_or_error):
            with self.assertRaises(PermissionError):
                gate.verify(self.root, "default")

    def test_manifest_exclusions_do_not_hide_packages(self):
        for name in (".git", ".zig-cache", "zig-out"):
            with self.subTest(name=name):
                folder = self.root / "examples" / "another" / name
                folder.mkdir(parents=True)
                (folder / "build.zig.zon").touch()
                gate.verify(self.root, "default")
                package = folder / "zig-pkg" / "unreviewed"
                package.mkdir(parents=True)
                with self.assertRaisesRegex(SystemExit, "unreviewed"):
                    gate.verify(self.root, "default")
                package.rmdir()

    def test_package_container_must_be_directory(self):
        (self.root / "zig-pkg").touch()
        with self.assertRaisesRegex(SystemExit, "Expected package directory"):
            gate.verify(self.root, "default")

    def test_unexpected_transitive_package(self):
        for package in gate.PROFILES["https"]:
            (self.root / "zig-pkg" / package).mkdir(parents=True)
        gate.verify(self.root, "https")
        with self.assertRaisesRegex(SystemExit, "graph difference"):
            gate.verify(self.root, "default")
        (self.root / "zig-pkg" / gate.SLUICE / "zig-pkg" / "unreviewed").mkdir(parents=True)
        with self.assertRaisesRegex(SystemExit, "unreviewed"):
            gate.verify(self.root, "https")


if __name__ == "__main__":
    unittest.main()
