"""Check the reviewed Zig graph and SDK manifests (Python 3.9+)."""
import argparse
import hashlib
import os
from pathlib import Path


# Review the complete manifest, including URLs, lazy dependencies and local paths,
# before changing a digest. All shipped targets are headless. No UI dependencies.
MANIFESTS = {
    "build.zig.zon": "211e83b7f7bcc53cad89d6feb0c1ea53ad45aee6d403bc1c112f594019bab134",
    "examples/consumer_smoke/build.zig.zon": "644167799a4ef07a88a45791abf08940c654a48f94718b261c7ec82a068e0774",
    # SDK builds use only flit_core and TypeScript. Neither ships a runtime dependency.
    "sdk/build-requirements.txt": "a00091e8ad959114008465bfa6a2198dade3e7af6d925ec817ee3d1a96d36d69",
    "sdk/compiler/package-lock.json": "461300dd66fde90094b5442f87e751ee5b6b3601e8f85aef0baf83cd2693d2cc",
    "sdk/compiler/package.json": "39cbc45c6f5ca71c6a1bddad15b7e4892729a6cdd83b18d68b3e0b8048588d10",
    "sdk/python/pyproject.toml": "894f4d1753102220df3603abd32af42aeef126e54182db192767a75fb46d8049",
    "sdk/typescript/package.json": "cda061dff035c1aab553be3f41bb8821f7d48944dfe5a31180e430b04e4f864e",
    "sdk/typescript/tsconfig.json": "64a1a89c5f578fdf6d30244245a99b3d56ed69115b672788d70e11e1fa8f1de7",
}

SDK_MANIFESTS = {
    "pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "Pipfile.lock", "uv.lock", "poetry.lock",
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "tsconfig.json", ".npmrc",
    "yarn.lock", "pnpm-lock.yaml",
}

# Zig verifies the content IDs in the pinned manifests. Check the actual resolved
# packages as well, including transitive dependencies, without trusting aliases.
SINEBAR = "sinebar-0.1.0-X9PGUZVJCwCBFnPInKTPe68JhRE5IL7-TOsySPr80kKC"
SLUICE = "sluice-0.3.0-ZuzMs5MqKwAcJWmrFGY_G5QH3NFeKOIoU9ZOXwNucfjP"
ZTLS = "ztls-0.3.0-kXOuzj8SDAB7mQ_mZkFaaacBRjQeumq5V_ijzOmmEaF_"
AWS_LC = "N-V-__8AAE0N8hJ-yPwU2dYxwjVeQQ_kykYVjkm_BxpoLzF2"
PROFILES = {
    "default": set(),
    "https": {SLUICE, ZTLS, AWS_LC},
    "all": {SLUICE, ZTLS, AWS_LC, SINEBAR},
}


MANIFEST_EXCLUSIONS = {".git", ".zig-cache", "zig-out", "zig-pkg"}


def entries(root):
    # scandir and stat propagate permission and I/O errors. Never follow links
    # outside the checkout or accept an ambiguous package directory.
    with os.scandir(root) as children:
        for child in children:
            path = Path(child.path)
            if child.is_symlink():
                raise SystemExit(f"Unexpected source symlink: {path}")
            yield path
            if child.is_dir(follow_symlinks=False):
                yield from entries(path)


def verify(root, profile):
    manifests = {}
    resolved = set()
    for path in entries(root):
        relative = path.relative_to(root)
        # Exclusions apply only to manifests. Inspect package trees everywhere.
        sdk_file = relative.parts[0] == "sdk" and (
            path.name in SDK_MANIFESTS or path.name.endswith("requirements.txt")
        )
        if sdk_file or (path.name == "build.zig.zon" and MANIFEST_EXCLUSIONS.isdisjoint(relative.parts)):
            manifests[relative.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        if path.name == "zig-pkg" and not path.is_dir():
            raise SystemExit(f"Expected package directory: {path}")
        if path.parent.name == "zig-pkg":
            if not path.is_dir():
                raise SystemExit(f"Unexpected package entry: {path}")
            resolved.add(path.name)
    for name in sorted(set(MANIFESTS) | set(manifests)):
        if manifests.get(name) != MANIFESTS.get(name):
            raise SystemExit(f"Unreviewed or missing package manifest: {name}")
    if resolved != PROFILES[profile]:
        raise SystemExit(f"Unexpected {profile} package graph difference: {sorted(resolved ^ PROFILES[profile])}")
    print(f"Reviewed {profile} graph: {len(manifests)} manifests, {len(resolved)} external Zig packages")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PROFILES)
    verify(Path.cwd(), parser.parse_args().profile)
