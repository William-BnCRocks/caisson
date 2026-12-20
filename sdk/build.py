"""Build local SDK packages from a clean source copy. No registry publication."""
from importlib.metadata import version
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SDK = Path(__file__).resolve().parent


def run(*args, cwd, env=None):
    subprocess.run(args, cwd=cwd, env=env, check=True, timeout=120)


def build(out, scratch):
    scratch.mkdir(parents=True, exist_ok=True)
    if version("flit_core") != "3.12.0":
        raise SystemExit("Install sdk/build-requirements.txt in a dedicated virtual environment.")
    run(sys.executable, "-I", SDK.parent / "tools/generate_clients.py", "--check", cwd=scratch)
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit("Choose an empty directory for the two packages.")
    for name in ("compiler", "python", "typescript"):
        shutil.copytree(SDK / name, scratch / name,
                        ignore=shutil.ignore_patterns("__pycache__", "node_modules", "dist"))
    for name in ("python", "typescript"):
        shutil.copyfile(SDK.parent / "LICENSE", scratch / name / "LICENSE")

    # Install just the locked compiler outside the repo. Neither package
    # includes an MCP implementation, the compiler, or a runtime dependency.
    npm = shutil.which("npm")
    if not npm:
        raise SystemExit("Install Node.js with npm to build the TypeScript package.")
    run(npm, "ci", "--ignore-scripts", "--no-fund", "--no-audit", "--include=dev",
        "--registry=https://registry.npmjs.org", cwd=scratch / "compiler")
    tsc = scratch / "compiler/node_modules/typescript/bin/tsc"
    run("node", tsc, "-p", "tsconfig.json", cwd=scratch / "typescript")
    # npm records file modes. Normalize only the disposable copies of public
    # files so restrictive checkout permissions and umasks produce the same tar.
    package = scratch / "typescript"
    for path in (package / "package.json", package / "README.md", package / "LICENSE",
                 *(package / "dist").iterdir()):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"unexpected npm input: {path.name}")
        path.chmod(0o644)
    run(npm, "pack", "--offline", "--ignore-scripts", "--pack-destination", out, cwd=package)
    # File mtimes vary across checkouts. Use the ZIP epoch unless the caller
    # supplies the release timestamp.
    env = os.environ.copy()
    env.setdefault("SOURCE_DATE_EPOCH", "315532800")
    run(sys.executable, "-I", "-m", "pip", "wheel", "--no-build-isolation", "--no-deps",
        "--no-index", "--no-cache-dir", "--wheel-dir", out, ".", cwd=scratch / "python", env=env)
    return tsc


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 sdk/build.py EMPTY_OUTPUT_DIRECTORY")
    with tempfile.TemporaryDirectory() as directory:
        build(Path(sys.argv[1]).resolve(), Path(directory))
