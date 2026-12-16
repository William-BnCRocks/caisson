"""Build a distributable archive from zig-out, then test the extracted copy."""
import hashlib
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile


def package(target):
    manifest = Path("build.zig.zon").read_text(encoding="utf-8")
    version = re.search(r'\.version = "([0-9.]+)"', manifest)[1]
    system = {"linux": "linux", "darwin": "macos", "win32": "windows"}.get(sys.platform)
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    if system is None or target != f"{arch}-{system}":
        raise SystemExit(f"Native smoke test requires {target}, got {machine} on {sys.platform}")
    windows = system == "windows"
    exe = "caisson.exe" if windows else "caisson"
    folder = f"caisson-v{version}-{target}"
    dist = Path("dist").resolve()
    dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp, folder)
        stage.mkdir()
        shutil.copy2(Path("zig-out/bin", exe), stage)
        for source in ("LICENSE", "README.md", "SECURITY.md", "examples/quickstart.py"):
            shutil.copy2(source, stage)
        archive = Path(shutil.make_archive(
            str(dist / folder), "zip" if windows else "gztar", tmp, folder,
        ))
        clean = Path(tmp, "clean install")
        shutil.unpack_archive(archive, clean)
        root = clean / folder
        binary = root / exe
        if subprocess.check_output([binary, "--version"]).strip() != f"caisson {version}".encode():
            raise SystemExit("Package version mismatch")
        output = subprocess.check_output([binary, "check"], cwd=root)
        if f"({target})".encode() not in output or b"X-Wing round trip: OK" not in output:
            raise SystemExit(f"Unexpected target or check output: {output!r}")
        for argument, expected in [("--unknown", b"InvalidCheckArguments"), ("--require-https", b"HttpsDisabled")]:
            result = subprocess.run([binary, "check", argument], cwd=root, capture_output=True)
            if result.returncode != 1 or expected not in result.stderr:
                raise SystemExit(f"Unexpected check result for {argument}: {result}")
        subprocess.run([sys.executable, root / "quickstart.py", binary], cwd=root, check=True)
    print(hashlib.sha256(archive.read_bytes()).hexdigest(), archive.name)


if __name__ == "__main__":
    package(sys.argv[1])
