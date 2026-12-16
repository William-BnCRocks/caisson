"""Run with Python 3 and the path to a prebuilt caisson executable."""
from pathlib import Path
import subprocess
import sys
import tempfile


def main(binary):
    executable = str(Path(binary).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="caisson-example-") as directory:
        def run(*args):
            return subprocess.run(
                [executable, *args], cwd=directory, check=True,
                stdout=subprocess.PIPE, timeout=30,
            ).stdout

        print(run("check").decode(), end="")
        # Keep the disposable identity in the temporary directory.
        generated = subprocess.run(
            [executable, "keygen", "-o", "identity.txt"], cwd=directory,
            check=True, capture_output=True, timeout=30,
        )
        label, sep, recipient = generated.stderr.decode().strip().partition(": ")
        if not sep or label != "Public key" or not recipient.startswith("age1pq1"):
            raise SystemExit("Expected a public recipient from keygen")
        sample = b"Hello from Caisson!\n"
        Path(directory, "sample.txt").write_bytes(sample)
        run("seal", "-r", recipient, "-i", "sample.txt", "-o", "sample.age")
        print(run("inspect", "--strict", "sample.age").decode(), end="")
        recovered = run("unseal", "-k", "identity.txt", "-i", "sample.age")
        if recovered != sample:
            raise SystemExit("Round trip failed")
        print("Round trip OK")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 quickstart.py PATH_TO_CAISSON")
    main(sys.argv[1])
