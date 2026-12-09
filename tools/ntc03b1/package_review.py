"""Build a scoped, local NTC-03B1 review archive; no Git staging or network."""

import argparse
import hashlib
import importlib.util
from pathlib import Path
import stat
import time
import zipfile


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ntc03b1_review_harness", Path(__file__).with_name("harness.py"))
HARNESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)
FILES = (
    "tools/ntc03b1/harness.py",
    "tools/ntc03b1/package_review.py",
    "tools/ntc03b1/README.md",
    "tests/native_endpoint/test_ntc03b1.py",
    "blue-team/native-endpoint/README.md",
    "docs/decisions.md",
    "docs/verification.md",
    "docs/PROJECT_STATE.md",
)


def build(smoke, pilot, output):
    sidecar = output.with_suffix(output.suffix + ".sha256")
    if output.exists() or output.is_symlink() or sidecar.exists() or sidecar.is_symlink():
        raise ValueError("review archive or sidecar already exists")
    expected_head = HARNESS.provenance(time.monotonic() + 5)["git_head"]
    entries = {}
    for name in FILES:
        path = ROOT / name
        if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > HARNESS.ARTIFACT_LIMIT:
            raise ValueError("oversized review source: " + name)
        entries[name] = path.read_bytes()
    for profile, path in (("smoke", smoke), ("pilot", pilot)):
        if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > HARNESS.ARTIFACT_LIMIT:
            raise ValueError("oversized " + profile + " report")
        with path.open("rb") as stream:
            raw = stream.read(HARNESS.ARTIFACT_LIMIT + 1)
        HARNESS.validate_evidence(raw, profile, expected_head=expected_head)
        entries["evidence/" + profile + ".json"] = raw
    manifest = "".join(hashlib.sha256(raw).hexdigest() + "  " + name + "\n"
                       for name, raw in sorted(entries.items())).encode("ascii")
    entries["SHA256SUMS"] = manifest
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(entries.items()):
            archive.writestr(name, raw)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    with sidecar.open("x", encoding="ascii") as stream:
        stream.write(digest + "  " + output.name + "\n")
    return digest, len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", type=Path, required=True)
    parser.add_argument("--pilot", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    digest, count = build(args.smoke, args.pilot, args.output)
    print(f"{args.output}: {count} entries, SHA-256 {digest}")


if __name__ == "__main__":
    main()
