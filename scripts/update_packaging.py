#!/usr/bin/env python3
"""Update TrustGate Homebrew, Scoop and winget manifests from checksums.txt.

Usage:
  python3 scripts/update_packaging.py --version 0.3.0 --checksums dist/checksums.txt
  python3 scripts/update_packaging.py --version 0.3.0 --checksums checksums.txt --repo . --check
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
FORMULA_REL = Path("Formula") / "trustgate.rb"
BUCKET_REL = Path("bucket") / "trustgate.json"
WINGET_REL = Path("packaging") / "winget" / "Amirhosseing.TrustGate.yaml"
REPO = "Amirhosseing/trustgate"
TOOL = "trustgate"

ASSETS = [
    "trustgate_{v}_darwin_amd64.tar.gz",
    "trustgate_{v}_darwin_arm64.tar.gz",
    "trustgate_{v}_linux_amd64.tar.gz",
    "trustgate_{v}_linux_arm64.tar.gz",
    "trustgate_{v}_windows_amd64.zip",
]
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            digest, name = parts[0].lower(), parts[-1].lstrip("*")
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                sums[name] = digest
    return sums


def render_formula(current: str, version: str, sums: dict[str, str]) -> str:
    out = current
    out = re.sub(r'(?m)^(\s*version\s+)"[^"]+"', rf'\g<1>"{version}"', out)
    out = re.sub(r"(releases/download/)v[^/]+/", rf"\g<1>v{version}/", out)
    out = re.sub(
        r"trustgate_[0-9A-Za-z.+-]+_((?:darwin|linux)_(?:amd64|arm64)\.tar\.gz)",
        rf"trustgate_{version}_\1",
        out,
    )
    out = re.sub(r'"trustgate [0-9A-Za-z.+-]+"', f'"trustgate {version}"', out)
    lines = out.splitlines()
    for i, line in enumerate(lines):
        match = re.search(r'releases/download/v[^/]+/(trustgate_[^"]+)"', line)
        if match and i + 1 < len(lines) and "sha256" in lines[i + 1]:
            asset = match.group(1)
            if asset not in sums:
                raise SystemExit(f"missing checksum for {asset}")
            lines[i + 1] = re.sub(
                r'sha256 "[0-9a-f]{64}"', f'sha256 "{sums[asset]}"', lines[i + 1]
            )
    return "\n".join(lines) + "\n"


def render_bucket(current: str, version: str, sums: dict[str, str]) -> str:
    data = json.loads(current)
    asset = f"{TOOL}_{version}_windows_amd64.zip"
    if asset not in sums:
        raise SystemExit(f"missing checksum for {asset}")
    data["version"] = version
    arch = data.setdefault("architecture", {})
    entry = arch.setdefault("64bit", {})
    entry["url"] = f"https://github.com/{REPO}/releases/download/v{version}/{asset}"
    entry["hash"] = sums[asset]
    data["extract_dir"] = f"{TOOL}_{version}_windows_amd64"
    autoupdate = data.setdefault("autoupdate", {})
    autoupdate["url"] = (
        f"https://github.com/{REPO}/releases/download/v$version/"
        f"{TOOL}_$version_windows_amd64.zip"
    )
    autoupdate["extract_dir"] = f"{TOOL}_$version_windows_amd64"
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_winget(current: str, version: str, sums: dict[str, str]) -> str:
    out: list[str] = []
    pending_asset = ""
    for line in current.splitlines():
        stripped = line.lstrip()
        indent = line[: len(line) - len(stripped)]
        if stripped.startswith("PackageVersion:"):
            line = f"{indent}PackageVersion: {version}"
        elif "releases/download/v" in line and TOOL + "_" in line:
            line = re.sub(r"releases/download/v[^/]+/", f"releases/download/v{version}/", line)
            line = re.sub(
                rf"{TOOL}_[0-9A-Za-z.+-]+_(windows_)", rf"{TOOL}_{version}_\1", line
            )
            if "InstallerUrl:" in line:
                pending_asset = line.strip().split("/")[-1].strip('"')
        elif "RelativeFilePath:" in line:
            line = re.sub(
                rf"({TOOL}_)[0-9A-Za-z.+-]+_(windows_[^/\s]+/trustgate\.exe)",
                rf"\g<1>{version}_\g<2>",
                line,
            )
        elif stripped.startswith("InstallerSha256:") and pending_asset:
            if pending_asset not in sums:
                raise SystemExit(f"missing checksum for {pending_asset}")
            line = f"{indent}InstallerSha256: {sums[pending_asset]}"
            pending_asset = ""
        out.append(line)
    return "\n".join(out) + "\n"


def update_manifest(
    root: Path, rel: Path, renderer, version: str, sums: dict[str, str], check: bool
) -> tuple[bool, bool]:
    path = root / rel
    if not path.is_file():
        print(f"missing manifest: {path}", file=sys.stderr)
        return False, False
    current = path.read_text(encoding="utf-8")
    updated = renderer(current, version, sums)
    if current == updated:
        print(f"up to date: {rel.as_posix()}")
        return True, False
    if check:
        print(f"{rel.as_posix()} is out of date for v{version}", file=sys.stderr)
        return False, True
    path.write_text(updated, encoding="utf-8", newline="\n")
    print(f"updated {rel.as_posix()} for v{version}")
    return True, True


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Update TrustGate packaging manifests from checksums.txt."
    )
    parser.add_argument("--version", required=True, help="release version without leading v")
    parser.add_argument("--checksums", required=True, type=Path, help="path to checksums.txt")
    parser.add_argument(
        "--repo",
        type=Path,
        default=DEFAULT_ROOT,
        help="repository root containing Formula/, bucket/ and packaging/ (default: repo root)",
    )
    parser.add_argument(
        "--check", action="store_true", help="verify manifests are current without writing"
    )
    args = parser.parse_args()

    version = args.version.strip().lstrip("v")
    if not SEMVER_RE.match(version):
        print(f"invalid version: {args.version!r}", file=sys.stderr)
        return 2
    if not args.checksums.is_file():
        print(f"checksums file not found: {args.checksums}", file=sys.stderr)
        return 2
    sums = parse_checksums(args.checksums)
    missing = [asset.format(v=version) for asset in ASSETS if asset.format(v=version) not in sums]
    if missing:
        print("checksums file is missing: " + ", ".join(missing), file=sys.stderr)
        return 2

    root = args.repo.resolve()
    all_ok = True
    for rel, renderer in (
        (FORMULA_REL, render_formula),
        (BUCKET_REL, render_bucket),
        (WINGET_REL, render_winget),
    ):
        ok, _ = update_manifest(root, rel, renderer, version, sums, args.check)
        all_ok = all_ok and ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
