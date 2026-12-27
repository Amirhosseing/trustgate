#!/usr/bin/env python3
"""Generate CycloneDX 1.5 JSON SBOMs for release archives (stdlib only).

Usage:
  python3 scripts/make-sbom.py --dist DIR --tool "TrustGate" --version "0.3.0" \
      [--timestamp "2026-12-26T00:00:00Z"] [--binary trustgate]

For each dist/*.tar.gz and dist/*.zip archive, every regular file member is
hashed (SHA-256) and recorded in dist/<archive>.cdx.json. Finally
dist/checksums.txt is rewritten from scratch to cover all archives and SBOMs.
Archives are only read, never extracted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, Tuple

SBOM_TOOL = {
    "type": "application",
    "name": "agentsec-make-sbom",
    "version": "1.0.0",
}
ARCHIVE_SUFFIXES = (".tar.gz", ".zip")
CHUNK_SIZE = 1024 * 1024


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX 1.5 JSON SBOMs for release archives."
    )
    parser.add_argument("--dist", required=True, help="directory containing release archives")
    parser.add_argument("--tool", required=True, help="tool display name (e.g. TrustGate)")
    parser.add_argument("--version", required=True, help="release version (semver, without leading v)")
    parser.add_argument("--timestamp", default=None, help="RFC3339 timestamp for metadata.timestamp")
    parser.add_argument(
        "--binary",
        default=None,
        help="main executable basename (defaults to the lowercased --tool value)",
    )
    return parser.parse_args(argv)


def resolve_timestamp(value: str | None) -> str:
    if value:
        text = value.strip()
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise SystemExit(f"error: --timestamp must be RFC3339, got {value!r}: {exc}")
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch:
        try:
            seconds = int(epoch)
        except ValueError:
            raise SystemExit(f"error: SOURCE_DATE_EPOCH must be an integer, got {epoch!r}")
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_stream(stream) -> Tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def normalize_member_path(name: str) -> str:
    path = name.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def iter_tar_members(archive: Path) -> Iterator[Tuple[str, object]]:
    with tarfile.open(archive, "r:*") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            with handle:
                yield member.name, handle


def iter_zip_members(archive: Path) -> Iterator[Tuple[str, object]]:
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:  # skip symlinks
                continue
            with zf.open(info, "r") as handle:
                yield info.filename, handle


def archive_components(
    archive: Path, tool: str, version: str, binary: str
) -> list[dict]:
    archive_name = archive.name
    if archive_name.endswith(".tar.gz"):
        iterator: Iterable[Tuple[str, object]] = iter_tar_members(archive)
    elif archive_name.endswith(".zip"):
        iterator = iter_zip_members(archive)
    else:
        raise ValueError(f"unsupported archive type: {archive_name}")

    executable_names = {binary, binary + ".exe"}
    components: list[dict] = []
    for raw_path, handle in iterator:
        digest, size = hash_stream(handle)
        path = normalize_member_path(raw_path)
        basename = posixpath.basename(path)
        is_executable = basename in executable_names
        components.append(
            {
                "type": "application" if is_executable else "file",
                "name": basename or path,
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "properties": [
                    {"name": "archive", "value": archive_name},
                    {"name": "path", "value": path},
                    {"name": "size_bytes", "value": str(size)},
                ],
            }
        )
    components.sort(key=lambda c: (archive_name, c["properties"][1]["value"]))
    return components


def archive_stem(name: str) -> str:
    for suffix in ARCHIVE_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    raise ValueError(f"not a release archive: {name}")


def list_archives(dist: Path) -> list[Path]:
    archives = [
        p
        for p in dist.iterdir()
        if p.is_file() and p.name.endswith(ARCHIVE_SUFFIXES)
    ]
    return sorted(archives, key=lambda p: p.name)


def write_text(path: Path, text: str) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_checksums(dist: Path) -> None:
    names = sorted(
        p.name
        for p in dist.iterdir()
        if p.is_file()
        and (
            p.name.endswith(ARCHIVE_SUFFIXES)
            or p.name.endswith(".cdx.json")
        )
    )
    lines = [f"{sha256_file(dist / name)}  {name}" for name in names]
    write_text(dist / "checksums.txt", "".join(line + "\n" for line in lines))


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    dist = Path(args.dist)
    if not dist.is_dir():
        raise SystemExit(f"error: dist directory not found: {dist}")

    timestamp = resolve_timestamp(args.timestamp)
    binary = args.binary or args.tool.lower()
    archives = list_archives(dist)
    if not archives:
        raise SystemExit(f"error: no .tar.gz or .zip archives found in {dist}")

    written = 0
    for archive in archives:
        components = archive_components(archive, args.tool, args.version, binary)
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": {"components": [SBOM_TOOL]},
                "component": {
                    "type": "application",
                    "name": args.tool,
                    "version": args.version,
                },
            },
            "components": components,
        }
        out_path = dist / f"{archive_stem(archive.name)}.cdx.json"
        write_text(out_path, json.dumps(sbom, indent=2, sort_keys=True) + "\n")
        written += 1
        print(f"sbom: {out_path.name} ({len(components)} components)")

    write_checksums(dist)
    print(f"checksums: {dist / 'checksums.txt'} ({len(archives)} archives, {written} SBOMs)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
