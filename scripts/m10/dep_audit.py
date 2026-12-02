"""Dependency vulnerability gate (release check step 0). Offline; fail-closed.

Every package Sentinel locks (runtime and dev in `uv.lock`, build in `licenses/build-lock.txt`) is checked
against the PyPI advisories of a pinned OSV snapshot (D-29). The snapshot is trusted only through its
manifest: the manifest's SHA-256 must equal the pin, and the PyPI archive's SHA-256 must equal the
manifest entry. Any affected package, or any problem with the snapshot, refuses the release.

The snapshot is a point in time: advisories published after it are not seen. Dependabot alerts on the
public repository cover the time between snapshots.

Usage: python scripts/m10/dep_audit.py ROOT OSV_DB_DIR MANIFEST_SHA256
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import tomllib
import zipfile
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

PYPI_ARCHIVE = "osv-scalibr/PyPI/all.zip"
MANIFEST = "snapshot-manifest.json"
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_ADVISORY_BYTES = 4 * 1024 * 1024


class SnapshotError(Exception):
    """The OSV snapshot can't be trusted or read; the gate refuses (never a pass)."""


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def locked_packages(root: Path) -> dict[str, str]:
    """{normalised name: version} for every locked third-party package (runtime, dev and build)."""
    lock = tomllib.loads((root / "uv.lock").read_text())
    out: dict[str, str] = {}
    for p in lock.get("package", []):
        src = p.get("source", {})
        if "editable" in src or "virtual" in src:  # Sentinel itself
            continue
        out[normalise(p["name"])] = p["version"]
    for line in (root / "licenses" / "build-lock.txt").read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)", line)
        if m:
            out[normalise(m.group(1))] = m.group(2)
    if not out:
        raise SnapshotError("no locked packages found")
    return out


def _sha256(path: Path, limit: int) -> str:
    h, n = hashlib.sha256(), 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            n += len(chunk)
            if n > limit:
                raise SnapshotError(f"{path.name} exceeds {limit} bytes")
            h.update(chunk)
    return h.hexdigest()


def pypi_archive(db: Path, manifest_sha256: str) -> Path:
    """The verified PyPI advisory archive of a pinned snapshot."""
    m = db / MANIFEST
    if db.is_symlink() or not db.is_dir() or m.is_symlink() or not m.is_file():
        raise SnapshotError("OSV snapshot or its manifest is missing")
    raw = m.read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise SnapshotError("OSV snapshot manifest does not match its pin")
    try:
        entries = [e for e in json.loads(raw)["files"] if e.get("path") == PYPI_ARCHIVE]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SnapshotError("OSV snapshot manifest is invalid") from exc
    if len(entries) != 1:
        raise SnapshotError(f"OSV snapshot manifest must list {PYPI_ARCHIVE} exactly once")
    archive = db / PYPI_ARCHIVE
    if archive.is_symlink() or not archive.is_file():
        raise SnapshotError(f"{PYPI_ARCHIVE} is missing")
    if _sha256(archive, MAX_ARCHIVE_BYTES) != entries[0].get("sha256"):
        raise SnapshotError(f"{PYPI_ARCHIVE} does not match the manifest")
    return archive


def _in_range(version: str, events: list[dict[str, Any]]) -> bool:
    try:
        v = Version(version)
        introduced, hit = None, False
        for e in events:  # OSV ECOSYSTEM ranges: ordered introduced / fixed / last_affected events
            if "introduced" in e:
                introduced = Version("0") if e["introduced"] == "0" else Version(e["introduced"])
                hit = v >= introduced
            elif "fixed" in e and introduced is not None and v >= Version(e["fixed"]):
                hit = False
            elif "last_affected" in e and introduced is not None and v > Version(e["last_affected"]):
                hit = False
        return hit
    except InvalidVersion:
        return False


def affected(archive: Path, packages: dict[str, str]) -> list[dict[str, str]]:
    """Advisories (not withdrawn) that list a locked package's exact version or cover it by a range."""
    found: dict[tuple[str, str], dict[str, str]] = {}
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            if info.file_size > MAX_ADVISORY_BYTES:
                raise SnapshotError(f"advisory {info.filename} is implausibly large")
            try:
                adv = json.loads(z.read(info))
            except ValueError as exc:
                raise SnapshotError(f"advisory {info.filename} is not JSON") from exc
            if adv.get("withdrawn"):
                continue
            for aff in adv.get("affected", []):
                pkg = aff.get("package", {})
                if pkg.get("ecosystem") != "PyPI":
                    continue
                name = normalise(str(pkg.get("name", "")))
                version = packages.get(name)
                if version is None:
                    continue
                hit = version in aff.get("versions", []) or any(
                    _in_range(version, r.get("events", []))
                    for r in aff.get("ranges", [])
                    if r.get("type") == "ECOSYSTEM"
                )
                if hit:
                    found[(name, adv["id"])] = {
                        "package": name,
                        "version": version,
                        "id": str(adv["id"]),
                        "summary": str(adv.get("summary", ""))[:200],
                    }
    return sorted(found.values(), key=lambda f: (f["package"], f["id"]))


def audit(root: Path, db: Path, manifest_sha256: str) -> dict[str, Any]:
    packages = locked_packages(root)
    hits = affected(pypi_archive(db, manifest_sha256), packages)
    return {"status": "clean" if not hits else "affected", "packages": len(packages), "affected": hits}


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        result = audit(Path(argv[0]), Path(argv[1]), argv[2])
    except SnapshotError as exc:
        print(f"dependency audit refused: {exc}", file=sys.stderr)
        return 5
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "clean" else 5


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
