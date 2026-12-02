"""Release check step 0: the dependency vulnerability gate (scripts/m10/dep_audit.py).

Synthetic OSV snapshots only; the real pinned snapshot is used by the release procedure, not by CI.
Regression: on 2026-11-15 the locked cryptography 46.0.7 had three HIGH advisories that no gate caught.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "m10"))
dep_audit = importlib.import_module("dep_audit")


def advisory(
    aid: str, name: str, *, versions: list[str] | None = None, ranges: Any = None, **kw: Any
) -> dict:
    aff: dict[str, Any] = {"package": {"ecosystem": kw.pop("ecosystem", "PyPI"), "name": name}}
    if versions is not None:
        aff["versions"] = versions
    if ranges is not None:
        aff["ranges"] = [{"type": "ECOSYSTEM", "events": ranges}]
    return {"id": aid, "summary": f"{aid} summary", "affected": [aff], **kw}


def snapshot(root: Path, advisories: list[dict]) -> tuple[Path, str]:
    db = root / "osv-db"
    (db / "osv-scalibr" / "PyPI").mkdir(parents=True)
    archive = db / dep_audit.PYPI_ARCHIVE
    with zipfile.ZipFile(archive, "w") as z:
        for a in advisories:
            z.writestr(f"{a['id']}.json", json.dumps(a))
    manifest = {
        "files": [
            {"path": dep_audit.PYPI_ARCHIVE, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
        ]
    }
    raw = json.dumps(manifest).encode()
    (db / dep_audit.MANIFEST).write_bytes(raw)
    return db, hashlib.sha256(raw).hexdigest()


def test_locked_packages_cover_runtime_dev_and_build_but_not_sentinel():
    pk = dep_audit.locked_packages(ROOT)
    assert {"cryptography", "cffi", "pycparser", "pytest", "hatchling"} <= set(pk)
    assert "sentinel-audit" not in pk
    assert int(pk["cryptography"].split(".")[0]) >= 51  # the upgrade that closed the 2026 advisories


PK = {"cryptography": "46.0.7", "pytest": "9.2.0", "cffi": "2.1.1"}


@pytest.mark.parametrize(
    ("adv", "hit"),
    [
        (advisory("A-1", "cryptography", versions=["46.0.7"]), True),
        (advisory("A-2", "cryptography", ranges=[{"introduced": "0"}, {"fixed": "48.0.1"}]), True),
        (
            advisory("A-3", "cryptography", ranges=[{"introduced": "44.0.0"}, {"last_affected": "46.0.7"}]),
            True,
        ),
        (advisory("A-4", "cryptography", ranges=[{"introduced": "0"}, {"fixed": "46.0.7"}]), False),
        (advisory("A-5", "cryptography", ranges=[{"introduced": "47.0.0"}]), False),
        (advisory("A-6", "Cryptography", versions=["46.0.7"]), True),  # PEP 503 name normalisation
        (advisory("A-7", "cryptography", versions=["46.0.7"], withdrawn="2026-01-01T00:00:00Z"), False),
        (advisory("A-8", "cryptography", versions=["46.0.7"], ecosystem="npm"), False),
        (advisory("A-9", "pytest", ranges=[{"introduced": "0"}, {"fixed": "9.0.3"}]), False),
        (advisory("A-10", "unlocked-package", versions=["1.0"]), False),
    ],
)
def test_affected_matches_exact_versions_and_ecosystem_ranges(tmp_path, adv, hit):
    db, pin = snapshot(tmp_path, [adv])
    found = dep_audit.affected(dep_audit.pypi_archive(db, pin), PK)
    assert [f["id"] for f in found] == ([adv["id"]] if hit else [])


@pytest.mark.parametrize("damage", ["manifest_pin", "archive_bytes", "archive_missing", "manifest_missing"])
def test_an_untrusted_snapshot_refuses(tmp_path, damage):
    db, pin = snapshot(tmp_path, [advisory("A-1", "cryptography", versions=["1"])])
    if damage == "manifest_pin":
        pin = "0" * 64
    elif damage == "archive_bytes":
        (db / dep_audit.PYPI_ARCHIVE).write_bytes(b"PK\x05\x06" + b"\0" * 18)
    elif damage == "archive_missing":
        (db / dep_audit.PYPI_ARCHIVE).unlink()
    else:
        (db / dep_audit.MANIFEST).unlink()
    with pytest.raises(dep_audit.SnapshotError):
        dep_audit.pypi_archive(db, pin)


def _release_check(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts/m10/release_check.py"), *args],
        capture_output=True,
        text=True,
        timeout=900,
    )


@pytest.mark.parametrize(
    "extra",
    [
        [],
        ["--osv-db", "x"],
        ["--osv-manifest", "y"],
        ["--no-dependency-audit", "--osv-db", "x", "--osv-manifest", "y"],
    ],
)
def test_release_check_needs_the_gate_or_an_explicit_skip(tmp_path, extra):
    assert _release_check(str(tmp_path / "rc"), *extra).returncode == 2


def test_release_check_refuses_a_vulnerable_lock_before_building(tmp_path):
    version = dep_audit.locked_packages(ROOT)["cryptography"]
    db, pin = snapshot(tmp_path, [advisory("GHSA-test-only", "cryptography", versions=[version])])
    r = _release_check(str(tmp_path / "rc"), "--osv-db", str(db), "--osv-manifest", pin)
    assert r.returncode == 5 and "GHSA-test-only" in r.stderr
    assert not (tmp_path / "rc").exists()  # step 0 runs before anything is built


def test_release_check_refuses_an_unpinned_snapshot(tmp_path):
    db, _ = snapshot(tmp_path, [])
    r = _release_check(str(tmp_path / "rc"), "--osv-db", str(db), "--osv-manifest", "0" * 64)
    assert r.returncode == 5 and "does not match its pin" in r.stderr
