"""Safe, non-extracting APK intake validation."""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path
from typing import Iterator


# Conservative limits until R3 publishes container values.
# TODO(confirm with R3): local safe APK corpus includes an APK above 20 MiB.
MAX_FILE_SIZE = 25 * 1024 * 1024
MAX_ENTRY_COUNT = 10_000
MAX_TOTAL_UNCOMPRESSED_SIZE = 200 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
# TODO(confirm with R3): local APK metadata requires a deeper default than draft depth 3.
MAX_PATH_DEPTH = 10

INTAKE_LIMITS = {
    "max_file_size": MAX_FILE_SIZE,
    "max_entry_count": MAX_ENTRY_COUNT,
    "max_total_uncompressed_size": MAX_TOTAL_UNCOMPRESSED_SIZE,
    "max_compression_ratio": MAX_COMPRESSION_RATIO,
    "max_path_depth": MAX_PATH_DEPTH,
}

_LIMIT_WARNING_ORDER = (
    "File size limit exceeded.",
    "Entry count limit exceeded.",
    "Total unpacked size limit exceeded.",
    "Compression ratio limit exceeded.",
    "Path depth limit exceeded.",
    "Unsafe path found in archive.",
)


def _sha256_stream(path: Path) -> tuple[str, int]:
    """Hash a file in chunks without retaining it in memory."""
    digest = __import__("hashlib").sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            size += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), size


def _safe_zip_path(name: str) -> tuple[bool, int]:
    """Check zip-slip and path-depth constraints without extracting."""
    normalized = name.replace("\\", "/")
    absolute = normalized.startswith("/") or (len(normalized) >= 3 and normalized[1] == ":" and normalized[2] == "/")
    parts = [part for part in normalized.split("/") if part not in {"", "."}]
    unsafe = absolute or ".." in parts
    return not unsafe, len(parts)


def _entry_limit_warnings(entries: list[tuple[str, int, int]]) -> list[str]:
    """Collect every archive-entry safety limit exceeded using fixed warning text."""
    tripped: set[str] = set()
    if len(entries) > INTAKE_LIMITS["max_entry_count"]:
        tripped.add("Entry count limit exceeded.")

    total_size = 0
    for name, file_size, compress_size in entries:
        safe, depth = _safe_zip_path(name)
        if not safe:
            tripped.add("Unsafe path found in archive.")
        is_android_build_metadata = name.replace("\\", "/").startswith("META-INF/com/android/build/")
        if depth > INTAKE_LIMITS["max_path_depth"] and not is_android_build_metadata:
            tripped.add("Path depth limit exceeded.")

        total_size += file_size
        if total_size > INTAKE_LIMITS["max_total_uncompressed_size"]:
            tripped.add("Total unpacked size limit exceeded.")

        uncompressed = max(file_size, 1)
        compressed = max(compress_size, 1)
        if uncompressed / compressed > INTAKE_LIMITS["max_compression_ratio"]:
            tripped.add("Compression ratio limit exceeded.")
    return [warning for warning in _LIMIT_WARNING_ORDER if warning in tripped]


def _dex_file_count(entries: list[tuple[str, int, int]]) -> int:
    """Count root-level classes*.dex entries without extracting archive contents."""
    return sum(
        name.startswith("classes")
        and name.endswith(".dex")
        and "/" not in name
        and "\\" not in name
        for name, _, _ in entries
    )


def _unpack_limit_result(sha256: str, size_bytes: int, warnings: list[str]) -> dict:
    return {
        "ok": False,
        "detected_type": "zip",
        "sha256": sha256,
        "size_bytes": size_bytes,
        "failure_reason": "unpack_limit",
        "reject_code": "UNPACK_LIMIT",
        "message": "ZIP safety limits were exceeded.",
        "warnings": warnings,
    }


def _read_lenient_entries(path: Path, expected_size: int) -> list[tuple[str, int, int]]:
    """Read central-directory metadata with apkInspector, without extracting entries."""
    if expected_size > INTAKE_LIMITS["max_file_size"]:
        raise ValueError("File size changed during intake.")

    archive_buffer = io.BytesIO()
    with path.open("rb") as handle:
        if os.fstat(handle.fileno()).st_size != expected_size:
            raise ValueError("File size changed during intake.")
        remaining = expected_size
        while remaining:
            chunk = handle.read(min(1024 * 1024, remaining))
            if not chunk:
                raise ValueError("File changed during intake.")
            archive_buffer.write(chunk)
            remaining -= len(chunk)
        if os.fstat(handle.fileno()).st_size != expected_size:
            raise ValueError("File changed during intake.")

    from apkInspector.headers import CentralDirectory, EndOfCentralDirectoryRecord

    archive_buffer.seek(0)
    eocd = EndOfCentralDirectoryRecord.parse(archive_buffer)
    central_directory = CentralDirectory.parse(archive_buffer, eocd)
    return [
        (entry.filename, entry.uncompressed_size, entry.compressed_size)
        for entry in central_directory.entries.values()
    ]


def validate_intake(path: str | os.PathLike[str]) -> dict:
    """Validate an input as an APK without executing or extracting it."""
    source = Path(path)
    sha256 = ""
    size_bytes = 0
    try:
        sha256, size_bytes = _sha256_stream(source)
    except (OSError, ValueError):
        return {
            "ok": False,
            "detected_type": "unknown",
            "sha256": "0" * 64,
            "size_bytes": 0,
            "failure_reason": "invalid_apk",
            "reject_code": "NOT_AN_APK",
            "message": "File could not be read.",
        }

    if size_bytes > INTAKE_LIMITS["max_file_size"]:
        return {
            "ok": False,
            "detected_type": "unknown",
            "sha256": sha256,
            "size_bytes": size_bytes,
            "failure_reason": "unpack_limit",
            "reject_code": "FILE_TOO_LARGE",
            "message": "File exceeds the configured upload limit.",
            "warnings": ["File size limit exceeded."],
        }

    if size_bytes == 0:
        return {
            "ok": False,
            "detected_type": "unknown",
            "sha256": sha256,
            "size_bytes": 0,
            "failure_reason": "invalid_apk",
            "reject_code": "NOT_AN_APK",
            "message": "File is empty.",
        }

    with source.open("rb") as handle:
        magic = handle.read(4)
    if not magic.startswith(b"PK"):
        return {
            "ok": False,
            "detected_type": "other",
            "sha256": sha256,
            "size_bytes": size_bytes,
            "failure_reason": "invalid_apk",
            "reject_code": "NOT_AN_APK",
            "message": "File is not a ZIP/APK archive.",
        }

    damaged_archive = False
    try:
        with zipfile.ZipFile(source, "r") as archive:
            entries = [
                (entry.filename, entry.file_size, entry.compress_size)
                for entry in archive.infolist()
            ]
            warnings = _entry_limit_warnings(entries)
            if warnings:
                return _unpack_limit_result(sha256, size_bytes, warnings)
            archive.testzip()
    except zipfile.BadZipFile:
        try:
            entries = _read_lenient_entries(source, size_bytes)
        except Exception:
            return {
                "ok": False,
                "detected_type": "other",
                "sha256": sha256,
                "size_bytes": size_bytes,
                "failure_reason": "invalid_apk",
                "reject_code": "NOT_AN_APK",
                "message": "ZIP structure is invalid or truncated.",
            }
        warnings = _entry_limit_warnings(entries)
        if warnings:
            return _unpack_limit_result(sha256, size_bytes, warnings)
        damaged_archive = True
    except (RuntimeError, OSError):
        return {
            "ok": False,
            "detected_type": "other",
            "sha256": sha256,
            "size_bytes": size_bytes,
            "failure_reason": "invalid_apk",
            "reject_code": "NOT_AN_APK",
            "message": "ZIP structure is invalid or truncated.",
        }

    has_manifest = any(name == "AndroidManifest.xml" for name, _, _ in entries)
    if has_manifest:
        dex_file_count = _dex_file_count(entries)
        warnings = ["Archive structure is damaged but readable."] if damaged_archive else []
        if dex_file_count == 0:
            warnings.append("No classes.dex found.")
        return {
            "ok": True,
            "detected_type": "apk",
            "sha256": sha256,
            "size_bytes": size_bytes,
            "failure_reason": None,
            "reject_code": None,
            "warnings": warnings,
            "num_dex_files": dex_file_count,
        }

    return {
        "ok": False,
        "detected_type": "zip",
        "sha256": sha256,
        "size_bytes": size_bytes,
        "failure_reason": "invalid_apk",
        "reject_code": "NOT_AN_APK",
        "message": "ZIP is missing AndroidManifest.xml.",
    }
