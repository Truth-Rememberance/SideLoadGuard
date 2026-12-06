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


def _validate_entries(entries: list[tuple[str, int, int]]) -> bool:
    """Apply archive safety limits and return whether the manifest is present."""
    if len(entries) > INTAKE_LIMITS["max_entry_count"]:
        raise _IntakeLimit("UNPACK_LIMIT")

    total_size = 0
    has_manifest = False
    for name, file_size, compress_size in entries:
        safe, depth = _safe_zip_path(name)
        if not safe:
            raise _IntakeLimit("UNPACK_LIMIT")
        is_android_build_metadata = name.replace("\\", "/").startswith("META-INF/com/android/build/")
        if depth > INTAKE_LIMITS["max_path_depth"] and not is_android_build_metadata:
            raise _IntakeLimit("UNPACK_LIMIT")

        total_size += file_size
        if total_size > INTAKE_LIMITS["max_total_uncompressed_size"]:
            raise _IntakeLimit("UNPACK_LIMIT")

        uncompressed = max(file_size, 1)
        compressed = max(compress_size, 1)
        if uncompressed / compressed > INTAKE_LIMITS["max_compression_ratio"]:
            raise _IntakeLimit("UNPACK_LIMIT")
        has_manifest = has_manifest or name == "AndroidManifest.xml"
    return has_manifest


def _read_lenient_entries(path: Path, expected_size: int) -> list[tuple[str, int, int]]:
    """Read central-directory metadata with apkInspector, without extracting entries."""
    if expected_size > INTAKE_LIMITS["max_file_size"]:
        raise _IntakeLimit("UNPACK_LIMIT")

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
    if eocd.total_number_of_central_directory_records > INTAKE_LIMITS["max_entry_count"]:
        raise _IntakeLimit("UNPACK_LIMIT")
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

    warnings: list[str] = []
    try:
        with zipfile.ZipFile(source, "r") as archive:
            entries = [
                (entry.filename, entry.file_size, entry.compress_size)
                for entry in archive.infolist()
            ]
            has_manifest = _validate_entries(entries)
            archive.testzip()
    except _IntakeLimit:
        return {
            "ok": False,
            "detected_type": "zip",
            "sha256": sha256,
            "size_bytes": size_bytes,
            "failure_reason": "unpack_limit",
            "reject_code": "UNPACK_LIMIT",
            "message": "ZIP safety limits were exceeded.",
        }
    except zipfile.BadZipFile:
        try:
            entries = _read_lenient_entries(source, size_bytes)
            has_manifest = _validate_entries(entries)
        except _IntakeLimit:
            return {
                "ok": False,
                "detected_type": "zip",
                "sha256": sha256,
                "size_bytes": size_bytes,
                "failure_reason": "unpack_limit",
                "reject_code": "UNPACK_LIMIT",
                "message": "ZIP safety limits were exceeded.",
            }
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
        warnings.append("Archive structure is damaged but readable.")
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

    if has_manifest:
        if not any(
            name.rsplit("/", 1)[-1].lower().startswith("classes")
            and name.rsplit("/", 1)[-1].lower().endswith(".dex")
            for name, _, _ in entries
        ):
            warnings.append("No classes.dex found.")
        return {
            "ok": True,
            "detected_type": "apk",
            "sha256": sha256,
            "size_bytes": size_bytes,
            "failure_reason": None,
            "reject_code": None,
            "warnings": warnings,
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


class _IntakeLimit(Exception):
    """Internal signal for a failed archive resource limit."""
