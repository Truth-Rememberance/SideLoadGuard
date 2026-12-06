import io
import zipfile

import pytest

import sg_analysis.intake as intake
from sg_analysis.intake import INTAKE_LIMITS, validate_intake


def write_zip(tmp_path, name, entries):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for entry_name, content in entries:
            archive.writestr(entry_name, content)
    return path


def test_valid_minimal_apk_like_zip(tmp_path):
    path = write_zip(tmp_path, "sample.bin", [
        ("AndroidManifest.xml", b"<manifest/>"),
        ("classes.dex", b"dex"),
    ])
    result = validate_intake(path)
    assert result["ok"] is True
    assert result["detected_type"] == "apk"
    assert len(result["sha256"]) == 64
    assert result["num_dex_files"] == 1


def test_native_only_apk_without_dex_passes_with_warning(tmp_path):
    path = write_zip(tmp_path, "native-only.apk", [
        ("AndroidManifest.xml", b"<manifest/>"),
        ("lib/arm64-v8a/libsample.so", b"native"),
    ])

    result = validate_intake(path)

    assert result["ok"] is True
    assert result["detected_type"] == "apk"
    assert result["warnings"] == ["No classes.dex found."]
    assert result["num_dex_files"] == 0


def test_zip_without_manifest_is_invalid_apk(tmp_path):
    path = write_zip(tmp_path, "no-manifest.apk", [("classes.dex", b"dex")])

    result = validate_intake(path)

    assert result["ok"] is False
    assert result["failure_reason"] == "invalid_apk"


def test_bad_zip_uses_lenient_reader_with_safety_checks(tmp_path, monkeypatch):
    path = write_zip(tmp_path, "damaged.apk", [("AndroidManifest.xml", b"<manifest/>")])
    fake_entries = [("AndroidManifest.xml", 11, 11)]

    def raise_bad_zip(*_args, **_kwargs):
        raise zipfile.BadZipFile

    monkeypatch.setattr(intake.zipfile, "ZipFile", raise_bad_zip)
    monkeypatch.setattr(intake, "_read_lenient_entries", lambda _path, _size: fake_entries)

    result = validate_intake(path)

    assert result["ok"] is True
    assert result["detected_type"] == "apk"
    assert result["warnings"] == [
        "Archive structure is damaged but readable.",
        "No classes.dex found.",
    ]


def test_installed_lenient_reader_reads_synthetic_zip_in_memory(tmp_path, monkeypatch):
    path = write_zip(tmp_path, "synthetic.apk", [("AndroidManifest.xml", b"<manifest/>")])

    def raise_bad_zip(*_args, **_kwargs):
        raise zipfile.BadZipFile

    monkeypatch.setattr(intake.zipfile, "ZipFile", raise_bad_zip)

    result = validate_intake(path)

    assert result["ok"] is True
    assert "Archive structure is damaged but readable." in result["warnings"]


@pytest.mark.parametrize(
    ("entries", "limits"),
    [
        ([("AndroidManifest.xml", 1, 1), ("../escape", 1, 1)], {}),
        ([("AndroidManifest.xml", 2, 2), ("large.bin", 2, 2)], {"max_total_uncompressed_size": 3}),
        ([("AndroidManifest.xml", 1, 1), ("extra", 1, 1)], {"max_entry_count": 1}),
        ([("AndroidManifest.xml", 1, 1), ("inflated.bin", 101, 1)], {}),
        ([("AndroidManifest.xml", 1, 1), ("/".join(["a"] * 11), 1, 1)], {}),
    ],
)
def test_lenient_reader_enforces_safety_limits(tmp_path, monkeypatch, entries, limits):
    path = write_zip(tmp_path, "damaged.apk", [("placeholder", b"x")])
    for key, value in limits.items():
        monkeypatch.setitem(INTAKE_LIMITS, key, value)

    def raise_bad_zip(*_args, **_kwargs):
        raise zipfile.BadZipFile

    monkeypatch.setattr(intake.zipfile, "ZipFile", raise_bad_zip)
    monkeypatch.setattr(intake, "_read_lenient_entries", lambda _path, _size: entries)

    result = validate_intake(path)

    assert result["ok"] is False
    assert result["failure_reason"] == "unpack_limit"


def test_lenient_reader_failure_is_invalid_apk(tmp_path, monkeypatch):
    path = write_zip(tmp_path, "damaged.apk", [("placeholder", b"x")])

    def raise_bad_zip(*_args, **_kwargs):
        raise zipfile.BadZipFile

    def raise_reader_error(_path, _size):
        raise ValueError("private parser details")

    monkeypatch.setattr(intake.zipfile, "ZipFile", raise_bad_zip)
    monkeypatch.setattr(intake, "_read_lenient_entries", raise_reader_error)

    result = validate_intake(path)

    assert result["ok"] is False
    assert result["failure_reason"] == "invalid_apk"
    assert "private parser details" not in result["message"]


def test_lenient_reader_is_only_used_for_bad_zipfile(tmp_path, monkeypatch):
    path = write_zip(tmp_path, "broken.apk", [("placeholder", b"x")])
    reader_called = False

    def raise_runtime_error(*_args, **_kwargs):
        raise RuntimeError("private parser details")

    def reader(_path, _size):
        nonlocal reader_called
        reader_called = True
        return [("AndroidManifest.xml", 1, 1)]

    monkeypatch.setattr(intake.zipfile, "ZipFile", raise_runtime_error)
    monkeypatch.setattr(intake, "_read_lenient_entries", reader)

    result = validate_intake(path)

    assert result["failure_reason"] == "invalid_apk"
    assert reader_called is False


def test_plain_text_apk_extension(tmp_path):
    path = tmp_path / "sample.apk"
    path.write_text("plain text", encoding="utf-8")
    result = validate_intake(path)
    assert result["ok"] is False
    assert result["detected_type"] == "other"
    assert result["failure_reason"] == "invalid_apk"


def test_empty_file(tmp_path):
    path = tmp_path / "empty.apk"
    path.write_bytes(b"")
    result = validate_intake(path)
    assert result["ok"] is False
    assert result["failure_reason"] == "invalid_apk"


def test_truncated_zip(tmp_path):
    path = tmp_path / "broken.apk"
    path.write_bytes(b"PK\x03\x04truncated")
    result = validate_intake(path)
    assert result["ok"] is False
    assert result["detected_type"] == "other"
    assert result["failure_reason"] == "invalid_apk"


def test_zip_slip_rejected(tmp_path):
    path = write_zip(tmp_path, "sample.zip", [
        ("AndroidManifest.xml", b"<manifest/>"),
        ("classes.dex", b"dex"),
        ("../escape.txt", b"bad"),
    ])
    result = validate_intake(path)
    assert result["ok"] is False
    assert result["failure_reason"] == "unpack_limit"
    assert result["warnings"] == ["Unsafe path found in archive."]
    assert path.name not in repr(result["warnings"])


def test_too_many_entries_with_small_test_limit(tmp_path, monkeypatch):
    monkeypatch.setitem(INTAKE_LIMITS, "max_entry_count", 2)
    path = write_zip(tmp_path, "sample.apk", [
        ("AndroidManifest.xml", b"<manifest/>"),
        ("classes.dex", b"dex"),
        ("extra.txt", b"x"),
    ])
    result = validate_intake(path)
    assert result["failure_reason"] == "unpack_limit"
    assert result["warnings"] == ["Entry count limit exceeded."]
    assert path.name not in repr(result["warnings"])


def test_high_compression_ratio_with_small_limit(tmp_path, monkeypatch):
    monkeypatch.setitem(INTAKE_LIMITS, "max_compression_ratio", 2)
    path = write_zip(tmp_path, "sample.apk", [
        ("AndroidManifest.xml", b"<manifest/>"),
        ("classes.dex", b"A" * 100_000),
    ])
    result = validate_intake(path)
    assert result["failure_reason"] == "unpack_limit"
    assert result["warnings"] == ["Compression ratio limit exceeded."]
    assert path.name not in repr(result["warnings"])


@pytest.mark.parametrize(
    ("limit_name", "limit_value", "entries", "expected_warning"),
    [
        ("max_total_uncompressed_size", 5,
         [("AndroidManifest.xml", b"<manifest/>"), ("classes.dex", b"dex")],
         "Total unpacked size limit exceeded."),
        ("max_path_depth", 2,
         [("AndroidManifest.xml", b"<manifest/>"), ("lib/arm64-v8a/libfake.so", b"x")],
         "Path depth limit exceeded."),
    ],
)
def test_configured_intake_limits_have_fixed_warnings(
    tmp_path, monkeypatch, limit_name, limit_value, entries, expected_warning
):
    monkeypatch.setitem(INTAKE_LIMITS, limit_name, limit_value)
    path = write_zip(tmp_path, "sample-with-private-name.apk", entries)

    result = validate_intake(path)

    assert result["ok"] is False
    assert result["failure_reason"] == "unpack_limit"
    assert result["warnings"] == [expected_warning]
    assert "private-name" not in repr(result["warnings"])
    assert path.name not in repr(result["warnings"])


def test_file_size_limit_has_fixed_warning_and_no_filename(tmp_path, monkeypatch):
    path = write_zip(tmp_path, "sample-with-private-name.apk", [
        ("AndroidManifest.xml", b"<manifest/>"),
    ])
    monkeypatch.setitem(INTAKE_LIMITS, "max_file_size", path.stat().st_size - 1)

    result = validate_intake(path)

    assert result["failure_reason"] == "unpack_limit"
    assert result["warnings"] == ["File size limit exceeded."]
    assert "private-name" not in repr(result["warnings"])


def test_intake_collects_all_fixed_limit_warnings(tmp_path, monkeypatch):
    monkeypatch.setitem(INTAKE_LIMITS, "max_entry_count", 1)
    monkeypatch.setitem(INTAKE_LIMITS, "max_total_uncompressed_size", 5)
    monkeypatch.setitem(INTAKE_LIMITS, "max_compression_ratio", 1)
    monkeypatch.setitem(INTAKE_LIMITS, "max_path_depth", 2)
    path = write_zip(tmp_path, "sample.apk", [
        ("AndroidManifest.xml", b"<manifest/>"),
        ("../private/deep/large.bin", b"A" * 100_000),
        ("classes.dex", b"dex"),
    ])

    result = validate_intake(path)

    assert result["failure_reason"] == "unpack_limit"
    assert result["warnings"] == [
        "Entry count limit exceeded.",
        "Total unpacked size limit exceeded.",
        "Compression ratio limit exceeded.",
        "Path depth limit exceeded.",
        "Unsafe path found in archive.",
    ]
    assert all("private" not in warning for warning in result["warnings"])
    assert path.name not in repr(result["warnings"])


def test_wrong_extension_real_zip(tmp_path):
    path = write_zip(tmp_path, "sample.bin", [
        ("AndroidManifest.xml", b"<manifest/>"),
        ("classes2.dex", b"dex"),
    ])
    result = validate_intake(path)
    assert result["ok"] is True
    assert result["detected_type"] == "apk"
