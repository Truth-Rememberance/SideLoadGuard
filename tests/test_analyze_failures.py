import io
import json
from pathlib import Path
import xml.etree.ElementTree as ET
import zipfile

import pytest
from jsonschema import Draft202012Validator

import sg_analysis.analyze as analyzer
import sg_analysis.intake as intake_module
from sg_analysis.analyze import analyze_apk


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "shared" / "schemas" / "findings_record.schema.json").read_text(encoding="utf-8"))
JOB_ID = "12345678-1234-4abc-8def-1234567890ab"


def make_apk_like(path: Path, package_name: str) -> None:
    """Write a tiny APK-like ZIP from in-memory bytes."""
    manifest = f'<manifest package="{package_name}"/>'.encode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", b"dex")
    path.write_bytes(buffer.getvalue())


class FakeAPK:
    package_name = "invalid.example.synthetic"

    def __init__(self, _path):
        pass

    def get_package(self):
        return self.package_name

    def get_app_name(self):
        return "Synthetic"

    def get_androidversion_name(self):
        return "1.0"

    def get_min_sdk_version(self):
        return "23"

    def get_target_sdk_version(self):
        return "35"

    def get_permissions(self):
        return []

    def get_android_manifest_xml(self):
        return ET.fromstring("<manifest/>")

    def get_main_activities(self):
        return set()

    def get_files(self):
        return ["AndroidManifest.xml", "classes.dex"]

    def get_certificates(self):
        return []

    def is_signed(self):
        return False

    def get_all_dex(self):
        return []

    def get_android_resources(self):
        return None


@pytest.mark.parametrize("kind", ["corrupt", "plain"])
def test_corrupt_and_plain_never_raise(tmp_path, kind):
    path = tmp_path / f"{kind}.apk"
    if kind == "corrupt":
        path.write_bytes(b"PK\x03\x04broken")
    else:
        path.write_text("not an apk", encoding="utf-8")

    record = analyze_apk(path, JOB_ID)
    Draft202012Validator(SCHEMA).validate(record)
    assert record["analysis_status"] == "failed"
    assert record["failure_reason"] in {"invalid_apk", "timeout", "unpack_limit", "packed_obfuscated"}


def test_long_package_name_is_truncated_and_schema_valid(tmp_path, monkeypatch):
    path = tmp_path / "long-package.apk"
    package_name = "p" * 10_000
    make_apk_like(path, package_name)
    monkeypatch.setattr(analyzer, "APK", FakeAPK)
    monkeypatch.setattr(FakeAPK, "package_name", package_name)

    record = analyze_apk(path, JOB_ID)

    Draft202012Validator(SCHEMA).validate(record)
    assert record["app"]["package_name"] == "p" * 256
    assert "package_name truncated" in record["warnings"]
    assert package_name not in record["warnings"][0]


def test_unexpected_analysis_exception_uses_analysis_error(tmp_path, monkeypatch):
    path = tmp_path / "internal-error.apk"
    make_apk_like(path, "invalid.example.synthetic")

    def fail_analysis(_path, _record):
        _record["permissions"]["requested"] = ["android.permission.CAMERA"]
        _record["permissions"]["dangerous"] = ["android.permission.CAMERA"]
        _record["components"]["has_sms_receiver"] = True
        _record["certificate"]["signed"] = True
        raise RuntimeError("private exception text from D:/internal/sample.apk")

    monkeypatch.setattr(analyzer, "_extract", fail_analysis)
    record = analyze_apk(path, JOB_ID)

    Draft202012Validator(SCHEMA).validate(record)
    assert record["analysis_status"] == "partial"
    assert record["failure_reason"] == "analysis_error"
    assert "private exception text" not in " ".join(record["warnings"])
    assert "D:/internal/sample.apk" not in " ".join(record["warnings"])
    assert record["failure_reason"] != "packed_obfuscated"
    assert record["permissions"]["requested"] == ["android.permission.CAMERA"]
    assert record["components"]["has_sms_receiver"] is True
    assert record["certificate"]["signed"] is True


def test_intake_limit_warning_is_preserved_in_findings_record(tmp_path, monkeypatch):
    path = tmp_path / "synthetic-entry-limit.apk"
    make_apk_like(path, "invalid.example.synthetic")
    monkeypatch.setitem(intake_module.INTAKE_LIMITS, "max_entry_count", 1)

    record = analyze_apk(path, JOB_ID, claimed_filename="private-name.apk")

    Draft202012Validator(SCHEMA).validate(record)
    assert record["analysis_status"] == "failed"
    assert record["failure_reason"] == "unpack_limit"
    assert record["warnings"] == ["Entry count limit exceeded."]
    assert "private-name" not in repr(record["warnings"])


@pytest.mark.parametrize(
    ("kind", "lenient_entries", "reader_fails", "limits", "expected_status", "expected_reason"),
    [
        ("native-only", None, False, {}, "ok", None),
        ("no-manifest", None, False, {}, "failed", "invalid_apk"),
        ("damaged-readable", [("AndroidManifest.xml", 11, 11)], False, {}, "ok", None),
        ("zip-slip", [("AndroidManifest.xml", 1, 1), ("../escape", 1, 1)], False, {}, "failed", "unpack_limit"),
        ("oversize-total", [("AndroidManifest.xml", 2, 2), ("large.bin", 2, 2)], False,
         {"max_total_uncompressed_size": 3}, "failed", "unpack_limit"),
        ("too-many-entries", [("AndroidManifest.xml", 1, 1), ("extra", 1, 1)], False,
         {"max_entry_count": 1}, "failed", "unpack_limit"),
        ("reader-fails", None, True, {}, "failed", "invalid_apk"),
    ],
)
def test_analyze_intake_outcomes_are_schema_valid(
    tmp_path, monkeypatch, kind, lenient_entries, reader_fails, limits, expected_status, expected_reason
):
    path = tmp_path / f"{kind}.apk"
    if kind == "native-only":
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b'<manifest package="synthetic.native"/>')
            archive.writestr("lib/arm64-v8a/libsample.so", b"native")
    elif kind == "no-manifest":
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("classes.dex", b"dex")
    else:
        make_apk_like(path, "synthetic.damaged")

    if kind not in {"native-only", "no-manifest"}:
        def raise_bad_zip(*_args, **_kwargs):
            raise zipfile.BadZipFile

        monkeypatch.setattr(intake_module.zipfile, "ZipFile", raise_bad_zip)
        for key, value in limits.items():
            monkeypatch.setitem(intake_module.INTAKE_LIMITS, key, value)
        if reader_fails:
            def raise_reader_error(_path, _size):
                raise ValueError("private parser details")

            monkeypatch.setattr(intake_module, "_read_lenient_entries", raise_reader_error)
        else:
            monkeypatch.setattr(
                intake_module, "_read_lenient_entries", lambda _path, _size: lenient_entries
            )

    monkeypatch.setattr(analyzer, "APK", FakeAPK)
    record = analyze_apk(path, JOB_ID)

    Draft202012Validator(SCHEMA).validate(record)
    assert record["analysis_status"] == expected_status
    assert record["failure_reason"] == expected_reason
    if kind == "native-only":
        assert "No classes.dex found." in record["warnings"]
    if kind == "damaged-readable":
        assert "Archive structure is damaged but readable." in record["warnings"]
        assert record["app"]["package_name"] == FakeAPK.package_name
    assert all("private parser details" not in warning for warning in record["warnings"])
