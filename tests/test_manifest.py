import io
import json
from pathlib import Path
import zipfile

from jsonschema import Draft202012Validator
from lxml import etree

import sg_analysis.analyze as analyzer
from sg_analysis.analyze import analyze_apk, compute_features
from sg_analysis.manifest import ANDROID_NAMESPACE, extract_manifest_signals


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads(
    (ROOT / "shared" / "schemas" / "findings_record.schema.json").read_text(encoding="utf-8")
)
JOB_ID = "12345678-1234-4abc-8def-1234567890ab"
ANDROID_URI = "http://schemas.android.com/apk/res/android"
MAIN_ACTION = "android.intent.action.MAIN"
LAUNCHER_CATEGORY = "android.intent.category.LAUNCHER"


def new_manifest():
    return etree.Element("manifest", nsmap={"android": ANDROID_URI})


def add_launcher(component):
    intent_filter = etree.SubElement(component, "intent-filter")
    action = etree.SubElement(intent_filter, "action")
    action.set(ANDROID_NAMESPACE + "name", MAIN_ACTION)
    category = etree.SubElement(intent_filter, "category")
    category.set(ANDROID_NAMESPACE + "name", LAUNCHER_CATEGORY)


def test_launcher_activity_and_alias_detection():
    activity_root = new_manifest()
    add_launcher(etree.SubElement(activity_root, "activity"))
    assert extract_manifest_signals(activity_root)["has_launcher_activity"] is True

    alias_root = new_manifest()
    add_launcher(etree.SubElement(alias_root, "activity-alias"))
    assert extract_manifest_signals(alias_root)["has_launcher_activity"] is True

    empty_root = new_manifest()
    etree.SubElement(empty_root, "activity")
    assert extract_manifest_signals(empty_root)["has_launcher_activity"] is False

    both_root = new_manifest()
    add_launcher(etree.SubElement(both_root, "activity"))
    add_launcher(etree.SubElement(both_root, "activity-alias"))
    assert extract_manifest_signals(both_root)["has_launcher_activity"] is True


def test_manifest_services_and_legacy_component_signals():
    root = new_manifest()
    accessibility = etree.SubElement(root, "service")
    accessibility.set(
        ANDROID_NAMESPACE + "permission",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
    )
    listener = etree.SubElement(root, "service")
    listener.set(
        ANDROID_NAMESPACE + "permission",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    )

    receiver = etree.SubElement(root, "receiver")
    meta = etree.SubElement(receiver, "meta-data")
    meta.set(ANDROID_NAMESPACE + "name", "android.app.device_admin")
    intent_filter = etree.SubElement(receiver, "intent-filter")
    action = etree.SubElement(intent_filter, "action")
    action.set(
        ANDROID_NAMESPACE + "name",
        "android.provider.Telephony.SMS_RECEIVED",
    )

    permission_root = new_manifest()
    for permission in (
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.RECEIVE_SMS",
    ):
        declaration = etree.SubElement(permission_root, "uses-permission")
        declaration.set(ANDROID_NAMESPACE + "name", permission)

    service_signals = extract_manifest_signals(root)
    permission_signals = extract_manifest_signals(permission_root)
    assert service_signals["has_accessibility_service"] is True
    assert service_signals["has_notification_listener"] is True
    assert service_signals["has_device_admin"] is True
    assert service_signals["has_sms_receiver"] is True
    assert permission_signals["has_device_admin"] is True
    assert permission_signals["has_sms_receiver"] is True


def test_manifest_counts_and_missing_attributes():
    root = new_manifest()
    etree.SubElement(root, "activity")
    etree.SubElement(root, "activity-alias")
    etree.SubElement(root, "service")
    etree.SubElement(root, "receiver")
    signals = extract_manifest_signals(root)
    assert signals["num_activities"] == 1
    assert signals["num_services"] == 1
    assert signals["num_receivers"] == 1

    missing_attributes = new_manifest()
    alias = etree.SubElement(missing_attributes, "activity-alias")
    intent_filter = etree.SubElement(alias, "intent-filter")
    etree.SubElement(intent_filter, "action")
    etree.SubElement(intent_filter, "category")
    service = etree.SubElement(missing_attributes, "service")
    service.get(ANDROID_NAMESPACE + "permission")
    receiver = etree.SubElement(missing_attributes, "receiver")
    etree.SubElement(receiver, "meta-data")
    missing_signals = extract_manifest_signals(missing_attributes)
    assert missing_signals["has_launcher_activity"] is False
    assert missing_signals["has_accessibility_service"] is False
    assert missing_signals["has_notification_listener"] is False
    assert missing_signals["has_device_admin"] is False
    assert missing_signals["has_sms_receiver"] is False


class FakeAPK:
    def __init__(self, _path, manifest_root, filenames):
        self.manifest_root = manifest_root
        self.filenames = filenames

    def get_package(self):
        return "synthetic.example.app"

    def get_app_name(self):
        return "Synthetic App"

    def get_androidversion_name(self):
        return "1.0"

    def get_min_sdk_version(self):
        return "23"

    def get_target_sdk_version(self):
        return "35"

    def get_permissions(self):
        return []

    def get_android_manifest_xml(self):
        return self.manifest_root

    def get_files(self):
        return self.filenames

    def get_certificates(self):
        return []

    def is_signed(self):
        return False

    def get_all_dex(self):
        return []

    def get_android_resources(self):
        return None


def write_synthetic_apk(path: Path, names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("AndroidManifest.xml", b"<manifest/>")
        for name in names:
            archive.writestr(name, b"x")
    path.write_bytes(buffer.getvalue())


def test_analyzer_emits_optional_counts_only_when_computed(tmp_path, monkeypatch):
    manifest_root = new_manifest()
    add_launcher(etree.SubElement(manifest_root, "activity"))
    etree.SubElement(manifest_root, "activity")
    etree.SubElement(manifest_root, "service")
    etree.SubElement(manifest_root, "receiver")

    dex_names = ["classes.dex", "classes2.dex", "assets/classes3.dex"]
    path = tmp_path / "with-counts.apk"
    write_synthetic_apk(path, dex_names)
    filenames = ["AndroidManifest.xml", *dex_names]
    monkeypatch.setattr(
        analyzer,
        "APK",
        lambda apk_path: FakeAPK(apk_path, manifest_root, filenames),
    )

    record = analyze_apk(path, JOB_ID)

    Draft202012Validator(SCHEMA).validate(record)
    assert record["components"]["has_notification_listener"] is False
    assert record["features"]["has_notification_listener"] is False
    assert {
        key: record["features"][key]
        for key in ("num_activities", "num_services", "num_receivers", "num_dex_files")
    } == {
        "num_activities": 2,
        "num_services": 1,
        "num_receivers": 1,
        "num_dex_files": 2,
    }
    assert compute_features(record)["has_notification_listener"] is False

    unavailable_path = tmp_path / "manifest-unavailable.apk"
    write_synthetic_apk(unavailable_path, ["classes.dex"])
    monkeypatch.setattr(
        analyzer,
        "APK",
        lambda apk_path: FakeAPK(apk_path, None, ["AndroidManifest.xml", "classes.dex"]),
    )
    unavailable_record = analyze_apk(unavailable_path, JOB_ID)

    Draft202012Validator(SCHEMA).validate(unavailable_record)
    assert "num_activities" not in unavailable_record["features"]
    assert "num_services" not in unavailable_record["features"]
    assert "num_receivers" not in unavailable_record["features"]
    assert unavailable_record["features"]["num_dex_files"] == 1
