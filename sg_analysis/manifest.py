"""Pure helpers for extracting deterministic signals from Android manifests."""

from __future__ import annotations

from lxml import etree


ANDROID_NAMESPACE = "{http://schemas.android.com/apk/res/android}"
MAIN_ACTION = "android.intent.action.MAIN"
LAUNCHER_CATEGORY = "android.intent.category.LAUNCHER"
SMS_RECEIVED_ACTION = "android.provider.Telephony.SMS_RECEIVED"
DEVICE_ADMIN_PERMISSION = "android.permission.BIND_DEVICE_ADMIN"
ACCESSIBILITY_PERMISSION = "android.permission.BIND_ACCESSIBILITY_SERVICE"
NOTIFICATION_LISTENER_PERMISSION = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
RECEIVE_SMS_PERMISSION = "android.permission.RECEIVE_SMS"


def extract_manifest_signals(root: etree._Element) -> dict[str, bool | int]:
    """Return component flags and manifest counts without mutating the XML tree."""
    activities = list(root.iter("activity"))
    activity_aliases = list(root.iter("activity-alias"))
    services = list(root.iter("service"))
    receivers = list(root.iter("receiver"))

    has_launcher_activity = False
    for component in activities + activity_aliases:
        for intent_filter in component.findall("intent-filter"):
            actions = {
                action.get(ANDROID_NAMESPACE + "name")
                for action in intent_filter.findall("action")
            }
            categories = {
                category.get(ANDROID_NAMESPACE + "name")
                for category in intent_filter.findall("category")
            }
            if MAIN_ACTION in actions and LAUNCHER_CATEGORY in categories:
                has_launcher_activity = True
                break
        if has_launcher_activity:
            break

    declared_permissions = {
        declaration.get(ANDROID_NAMESPACE + "name")
        for tag in (
            "uses-permission",
            "uses-permission-sdk-23",
            "uses-permission-sdk-m",
        )
        for declaration in root.iter(tag)
    }

    has_device_admin = DEVICE_ADMIN_PERMISSION in declared_permissions
    has_sms_receiver = RECEIVE_SMS_PERMISSION in declared_permissions
    for receiver in receivers:
        for meta in receiver.findall("meta-data"):
            resource = meta.get(ANDROID_NAMESPACE + "resource") or ""
            if (
                resource.endswith("device_admin")
                or meta.get(ANDROID_NAMESPACE + "name") == "android.app.device_admin"
            ):
                has_device_admin = True
        for intent_filter in receiver.findall("intent-filter"):
            actions = {
                action.get(ANDROID_NAMESPACE + "name")
                for action in intent_filter.findall("action")
            }
            if SMS_RECEIVED_ACTION in actions:
                has_sms_receiver = True

    return {
        "has_launcher_activity": has_launcher_activity,
        "has_accessibility_service": any(
            service.get(ANDROID_NAMESPACE + "permission") == ACCESSIBILITY_PERMISSION
            for service in services
        ),
        "has_notification_listener": any(
            service.get(ANDROID_NAMESPACE + "permission") == NOTIFICATION_LISTENER_PERMISSION
            for service in services
        ),
        "has_device_admin": has_device_admin,
        "has_sms_receiver": has_sms_receiver,
        "num_activities": len(activities),
        "num_services": len(services),
        "num_receivers": len(receivers),
    }


# TODO(team approval): manifest-derived red flags and evidence locations belong here only after approval.
