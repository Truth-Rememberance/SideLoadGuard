"""Deterministic static extraction of Android APK packages."""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
import uuid
from pathlib import Path
from queue import Queue
from typing import Any, Callable

from androguard.core.apk import APK

from sg_analysis.indicators import (
    MAX_INDICATOR_ITEMS,
    extract_cloud_endpoints,
    extract_domains,
    extract_ip_addresses,
    extract_urls,
    find_and_hash_tokens,
    prefilter_strings,
    redact_tokens,
)
from sg_analysis.intake import validate_intake
from sg_analysis.strings import collect_strings


ANALYSIS_VERSION = "v1.0"
ANALYSIS_TIMEOUT_SECONDS = float(os.environ.get("SG_ANALYSIS_TIMEOUT_S", "60"))
RAW_BOT_TOKEN_RE = re.compile(r"[0-9]+:[A-Za-z0-9_-]{30,}")
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.POST_NOTIFICATIONS",
}
STRING_LIMITS = {
    "label": 100,
    "package_name": 256,
    "version_name": 256,
    "certificate.subject": 500,
    "indicators.urls": 2048,
    "indicators.domains": 253,
    "indicators.cloud_endpoints": 2048,
}


def _job_id(value: str) -> str:
    """Accept a UUID v4 or make a deterministic v4-shaped UUID."""
    try:
        parsed = uuid.UUID(str(value))
        if parsed.version == 4:
            return str(parsed)
    except (ValueError, AttributeError):
        pass
    generated = uuid.uuid5(uuid.NAMESPACE_URL, f"sideloadguard:{value}")
    return str(uuid.UUID(hex=generated.hex, version=4))


def _safe_claimed_filename(value: str | None) -> str | None:
    if value is None:
        return None
    safe = RAW_BOT_TOKEN_RE.sub("[redacted]", str(value).replace("\\", "/").rsplit("/", 1)[-1])
    return safe[:100] or None


def _base_record(job_id: str, intake: dict, claimed_filename: str | None) -> dict:
    return {
        "schema_version": "1.0",
        "job_id": _job_id(job_id),
        "analysis_version": ANALYSIS_VERSION,
        "analysis_status": "failed",
        "failure_reason": "invalid_apk",
        "file": {
            "sha256": intake["sha256"],
            "size_bytes": intake["size_bytes"],
            "detected_type": intake["detected_type"],
            "claimed_filename": _safe_claimed_filename(claimed_filename),
        },
        "app": {"label": None, "package_name": None, "version_name": None, "min_sdk": None, "target_sdk": None},
        "certificate": {"signed": None, "sha256_fingerprints": [], "subject": None, "self_signed": None, "debug_cert": None},
        "permissions": {"requested": [], "dangerous": []},
        "components": {
            "has_launcher_activity": False,
            "has_accessibility_service": False,
            "has_device_admin": False,
            "has_sms_receiver": False,
            "requests_install_packages": False,
            "requests_overlay": False,
            "embedded_apk_or_dex": False,
            "dynamic_code_loading": False,
        },
        "indicators": {"urls": [], "domains": [], "ip_addresses": [], "cloud_endpoints": [], "token_hashes": []},
        "rule_hits": [],
        "impersonation": {"claimed_brand": None, "match_basis": None, "cert_matches_reference": None, "confidence": 0},
        "features": {},
        "warnings": [],
    }


def compute_features(record: dict) -> dict:
    """Compute the R2 feature map exactly from a Findings Record."""
    permissions = record["permissions"]
    indicators = record["indicators"]
    certificate = record["certificate"]
    components = record["components"]
    hits = record["rule_hits"]
    return {
        "num_requested_permissions": len(permissions["requested"]),
        "num_dangerous_permissions": len(permissions["dangerous"]),
        "num_urls": len(indicators["urls"]),
        "num_domains": len(indicators["domains"]),
        "num_ip_addresses": len(indicators["ip_addresses"]),
        "num_cloud_endpoints": len(indicators["cloud_endpoints"]),
        "num_token_hashes": len(indicators["token_hashes"]),
        "num_cert_fingerprints": len(certificate["sha256_fingerprints"]),
        "num_rule_hits": len(hits),
        "num_high_severity_hits": sum(hit["severity"] == "high" for hit in hits),
        "num_medium_severity_hits": sum(hit["severity"] == "medium" for hit in hits),
        "num_low_severity_hits": sum(hit["severity"] == "low" for hit in hits),
        "has_launcher_activity": bool(components["has_launcher_activity"]),
        "has_accessibility_service": bool(components["has_accessibility_service"]),
        "has_device_admin": bool(components["has_device_admin"]),
        "has_sms_receiver": bool(components["has_sms_receiver"]),
        "requests_install_packages": bool(components["requests_install_packages"]),
        "requests_overlay": bool(components["requests_overlay"]),
        "embedded_apk_or_dex": bool(components["embedded_apk_or_dex"]),
        "dynamic_code_loading": bool(components["dynamic_code_loading"]),
        "is_signed": bool(certificate["signed"]),
        "is_self_signed": bool(certificate["self_signed"]),
        "is_debug_cert": bool(certificate["debug_cert"]),
    }


def _safe_int(value: Any) -> int | None:
    try:
        parsed = int(value)
        return parsed if parsed >= 1 else None
    except (TypeError, ValueError):
        return None


def _certificate_summary(apk: APK, sanitize: Callable[[str], str]) -> tuple[dict, list[str]]:
    warnings: list[str] = []
    try:
        certificates = apk.get_certificates()
        signed = apk.is_signed()
    except Exception:
        return {"signed": None, "sha256_fingerprints": [], "subject": None, "self_signed": None, "debug_cert": None}, [
            "Certificate extraction failed."
        ]

    fingerprints: list[str] = []
    subject_text: str | None = None
    self_signed: bool | None = None
    debug_cert: bool | None = None
    for certificate in certificates:
        try:
            der = certificate.dump()
            fingerprints.append(hashlib.sha256(der).hexdigest())
        except Exception:
            warnings.append("Certificate fingerprint extraction failed.")
        try:
            native = certificate.subject.native
            subject_text = ", ".join(f"{key}={value}" for key, value in native.items()) if native else None
            if subject_text is not None:
                subject_text = sanitize(subject_text)
        except Exception:
            subject_text = None
            warnings.append("Certificate subject extraction failed.")
        try:
            subject = certificate.subject.native
            issuer = certificate.issuer.native
            self_signed = subject == issuer
            subject_text_lower = str(subject).lower()
            issuer_text_lower = str(issuer).lower()
            debug_cert = "android debug" in subject_text_lower or "android debug" in issuer_text_lower
        except Exception:
            warnings.append("Certificate identity extraction failed.")
    fingerprints = sorted(set(fingerprints))
    return {
        "signed": signed,
        "sha256_fingerprints": fingerprints,
        "subject": subject_text,
        "self_signed": self_signed if certificates else None,
        "debug_cert": debug_cert if certificates else None,
    }, warnings


def _manifest_components(apk: APK, permissions: list[str]) -> tuple[dict, list[str]]:
    warnings: list[str] = []
    try:
        manifest = apk.get_android_manifest_xml()
        android_ns = "{http://schemas.android.com/apk/res/android}"
        main_actions = apk.get_main_activities()
        has_launcher = bool(main_actions)
        if not has_launcher:
            for activity in manifest.iter("activity"):
                for intent in activity.findall("intent-filter"):
                    actions = {item.get(android_ns + "name") for item in intent.findall("action")}
                    categories = {item.get(android_ns + "name") for item in intent.findall("category")}
                    if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
                        has_launcher = True
                        break

        accessibility = any(
            service.find("meta-data") is not None
            and any(
                meta.get(android_ns + "resource") in {"@string/accessibility_service_description", "@xml/accessibility_service_config"}
                or meta.get(android_ns + "name") == "android.accessibilityservice"
                for meta in service.findall("meta-data")
            )
            for service in manifest.iter("service")
        )
        if not accessibility:
            accessibility = any(
                service.get(android_ns + "name", "").lower().endswith("accessibilityservice")
                for service in manifest.iter("service")
            )

        device_admin = False
        for receiver in manifest.iter("receiver"):
            for meta in receiver.findall("meta-data"):
                if meta.get(android_ns + "resource", "").endswith("device_admin") or meta.get(android_ns + "name") == "android.app.device_admin":
                    device_admin = True

        sms_receiver = False
        for receiver in manifest.iter("receiver"):
            for intent in receiver.findall("intent-filter"):
                actions = {item.get(android_ns + "name") for item in intent.findall("action")}
                if "android.provider.Telephony.SMS_RECEIVED" in actions:
                    sms_receiver = True
        sms_receiver = sms_receiver or "android.permission.RECEIVE_SMS" in permissions

        files = apk.get_files()
        embedded = any(
            name.lower().endswith(".apk")
            or (name.lower().endswith(".dex") and not name.lower().startswith("classes"))
            for name in files
        )
        # This is intentionally limited to manifest/static archive evidence.
        dynamic = any(name.lower().endswith(".jar") for name in files)
    except Exception:
        return {
            "has_launcher_activity": False,
            "has_accessibility_service": False,
            "has_device_admin": False,
            "has_sms_receiver": False,
            "requests_install_packages": False,
            "requests_overlay": False,
            "embedded_apk_or_dex": False,
            "dynamic_code_loading": False,
        }, ["Component extraction failed."]

    return {
        "has_launcher_activity": has_launcher,
        "has_accessibility_service": accessibility,
        "has_device_admin": device_admin or "android.permission.BIND_DEVICE_ADMIN" in permissions,
        "has_sms_receiver": sms_receiver,
        "requests_install_packages": "android.permission.REQUEST_INSTALL_PACKAGES" in permissions,
        "requests_overlay": "android.permission.SYSTEM_ALERT_WINDOW" in permissions,
        "embedded_apk_or_dex": embedded,
        "dynamic_code_loading": dynamic,
    }, warnings


def _extract(apk_path: str, record: dict) -> dict:
    """Run one Androguard extraction pass."""
    apk = APK(apk_path)
    warnings: list[str] = list(record["warnings"])
    analysis_error = False
    cap_hit = False
    token_cap_hit = False
    token_hashes: set[str] = set()

    def sanitize(value: Any) -> str | None:
        nonlocal cap_hit, token_cap_hit
        if not isinstance(value, str):
            return None
        hashes = find_and_hash_tokens([value], MAX_INDICATOR_ITEMS + 1)
        for token_hash in hashes:
            if token_hash not in token_hashes:
                if len(token_hashes) >= MAX_INDICATOR_ITEMS:
                    cap_hit = True
                    token_cap_hit = True
                else:
                    token_hashes.add(token_hash)
        return redact_tokens(value)

    string_extraction_failed = False
    try:
        strings, collected_hashes, strings_capped, tokens_capped = collect_strings(apk)
        token_hashes.update(collected_hashes[:MAX_INDICATOR_ITEMS])
        cap_hit = strings_capped or tokens_capped
        token_cap_hit = tokens_capped
        if strings_capped:
            warnings.append("String scan limit reached.")
        if tokens_capped:
            warnings.append("Indicator item cap reached: token_hashes.")
    except Exception:
        strings = []
        string_extraction_failed = True
        analysis_error = True
        warnings.append("String extraction failed.")

    try:
        record["app"]["package_name"] = sanitize(apk.get_package())
    except Exception:
        analysis_error = True
        warnings.append("Package extraction failed.")
    try:
        record["app"]["label"] = sanitize(apk.get_app_name())
    except Exception:
        analysis_error = True
        warnings.append("Label extraction failed.")
    try:
        record["app"]["version_name"] = sanitize(apk.get_androidversion_name())
    except Exception:
        analysis_error = True
        warnings.append("Version extraction failed.")
    try:
        record["app"]["min_sdk"] = _safe_int(apk.get_min_sdk_version())
    except Exception:
        analysis_error = True
        warnings.append("Minimum SDK extraction failed.")
    try:
        record["app"]["target_sdk"] = _safe_int(apk.get_target_sdk_version())
    except Exception:
        analysis_error = True
        warnings.append("Target SDK extraction failed.")

    try:
        requested = sorted({
            safe_permission
            for permission in apk.get_permissions()
            if (safe_permission := sanitize(permission)) is not None
        })
    except Exception:
        requested = []
        analysis_error = True
        warnings.append("Permission extraction failed.")
    record["permissions"]["requested"] = requested
    record["permissions"]["dangerous"] = sorted(permission for permission in requested if permission in DANGEROUS_PERMISSIONS)

    components, component_warnings = _manifest_components(apk, requested)
    record["components"] = components
    warnings.extend(component_warnings)
    analysis_error = analysis_error or bool(component_warnings)

    certificate, certificate_warnings = _certificate_summary(apk, sanitize)
    record["certificate"] = certificate
    warnings.extend(certificate_warnings)
    analysis_error = analysis_error or bool(certificate_warnings)

    if token_cap_hit and "Indicator item cap reached: token_hashes." not in warnings:
        warnings.append("Indicator item cap reached: token_hashes.")

    indicators = {
        "urls": [],
        "domains": [],
        "ip_addresses": [],
        "cloud_endpoints": [],
        "token_hashes": [],
    }
    if not string_extraction_failed:
        try:
            indicator_strings, prefilter_capped = prefilter_strings(strings)
            if prefilter_capped and "String scan limit reached." not in warnings:
                warnings.append("String scan limit reached.")
                cap_hit = True
            extra_limit = MAX_INDICATOR_ITEMS + 1
            urls = extract_urls(indicator_strings, max_items=extra_limit, prefiltered=True)
            ip_addresses = extract_ip_addresses(
                indicator_strings, max_items=extra_limit, prefiltered=True
            )
            cloud_endpoints = extract_cloud_endpoints(
                indicator_strings, max_items=extra_limit, prefiltered=True
            )
            domains = extract_domains(urls + cloud_endpoints, max_items=extra_limit)
            candidates = {
                "urls": urls,
                "domains": domains,
                "ip_addresses": ip_addresses,
                "cloud_endpoints": cloud_endpoints,
                "token_hashes": sorted(token_hashes),
            }
            for field, values in candidates.items():
                if len(values) > MAX_INDICATOR_ITEMS:
                    warnings.append(f"Indicator item cap reached: {field}.")
                    cap_hit = True
                indicators[field] = values[:MAX_INDICATOR_ITEMS]
        except Exception:
            warnings.append("Indicator extraction failed.")
            analysis_error = True
            indicators = {
                "urls": [],
                "domains": [],
                "ip_addresses": [],
                "cloud_endpoints": [],
                "token_hashes": [],
            }
    record["indicators"] = indicators

    # RULE EXTENSION POINT: future rule evaluation belongs after indicator extraction.
    record["warnings"] = warnings
    record["features"] = compute_features(record)
    record["analysis_status"] = "partial" if analysis_error or cap_hit else "ok"
    if analysis_error:
        record["failure_reason"] = "analysis_error"
    elif cap_hit:
        record["failure_reason"] = "unpack_limit"
    else:
        record["failure_reason"] = None
    return record


def _finalize_record(record: dict) -> dict:
    """Apply schema string ceilings and refresh derived features before return."""
    app = record["app"]
    certificate = record["certificate"]
    indicators = record["indicators"]
    truncated_fields: list[str] = []

    for field in ("label", "package_name", "version_name"):
        value = app[field]
        limit = STRING_LIMITS[field]
        if isinstance(value, str) and len(value) > limit:
            app[field] = value[:limit]
            truncated_fields.append(field)

    subject = certificate["subject"]
    if isinstance(subject, str) and len(subject) > STRING_LIMITS["certificate.subject"]:
        certificate["subject"] = subject[:STRING_LIMITS["certificate.subject"]]
        truncated_fields.append("certificate.subject")

    for field in ("urls", "domains", "cloud_endpoints"):
        limit = STRING_LIMITS[f"indicators.{field}"]
        values = indicators[field]
        for index, value in enumerate(values):
            if isinstance(value, str) and len(value) > limit:
                values[index] = value[:limit]
                if field not in truncated_fields:
                    truncated_fields.append(field)

    record["warnings"].extend(f"{field} truncated" for field in truncated_fields)
    record["permissions"]["requested"] = sorted(set(record["permissions"]["requested"]))
    record["permissions"]["dangerous"] = sorted(set(record["permissions"]["dangerous"]))
    record["certificate"]["sha256_fingerprints"] = sorted(
        set(record["certificate"]["sha256_fingerprints"])
    )
    for field in ("urls", "domains", "ip_addresses", "cloud_endpoints", "token_hashes"):
        record["indicators"][field] = sorted(set(record["indicators"][field]))
    record["warnings"] = sorted(set(record["warnings"]))
    record["features"] = compute_features(record)
    return record


def _failed_record(job_id: str, claimed_filename: str | None, reason: str, warning: str) -> dict:
    intake = {
        "sha256": "0" * 64,
        "size_bytes": 0,
        "detected_type": "unknown",
    }
    record = _base_record(job_id, intake, claimed_filename)
    record["analysis_status"] = "failed"
    record["failure_reason"] = reason
    record["warnings"] = [warning]
    return _finalize_record(record)


def analyze_apk(path: str | os.PathLike[str], job_id: str, claimed_filename: str | None = None, timeout_seconds: float | None = None) -> dict:
    """Analyze an APK fully and never raise to the caller."""
    try:
        source = Path(path)
        budget = ANALYSIS_TIMEOUT_SECONDS if timeout_seconds is None else max(0.0, float(timeout_seconds))
        started = time.monotonic()
        intake_queue: Queue[dict | BaseException] = Queue(maxsize=1)

        def intake_worker() -> None:
            try:
                intake_queue.put(validate_intake(source))
            except BaseException as exc:
                intake_queue.put(exc)

        intake_thread = threading.Thread(target=intake_worker, daemon=True)
        intake_thread.start()
        intake_thread.join(budget)
        if intake_thread.is_alive():
            return _failed_record(job_id, claimed_filename, "timeout", "Input validation exceeded the time budget.")

        intake_outcome = intake_queue.get_nowait()
        if isinstance(intake_outcome, BaseException):
            raise intake_outcome
        intake = intake_outcome
        record = _base_record(job_id, intake, claimed_filename)

        if not intake["ok"]:
            reason = intake.get("failure_reason")
            if reason not in {"invalid_apk", "unpack_limit"}:
                reason = "analysis_error"
            warning = "Input exceeded configured limits." if reason == "unpack_limit" else "Input is not a valid APK."
            record["analysis_status"] = "failed"
            record["failure_reason"] = reason
            record["warnings"] = [warning]
            return _finalize_record(record)

        record["warnings"].extend(intake.get("warnings", []))
        remaining_budget = max(0.0, budget - (time.monotonic() - started))
        result_queue: Queue[dict | BaseException] = Queue(maxsize=1)

        def worker() -> None:
            try:
                result_queue.put(_extract(str(source), record))
            except BaseException as exc:
                result_queue.put(exc)

        # A daemon worker is the Windows-safe timeout mechanism: it avoids killing the process,
        # but prevents the worker thread from delaying process shutdown.
        worker_thread = threading.Thread(target=worker, daemon=True)
        worker_thread.start()
        worker_thread.join(remaining_budget)

        if worker_thread.is_alive():
            timeout_record = _base_record(job_id, intake, claimed_filename)
            timeout_record["warnings"].extend(intake.get("warnings", []))
            timeout_record["analysis_status"] = "failed"
            timeout_record["failure_reason"] = "timeout"
            timeout_record["warnings"].append("Androguard analysis exceeded the time budget.")
            return _finalize_record(timeout_record)

        try:
            outcome = result_queue.get_nowait()
        except Exception:
            return _failed_record(job_id, claimed_filename, "analysis_error", "Analysis failed unexpectedly.")

        if isinstance(outcome, BaseException):
            record["analysis_status"] = "partial"
            record["failure_reason"] = "analysis_error"
            record["warnings"].append("Analysis failed unexpectedly.")
            record["features"] = compute_features(record)
            return _finalize_record(record)
        return _finalize_record(outcome)
    except BaseException:
        return _failed_record(job_id, None, "analysis_error", "Analysis failed unexpectedly.")
