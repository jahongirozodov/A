"""Evaluate measured platform controls against optional organization thresholds."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .network import _url, finding


@dataclass(frozen=True)
class _Threshold:
    field: str
    check_id: str
    method: str
    measurement_unit: str
    limit_range: tuple[int, int]
    at_most: bool = True
    unit_multiplier: int = 1
    zero_is_unlimited: bool = False
    # Rules for services that can exist several times on one host (web ports) are keyed by port
    # and read the evidence record that names that exact endpoint.
    per_port: bool = False
    target_kind: str = "host"

    def accepts_limit(self, limit):
        return type(limit) is int and self.limit_range[0] <= limit <= self.limit_range[1]

    def expected_target(self, ip, port):
        return {"host": ip, "endpoint": f"{ip}:{port}", "https_url": _url(ip, port, True)}[self.target_kind]


_RULES = (
    _Threshold("windowsDefenderSignatureAgeMaxDays", "WIN-DEFENDER-SIGNATURE-AGE", "winrm_https_cim",
               "seconds", (1, 3650), unit_multiplier=86400),
    _Threshold("linuxSshAuthTriesMax", "LIN-SSH-MAX-AUTH-TRIES", "ssh_read_only", "attempts", (1, 65535)),
    _Threshold("linuxSshLoginGraceMaxSeconds", "LIN-SSH-LOGIN-GRACE", "ssh_read_only", "seconds", (1, 2147483647),
               zero_is_unlimited=True),
    _Threshold("adPasswordLengthMin", "AD-PASSWORD-MIN-LENGTH", "ldaps_domain_policy", "characters", (1, 65535),
               at_most=False),
    _Threshold("adPasswordHistoryMin", "AD-PASSWORD-HISTORY", "ldaps_domain_policy", "passwords", (0, 65535),
               at_most=False),
    _Threshold("adLockoutThresholdMax", "AD-LOCKOUT-THRESHOLD", "ldaps_domain_policy", "attempts", (1, 65535),
               zero_is_unlimited=True),
    _Threshold("webCertificateExpiryMinDays", "WEB-CERT-EXPIRY", "tls_handshake", "days", (1, 3650),
               at_most=False, per_port=True, target_kind="endpoint"),
    _Threshold("webHstsMaxAgeMinDays", "WEB-HSTS-MAX-AGE", "https_head", "seconds", (1, 3650),
               at_most=False, unit_multiplier=86400, per_port=True, target_kind="https_url"),
    # Camera and recorder controls (derived ONVIF analysis, one measurement per device at its ONVIF endpoint).
    _Threshold("cameraRetentionMinDays", "CAM-20", "camera_control_analysis", "seconds", (1, 3650),
               at_most=False, unit_multiplier=86400, target_kind="endpoint"),
    _Threshold("cameraAdminAccountsMax", "CAM-22", "camera_control_analysis", "accounts", (1, 1000),
               target_kind="endpoint"),
)
_FIELDS = {rule.field: rule for rule in _RULES}
_UNITS = {"seconds": "soniya", "days": "kun", "attempts": "ta urinish", "characters": "belgi", "passwords": "ta parol", "accounts": "ta hisob"}


def validate_platform_thresholds(value):
    if not isinstance(value, dict):
        raise ValueError("Platforma mezonlari JSON obyekti bo‘lishi kerak.")
    for name, limit in value.items():
        rule = _FIELDS.get(name)
        if rule is None:
            raise ValueError("Platforma siyosatida noma’lum mezon bor.")
        if not rule.accepts_limit(limit):
            lower, upper = rule.limit_range
            raise ValueError(f"{name} {lower}–{upper} oralig‘idagi butun son bo‘lishi kerak.")


def _measured_value(control, rule, ip):
    if control.get("status") != "observed" or control.get("outcome") != "observed":
        return None
    proof, measurement = control.get("evidence"), control.get("measurement")
    if not isinstance(proof, dict) or not isinstance(measurement, dict):
        return None
    port, value = control.get("port"), measurement.get("value")
    if type(port) is not int or not 1 <= port <= 65535 or type(value) is not int or value < 0:
        return None
    if proof.get("source") != "network" or proof.get("method") != rule.method or proof.get("target") != rule.expected_target(ip, port):
        return None
    return value if measurement.get("unit") == rule.measurement_unit else None


def apply_platform_thresholds(snapshot, policy):
    if snapshot.get("source") != "network" or snapshot.get("demo"):
        return
    thresholds = policy.get("platformThresholds", {})
    if not isinstance(thresholds, dict):
        return
    active = {rule.check_id: (rule, thresholds[rule.field]) for rule in _RULES
              if rule.accepts_limit(thresholds.get(rule.field))}
    if not active:
        return
    for device in snapshot.get("devices", []):
        checks = device.get("checks", [])
        counts = Counter(control.get("id") for control in checks)
        port_counts = Counter((control.get("id"), control.get("port")) for control in checks)
        for control in checks:
            identifier = control.get("id")
            if identifier not in active:
                continue
            rule, limit = active[identifier]
            unique = port_counts[(identifier, control.get("port"))] if rule.per_port else counts[identifier]
            if unique != 1:
                continue
            measured = _measured_value(control, rule, device.get("ip"))
            if measured is None:
                continue

            boundary = limit * rule.unit_multiplier
            passes = measured <= boundary if rule.at_most else measured >= boundary
            if rule.zero_is_unlimited and measured == 0:
                passes = False
            outcome = "pass" if passes else "finding"
            unit = "days" if rule.unit_multiplier > 1 else rule.measurement_unit
            criterion = {"field": rule.field, "limit": limit, "unit": unit,
                         "comparison": "at_most" if rule.at_most else "at_least", "policyVersion": policy.get("version", 1)}
            direction = "yuqori" if rule.at_most else "quyi"
            policy_reason = f"Tashkilot siyosatidagi {direction} chegara {limit} {_UNITS[unit]}."
            control.update(status=outcome, outcome=outcome, policyCriterion=criterion,
                           reason=" ".join(part for part in (control.get("reason"), policy_reason) if part))
            if passes:
                continue

            item = finding(device["ip"], control["port"], identifier,
                           f"{control['title']} tashkilot mezoniga mos kelmadi", "Past", control["evidence"],
                           f"{policy_reason} Sozlamani tashkilot administratori bilan ko‘rib chiqing.")
            item.update(deviceId=device["id"], outcome="finding", policyCriterion=criterion)
            device.setdefault("findings", []).append(item)
            snapshot.setdefault("findings", []).append(item)
