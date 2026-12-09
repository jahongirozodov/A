"""Record allowlisted settings from operator-supplied equipment evidence."""
from __future__ import annotations

from .camera_configuration import EVALUATORS as CAMERA_EVALUATORS
from .network_device_controls import evaluate_network_device_controls
from .printer_configuration import EVALUATORS as PRINTER_EVALUATORS


_Assessment = tuple[str, dict[str, object], str]
_Control = tuple[str, str, str, dict[str, object], str]
_MAX_RETENTION_DAYS = 2_147_483_647


def _flag(settings: object, key: str, enabled: str, disabled: str, missing: str) -> _Assessment:
    value = settings.get(key) if isinstance(settings, dict) else None
    if type(value) is not bool:
        return "not_checked", {}, missing
    return "observed", {key: value}, enabled if value else disabled


def _management_vlan(settings: object) -> _Assessment:
    vlan = settings.get("managementVlanId") if isinstance(settings, dict) else None
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        return "not_checked", {}, "Boshqaruv VLAN identifikatorining yaroqli qiymati yetishmaydi."
    return "observed", {"managementVlanId": vlan}, f"Boshqaruv VLAN identifikatori {vlan} deb ko‘rsatilgan."


def _network(settings: object) -> list[_Control]:
    acl = _flag(
        settings, "managementAclBound",
        "Boshqaruv interfeysiga ACL biriktirilgani ko‘rsatilgan.",
        "Boshqaruv interfeysiga ACL biriktirilmagani ko‘rsatilgan.",
        "Boshqaruv interfeysiga ACL biriktirilishi bo‘yicha aniq qiymat yetishmaydi.",
    )
    return [
        ("NET-MGMT-VLAN", "Boshqaruv VLAN identifikatori", *_management_vlan(settings)),
        ("NET-MGMT-ACL", "Boshqaruv interfeysiga ACL biriktirilishi", *acl),
        *evaluate_network_device_controls(settings),
    ]


def _nvr_retention(settings: object) -> _Assessment:
    fields = settings if isinstance(settings, dict) else {}
    mode = fields.get("retentionMode")
    days = fields.get("configuredRetentionDays")
    if mode == "fixed_days":
        if type(days) is not int or not 1 <= days <= _MAX_RETENTION_DAYS:
            return "not_checked", {}, "Kunlarda saqlash rejimi uchun yaroqli musbat muddat kerak."
        return ("observed", {"retentionMode": mode, "configuredRetentionDays": days},
                f"Yozuvlarni saqlash muddati {days} kun qilib sozlangan.")
    if mode == "capacity_based":
        if days is not None:
            return "not_checked", {}, "Sig‘imga bog‘liq saqlash rejimi bilan kunlarda muddat qiymati birga berilgan."
        return "observed", {"retentionMode": mode}, "Yozuvlarni saqlash sig‘imga bog‘liq rejimda sozlangan."
    return "not_checked", {}, "NVR yozuvlarini saqlash rejimi haqida yaroqli dalil yetishmaydi."


def _nvr(settings: object) -> list[_Control]:
    return [("NVR-RETENTION-CONFIG", "NVR yozuvlarini saqlash sozlamasi", *_nvr_retention(settings))]


DEVICE_EVALUATORS = {"network": _network, "printer": PRINTER_EVALUATORS["printer"], "iot": PRINTER_EVALUATORS["iot"], "nvr": _nvr, **CAMERA_EVALUATORS}
