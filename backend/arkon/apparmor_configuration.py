"""Assess administrator-supplied AppArmor settings and aggregate profile counts."""
from __future__ import annotations


def _profile_count(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= 1_000_000 else None


def evaluate_apparmor_configuration(settings: object) -> list[tuple[str, str, str, dict, str]]:
    values = settings if isinstance(settings, dict) else {}
    enabled = values.get("appArmorEnabled")
    if enabled is True:
        enablement, enablement_details = "pass", {"appArmorEnabled": True}
        enablement_reason = "Taqdim etilgan konfiguratsiyada AppArmor yoqilgan."
    elif enabled is False:
        enablement, enablement_details = "finding", {"appArmorEnabled": False}
        enablement_reason = "Taqdim etilgan konfiguratsiyada AppArmor o‘chirilgan. Boshqa himoya mexanizmlari uchun alohida dalil kerak."
    else:
        enablement, enablement_details = "not_checked", {}
        enablement_reason = "AppArmor yoqilganini aniqlash uchun yaroqli qiymat yetishmaydi."

    enforce = _profile_count(values.get("appArmorEnforceProfiles"))
    complain = _profile_count(values.get("appArmorComplainProfiles"))
    modes_details = {name: count for name, count in (("appArmorEnforceProfiles", enforce),
                                                     ("appArmorComplainProfiles", complain)) if count is not None}
    if enabled is False and (enforce or complain):
        modes, modes_reason = "not_checked", "AppArmor o‘chirilgani haqidagi qiymat keltirilgan profil sonlariga zid."
    elif enforce is None or complain is None:
        modes, modes_reason = "not_checked", "Enforce va complain rejimlarining ikkalasi uchun yaroqli son kerak."
    else:
        modes = "observed"
        modes_reason = (f"Taqdim etilgan dalilda enforce rejimida {enforce} ta, complain rejimida {complain} ta profil qayd etilgan. "
                        "Xizmat yoki jarayonning himoya holati uchun alohida dalil kerak.")

    return [
        ("LIN-APPARMOR-ENABLED", "AppArmor yoqilganligi", enablement, enablement_details, enablement_reason),
        ("LIN-APPARMOR-PROFILE-MODES", "AppArmor profil rejimlari", modes, modes_details, modes_reason),
    ]
