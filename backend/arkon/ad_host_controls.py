"""AD-033, AD-034, AD-036, AD-037, AD-038, AD-041 and AD-044: the domain controller as a Windows host (TZ section 8).

These controls are about the controller's *own configuration*, which LDAP does not carry. They read checks the Windows collector stored for the same device
(WinRM over HTTPS, read-only CIM and ``StdRegProv`` ``Get*Value`` calls) and open no connection:

* ``WIN-DCSETTINGS`` (``windows_dc_read``): a fixed table of ``HKLM`` values of the Netlogon, NTDS, LSA/MSV1_0 and Point and Print policy keys;
* the earlier Windows checks ``WIN-SERVICES``, ``WIN-SETTINGS`` (``LmCompatibilityLevel``), ``WIN-SMB1``, ``WIN-SMB-SIGNING``, ``WIN-03``, ``WIN-28``, ``WIN-21``, ``WIN-33``.

Rules:

* A registry value that is *not set* is not a safe value: the documented default of the installed Windows build applies and this audit does not know it.
  Only a value that is **set and weak** is a ``finding``; a value that is set and strong is ``observed`` unless the control can prove the whole requirement.
* **No exploit and no authentication test.** ZeroLogon (CVE-2020-1472) and PrintNightmare (CVE-2021-34527) are judged from configuration values alone; the Netlogon
  secure channel is never attacked and no print driver is installed. Patch evidence cannot be proven here: the signed Windows catalogue lists update numbers, not CVEs,
  so the CVE stays a *candidate* (``patchConfirmed: false``) however the values read. These two controls never ``pass`` on a registry value.
* A value of the policy keys is what the registry *holds on the controller*. What a Group Policy object *declares* is judged from an offline import and
  stays a separate result (``ad_gpo_configuration``).
* A cause another check already records (``WIN-SMB1``, ``WIN-SMB-SIGNING``, ``WIN-33``) is not written a second time as a finding.
"""
from __future__ import annotations

from .camera_controls import single, unavailable
from .windows_controls import read
from .windows_hardening import Registry, service_enabled

TITLES = {
    "AD-033": "ZeroLogon bo‘yicha yangilanish va himoya konfiguratsiyasi",
    "AD-034": "PrintNightmare bo‘yicha yangilanish va Print Spooler siyosati",
    "AD-036": "NTLM autentifikatsiya siyosati",
    "AD-037": "LDAP imzolash va himoyalangan ulanish",
    "AD-038": "SMBv1 va SMB imzolash siyosati",
    "AD-041": "Credential Guard holati",
    "AD-044": "Domen kontrolleri ichki konfiguratsiyasi va ruxsatli xavfsizlik jurnallari",
}
_LM_LEVELS = {0: "LM va NTLM javoblari yuboriladi", 1: "LM va NTLM (kelishilsa NTLMv2 sessiya xavfsizligi)", 2: "faqat NTLM javobi", 3: "faqat NTLMv2 javobi",
              4: "faqat NTLMv2, kontroller LM ni rad etadi", 5: "faqat NTLMv2, kontroller LM va NTLM ni rad etadi"}
_SENDING = {0: "hammasiga ruxsat", 1: "audit (jurnalga yoziladi)", 2: "hammasi taqiqlangan"}
_RECEIVING = {0: "hammasiga ruxsat", 1: "domen hisoblari taqiqlangan", 2: "barcha hisoblar taqiqlangan"}
_AUDITING = {0: "o‘chirilgan", 1: "domen hisoblari uchun yoqilgan", 2: "barcha hisoblar uchun yoqilgan"}
_IN_DOMAIN = {0: "ruxsat", 1: "domen hisoblarining domen serverlariga NTLM i taqiqlangan", 3: "domen hisoblari uchun NTLM taqiqlangan", 5: "domen serverlariga NTLM taqiqlangan", 7: "barcha NTLM taqiqlangan"}
_DSRM = {0: "DSRM rejimida yuklangandagina", 1: "AD DS to‘xtatilganda", 2: "har doim"}
_NOT_SET = "belgilanmagan (Windows versiyasining standarti amal qiladi)"
_ADVICE = "Audit sozlamani o‘zgartirmaydi."


def _dc(ctx):
    """(Registry, None) of the domain-controller registry pass; (None, (outcome, reason, sources)) when it was not read (derive it with ``ctx.derive(control, *failure)``)."""
    got = read(ctx.checks, "WIN-DCSETTINGS", "dcSettings")
    if got is None:
        item = single(ctx.checks, "WIN-DCSETTINGS")
        if item is None:
            return None, ("not_checked", "Domen kontrolleri reyestr sozlamalari o‘qilmadi: bu qurilma uchun WinRM (Windows) tekshiruvi bajarilmagan yoki mashina roli (DomainRole) o‘qilmagan. "
                          "Bu qiymatlar LDAP orqali olinmaydi: domen kontrolleriga WinRM hisobi ham biriktirilishi kerak.", [])
        outcome, reason = unavailable(ctx.checks, "WIN-DCSETTINGS", "Domen kontrolleri reyestr sozlamalari")
        return None, (outcome, reason, [item] if item.get("evidence") else [])
    return Registry(*got), None


def _incomplete(*registries):
    """A sentence that says an answer as a whole is not clean, or "" when every given answer is complete (None is skipped). A value of an incomplete answer is still
    a fact when its own row is valid (``Registry.state`` already treats a repeated or invalid row as unknown), but the answer can never prove that a control is satisfied."""
    if all(item is None or item.complete for item in registries):
        return ""
    return " Reyestr javobi to‘liq emas (kesilgan, takrorlangan yoki yaroqsiz yozuv bor, yoki jadvaldagi ba’zi qiymatlar yo‘q): undan faqat o‘z yozuvi yaroqli bo‘lgan qiymatlar olinadi va u hech bir talabni tasdiqlamaydi."


def _shown(kind, value, labels=None):
    if kind == "value":
        return f"{value}" + (f" ({labels[value]})" if labels and value in labels else "")
    return {"unset": _NOT_SET, "denied": "ruxsat rad etildi"}.get(kind, "o‘qilmadi")


def _dword(registry, name, low=0, high=0xFFFFFFFF):
    """(kind, value): a read value outside the documented range is ``unknown``, never a verdict."""
    kind, value = registry.state(name)
    if kind == "value" and not (type(value) is int and low <= value <= high):
        return "unknown", None
    return kind, value


def _unreadable(ctx, control, registry, names, what, high=2):
    """The derived result when every one of ``names`` was denied, could not be read or held a value outside ``0..high``; None when at least one value is usable."""
    kinds = [_dword(registry, name, 0, high)[0] for name in names]
    if all(kind in {"denied", "unknown"} for kind in kinds):
        denied = any(kind == "denied" for kind in kinds)
        return ctx.derive(control, "permission_denied" if denied else "not_checked",
                          f"{what} reyestr qiymatlari " + ("o‘qishga ruxsat berilmadi." if denied else "o‘qilmadi yoki yaroqsiz qiymat qaytdi."), [registry.source])
    return None


def _patch_context(ctx):
    """What the stored update check says; it names update numbers, not CVEs, so it can never confirm that a CVE is fixed."""
    item = single(ctx.checks, "WIN-03")
    proof = item.get("evidence") if item else None
    details = proof.get("details") if isinstance(proof, dict) else None
    missing = details.get("missing") if isinstance(details, dict) and isinstance(details.get("missing"), list) else None
    return item, {"control": "WIN-03", "outcome": item.get("outcome") if item else None, "missingUpdates": len(missing) if missing is not None else None,
                  "mapsToCve": False}


# ---- AD-033: ZeroLogon -----------------------------------------------------------------------------------------------

def zerologon(ctx):
    registry, failed = _dc(ctx)
    if registry is None:
        return ctx.derive("AD-033", *failed)
    kind, value = _dword(registry, "dc.fullSecureChannel", 0, 1)
    patch_item, patch = _patch_context(ctx)
    sources = [registry.source] + ([patch_item] if patch_item is not None and patch_item.get("evidence") else [])
    details = {"cve": "CVE-2020-1472", "candidate": True, "patchConfirmed": False, "fullSecureChannelProtection": value if kind == "value" else None,
               "state": kind, "patchEvidence": patch, "exploitAttempted": False, "netlogonAuthenticated": False, "listComplete": registry.complete}
    if kind == "denied":
        return ctx.derive("AD-033", "permission_denied", "FullSecureChannelProtection qiymatini o‘qishga reyestr ruxsati berilmadi." + _incomplete(registry), sources, details)
    if kind == "unknown":
        return ctx.derive("AD-033", "not_checked", "FullSecureChannelProtection qiymati o‘qilmadi yoki yaroqsiz; xulosa chiqarilmadi." + _incomplete(registry), sources, details)
    tail = (" Yamoq holati aniqlanmadi: imzolangan Windows katalogi yangilanish raqamlarini beradi, CVE raqamini emas, shu sababli CVE-2020-1472 tasdiqlanmagan nomzod bo‘lib qoladi. "
            "Netlogon xavfsiz kanaliga hech qanday hujum yoki autentifikatsiya sinovi qilinmadi.")
    if patch["missingUpdates"]:
        tail += f" Katalog bo‘yicha {patch['missingUpdates']} ta yangilanish yetishmaydi (WIN-03)."
    tail += _incomplete(registry)
    if kind == "value" and value == 0:
        result = ctx.derive("AD-033", "finding", "Netlogon xavfsiz kanalining majburiy rejimi aniq o‘chirilgan (FullSecureChannelProtection=0): yamoq o‘rnatilmagan kontrollerda himoyalanmagan "
                            "ulanishlarga ruxsat beradi." + tail, sources, details)
        ctx.add_finding("AD-033", "ZeroLogon nomzodi: Netlogon xavfsiz kanal majburiy rejimi o‘chirilgan", "Yuqori", result,
                        "Avgust 2020 va undan keyingi yangilanishlar o‘rnatilganini tasdiqlang va majburiy rejimni yoqing (FullSecureChannelProtection=1 yoki siyosat). " + _ADVICE, "suspected")
        return result
    if kind == "value":
        return ctx.derive("AD-033", "observed", "Netlogon xavfsiz kanalining majburiy rejimi yoqilgan (FullSecureChannelProtection=1)." + tail, sources, details)
    return ctx.derive("AD-033", "observed", "FullSecureChannelProtection belgilanmagan: yamoq o‘rnatilgan Windows buildlarida majburiy rejim standart, boshqalarida u yoqilmagan bo‘lishi mumkin." + tail, sources, details)


# ---- AD-034: PrintNightmare ------------------------------------------------------------------------------------------

def _spooler(ctx):
    """(rows, state, source): the Print Spooler row of the stored service list; ``state`` is ``enabled``, ``disabled``, ``manual`` or ``unknown``; None without a usable list."""
    got = read(ctx.checks, "WIN-SERVICES", "services")
    if got is None:
        return None
    rows, complete, source = got
    spooler = [row for row in rows if isinstance(row.get("Name"), str) and row["Name"].casefold() == "spooler"]
    if len(spooler) != 1 or not complete:
        return rows, "unknown", source, None
    row = spooler[0]
    running = service_enabled(row)
    mode = row.get("StartMode").strip().casefold() if isinstance(row.get("StartMode"), str) else None
    state = "enabled" if running is True else "disabled" if running is False and mode == "disabled" else "manual" if running is False else "unknown"
    return rows, state, source, row


def point_and_print(registry):
    """(weak settings, values) of the Point and Print policy values; a value that is not set is not weak."""
    values, weak = {}, []
    for name, label, weak_value in (("print.noWarning", "NoWarningNoElevationOnInstall", 1), ("print.updatePrompt", "UpdatePromptSettings", 2), ("print.restrictDrivers", "RestrictDriverInstallationToAdministrators", 0)):
        kind, value = _dword(registry, name, 0, 2)
        values[label] = value if kind == "value" else None
        if kind == "value" and value == weak_value:
            weak.append(f"{label}={value}")
    kind, value = _dword(registry, "print.remoteRpc", 0, 2)
    values["RegisterSpoolerRemoteRpcEndPoint"] = value if kind == "value" else None
    return weak, values


def print_spooler(ctx):
    registry, failed = _dc(ctx)
    spooler = _spooler(ctx)
    if registry is None and spooler is None:
        return ctx.derive("AD-034", *failed)
    weak, values = point_and_print(registry) if registry is not None else ([], {})
    patch_item, patch = _patch_context(ctx)
    state = spooler[1] if spooler is not None else "unknown"
    sources = [item for item in (spooler[2] if spooler is not None else None, registry.source if registry is not None else None, patch_item) if item is not None and item.get("evidence")]
    details = {"cve": "CVE-2021-34527", "candidate": True, "patchConfirmed": False, "spoolerState": state, "spoolerRead": spooler is not None, "pointAndPrint": values,
               "weakPointAndPrint": weak, "pointAndPrintRead": registry is not None, "pointAndPrintComplete": registry.complete if registry is not None else None,
               "patchEvidence": patch, "driverInstalled": False, "gpoDeclarationSeparate": True}
    tail = (" Yamoq holati aniqlanmadi (signed katalog CVE raqamini bermaydi), CVE-2021-34527 tasdiqlanmagan nomzod. Hech qanday drayver o‘rnatilmadi. "
            "Point and Print qiymatlari DC reyestridagi amaldagi qiymat; GPO e’lon qilgan talab oflayn importda alohida ko‘riladi.") + _incomplete(registry)
    if state == "enabled":
        extra = f" Point and Print siyosatidagi zaif qiymatlar: {', '.join(weak)}." if weak else ""
        result = ctx.derive("AD-034", "finding", "Print Spooler xizmati domen kontrollerida yoqilgan (ishlayapti yoki avtomatik boshlanadi). Kontrollerda bu xizmat odatda kerak emas: "
                            "PrintNightmare turidagi hujum yuzasini hosil qiladi." + extra + tail, sources, details)
        ctx.add_finding("AD-034", "Domen kontrollerida Print Spooler yoqilgan (PrintNightmare nomzodi)", "Yuqori", result,
                        "Kontrollerda Print Spooler ni to‘xtatish va o‘chirish imkonini tasdiqlang; zarur bo‘lsa Point and Print ni cheklang. " + _ADVICE, "suspected")
        return result
    if state == "disabled":
        extra = f" Point and Print siyosatida zaif qiymat bor ({', '.join(weak)}), lekin xizmat o‘chirilgani uchun ta’sir qilmaydi." if weak else ""
        return ctx.derive("AD-034", "pass", "Print Spooler xizmati domen kontrollerida to‘xtagan va o‘chirilgan (StartMode=Disabled): spooler orqali hujum yuzasi yo‘q." + extra
                          + " Bu xulosa spooler holatiga tegishli; yamoq o‘rnatilganligi baholanmadi." + _incomplete(registry), sources, details)
    label = {"manual": "xizmat to‘xtagan, lekin qo‘lda ishga tushiriladigan (StartMode=Manual): chaqiruv bilan ishga tushishi mumkin", "unknown": "xizmat holati aniqlanmadi"}[state]
    if state == "unknown" and spooler is None:
        label = "xizmatlar ro‘yxati o‘qilmadi"
    extra = f" Point and Print siyosatidagi zaif qiymatlar: {', '.join(weak)}." if weak else ""
    return ctx.derive("AD-034", "observed", f"Print Spooler: {label}.{extra}{tail} O‘tdi deb belgilanmadi.", sources, details)


# ---- AD-036: NTLM ----------------------------------------------------------------------------------------------------

def _ntlm_held(ctx):
    """True when ``WIN-33`` already records NTLMv1 / LM as enabled."""
    item = single(ctx.checks, "WIN-33")
    proof = item.get("evidence") if item else None
    details = proof.get("details") if isinstance(proof, dict) else None
    components = details.get("components") if isinstance(details, dict) else None
    return bool(item and item.get("outcome") == "finding" and isinstance(components, list)
                and any(isinstance(row, dict) and row.get("name") == "NTLMv1 / LM" and row.get("state") == "enabled" for row in components))


def ntlm(ctx):
    registry, failed = _dc(ctx)
    settings = read(ctx.checks, "WIN-SETTINGS", "settings")
    levels = Registry(*settings) if settings is not None else None
    if registry is None and levels is None:
        return ctx.derive("AD-036", *failed)
    kind, level = _dword(levels, "legacy.lmCompat", 0, 5) if levels is not None else ("unknown", None)
    rows = {}
    if registry is not None:
        for name, key, labels in (("dc.restrictNtlmInDomain", "restrictNtlmInDomain", _IN_DOMAIN), ("ntlm.restrictSending", "restrictSending", _SENDING),
                                  ("ntlm.restrictReceiving", "restrictReceiving", _RECEIVING), ("ntlm.auditReceiving", "auditReceiving", _AUDITING)):
            state, value = _dword(registry, name, 0, 7)
            rows[key] = {"state": state, "value": value if state == "value" else None, "meaning": labels.get(value) if state == "value" else None}
    sources = [item for item in (levels.source if levels is not None else None, registry.source if registry is not None else None) if item is not None]
    details = {"lmCompatibilityLevel": level if kind == "value" else None, "lmCompatibilityState": kind, "lmMeaning": _LM_LEVELS.get(level) if kind == "value" else None, "registry": rows,
               "registryRead": registry is not None, "gpoDeclarationSeparate": True, "policyApplied": False,
               "listComplete": all(item.complete for item in (levels, registry) if item is not None), "lmListComplete": levels.complete if levels is not None else None}
    shown = [f"LmCompatibilityLevel: {_shown(kind, level, _LM_LEVELS)}"] + [f"{key}: {_shown(row['state'], row['value'], None)}" + (f" ({row['meaning']})" if row["meaning"] else "") for key, row in rows.items()]
    text = ("Domen kontrollerining NTLM sozlamalari (reyestrdagi qiymatlar): " + "; ".join(shown) + ". GPO e’lon qilgan talab oflayn importda alohida ko‘riladi."
            + _incomplete(levels, registry))
    if kind == "value" and level < 3:
        result = ctx.derive("AD-036", "finding", f"Kontrollerda LM yoki NTLMv1 javoblari ruxsat etilgan (LmCompatibilityLevel={level}: {_LM_LEVELS[level]}). " + text, sources, details)
        if not _ntlm_held(ctx):
            ctx.add_finding("AD-036", "Domen kontrollerida LM/NTLMv1 ruxsat etilgan", "Yuqori", result,
                            "LmCompatibilityLevel ni kamida 5 ga (faqat NTLMv2) ko‘tarish rejasini ilovalar moslygi bilan tuzing. " + _ADVICE)
        return result
    if kind == "unknown" and not rows:
        return ctx.derive("AD-036", "not_checked", "NTLM sozlamalari o‘qilmadi yoki yaroqsiz qiymat qaytdi." + _incomplete(levels, registry), sources, details)
    if kind == "denied" and not rows:
        return ctx.derive("AD-036", "permission_denied", "NTLM sozlamalarini o‘qishga reyestr ruxsati berilmadi." + _incomplete(levels, registry), sources, details)
    return ctx.derive("AD-036", "observed", text + " NTLM siyosatini baholash uchun tashkilot mezoni (Sozlamalar › Siyosat) kerak; mezonsiz o‘tdi deb belgilanmadi.", sources, details)


# ---- AD-037: LDAP signing and channel binding ------------------------------------------------------------------------

_SIGNING = {0: "imzo kerak emas", 1: "imzo kelishiladi (majburiy emas)", 2: "imzo majburiy"}
_BINDING = {0: "o‘chirilgan", 1: "qo‘llab-quvvatlanganda", 2: "doim majburiy"}


def ldap_protection(ctx):
    registry, failed = _dc(ctx)
    if registry is None:
        return ctx.derive("AD-037", *failed)
    unreadable = _unreadable(ctx, "AD-037", registry, ("dc.ldapSigning", "dc.ldapChannelBinding"), "LDAP imzolash va kanal bog‘lash")
    if unreadable is not None:
        return unreadable
    sign_kind, signing = _dword(registry, "dc.ldapSigning", 0, 2)
    bind_kind, binding = _dword(registry, "dc.ldapChannelBinding", 0, 2)
    details = {"ldapServerIntegrity": signing if sign_kind == "value" else None, "signingState": sign_kind, "ldapEnforceChannelBinding": binding if bind_kind == "value" else None,
               "bindingState": bind_kind, "auditConnectionSeparate": True, "unsignedBindAttempted": False, "listComplete": registry.complete}
    text = (f"LDAPServerIntegrity: {_shown(sign_kind, signing, _SIGNING)}; LdapEnforceChannelBinding: {_shown(bind_kind, binding, _BINDING)}. "
            "Auditning o‘z LDAPS ulanishi (AD-LDAPS-VERIFIED) TLS bilan tasdiqlangan, bu serverning imzo talabini bildirmaydi va alohida baholanadi; "
            "imzosiz ulanish sinab ko‘rilmadi." + _incomplete(registry))
    weak = []
    if sign_kind == "value" and signing < 2:
        weak.append(f"LDAP imzolash majburiy emas (LDAPServerIntegrity={signing})")
    if bind_kind == "value" and binding == 0:
        weak.append("LDAPS kanal bog‘lash o‘chirilgan (LdapEnforceChannelBinding=0)")
    if weak:
        # a definite weak value on a valid row is a fact even in an incomplete answer; only a pass needs the whole answer
        result = ctx.derive("AD-037", "finding", "; ".join(weak) + ". " + text, [registry.source], details)
        ctx.add_finding("AD-037", "LDAP imzolash yoki kanal bog‘lash majburiy emas", "Yuqori", result,
                        "Mijozlar moslashganini tekshirgach «Domain controller: LDAP server signing requirements = Require signing» va kanal bog‘lashni «Always» ga o‘tkazish haqida qaror qiling. " + _ADVICE)
        return result
    if registry.complete and sign_kind == "value" and bind_kind == "value" and signing == 2 and binding == 2:
        return ctx.derive("AD-037", "pass", "LDAP imzolash ham, kanal bog‘lash ham majburiy. " + text, [registry.source], details)
    open_items = [name for name, kind in (("LDAPServerIntegrity", sign_kind), ("LdapEnforceChannelBinding", bind_kind)) if kind != "value"]
    if open_items:
        note = f" Belgilanmagan yoki o‘qilmagan: {', '.join(open_items)}: Windows versiyasining standarti amal qiladi, u bu o‘qishda noma’lum."
    elif signing == 2 and binding == 2:
        note = " Ikkala qiymat ham majburiy, lekin javob to‘liq emasligi sababli bu to‘liq tasdiq hisoblanmaydi."
    else:
        note = " Kanal bog‘lash faqat qo‘llab-quvvatlanganda talab qilinadi."
    return ctx.derive("AD-037", "observed", text + note + " O‘tdi deb belgilanmadi.", [registry.source], details)


# ---- AD-038: SMB -----------------------------------------------------------------------------------------------------

def smb(ctx):
    parts = []
    for identifier, label in (("WIN-SMB1", "SMBv1 server protokoli"), ("WIN-SMB-SIGNING", "SMB imzolash talabi")):
        item = single(ctx.checks, identifier)
        parts.append((identifier, label, item if item is not None and isinstance(item.get("evidence"), dict) else None))
    sources = [item for _identifier, _label, item in parts if item is not None]
    details = {"sources": [{"control": identifier, "outcome": item.get("outcome") if item else None} for identifier, _label, item in parts], "relayed": True}
    if not sources:
        return ctx.derive("AD-038", "not_checked", "SMB sozlamalari bu qurilma uchun o‘qilmadi: Windows tekshiruvi (WIN-SMB1, WIN-SMB-SIGNING) mavjud emas. "
                          "LDAP katalogi orqali bu ma’lumot olinmaydi; domen kontrolleriga WinRM hisobi ham biriktiring.")
    outcomes = {identifier: item.get("outcome") if item else None for identifier, _label, item in parts}
    said = "; ".join(f"{label}: {item.get('reason') or item.get('outcome')}" for _identifier, label, item in parts if item is not None)
    bad = [label for identifier, label, item in parts if item is not None and outcomes[identifier] == "finding"]
    if bad:
        return ctx.derive("AD-038", "finding", f"Domen kontrollerida SMB xavfsizlik sozlamasi talabga mos emas: {', '.join(bad)}. Bu topilma shu qurilmaning Windows tekshiruvida alohida qayd etilgan "
                          f"(WIN-SMB1, WIN-SMB-SIGNING). {said}", sources, details)
    for name in ("permission_denied", "error"):
        if name in outcomes.values():
            return ctx.derive("AD-038", name, "SMB sozlamalari to‘liq o‘qilmadi: " + said, sources, details)
    if all(outcomes[identifier] == "pass" for identifier in outcomes):
        return ctx.derive("AD-038", "pass", f"SMBv1 server protokoli o‘chirilgan va SMB serveri imzoni talab qiladi. {said} SMBv1 mijoz komponenti va SMB shifrlash alohida tekshiruvlarda.", sources, details)
    return ctx.derive("AD-038", "observed", f"SMB sozlamalari to‘liq tasdiqlanmadi: {said} O‘tdi deb belgilanmadi.", sources, details)


# ---- AD-041: Credential Guard ----------------------------------------------------------------------------------------

def credential_guard(ctx):
    item = single(ctx.checks, "WIN-28")
    if item is None or not isinstance(item.get("evidence"), dict):
        return ctx.derive("AD-041", "not_checked", "Credential Guard holati bu qurilma uchun o‘qilmadi: Windows tekshiruvi (WIN-28) mavjud emas. Domen kontrolleriga WinRM hisobi ham biriktiring.")
    outcome = item.get("outcome")
    details = {"relayedFrom": "WIN-28", "relayedOutcome": outcome, "domainControllerSupported": False}
    return ctx.derive("AD-041", "observed", f"Shu domen kontrollerining Credential Guard holati (WIN-28 natijasi: {outcome}): {item.get('reason') or 'sabab ko‘rsatilmagan'} "
                      "Microsoft hujjatlariga ko‘ra Credential Guard domen kontrollerlarida qo‘llab-quvvatlanmaydi, shu sababli bu holat AD darajasidagi talab sifatida baholanmadi "
                      "va topilma yozilmadi. Domenga a’zo serverlar va ish stansiyalarining Credential Guard holati ularning o‘z WIN-28 nazoratida; GPO e’loni oflayn importda alohida ko‘riladi.",
                      [item], details)


# ---- AD-044: the controller's own configuration ----------------------------------------------------------------------

def controller_configuration(ctx):
    registry, failed = _dc(ctx)
    if registry is None:
        return ctx.derive("AD-044", *failed)
    kind, dsrm = _dword(registry, "dc.dsrmLogon", 0, 2)
    paths = {key: registry.text(name) for key, name in (("sysvol", "dc.sysvolPath"), ("ntdsDatabase", "dc.ntdsDatabase"), ("ntdsLogs", "dc.ntdsLogs"))}
    log = single(ctx.checks, "WIN-21")
    proof = log.get("evidence") if log else None
    log_details = proof.get("details") if isinstance(proof, dict) and isinstance(proof.get("details"), dict) else {}
    security_log = ({"sizeMB": log_details.get("maxFileSizeMB"), "overwritePolicy": log_details.get("overwritePolicy"), "overwriteOutDatedDays": log_details.get("overwriteOutDatedDays")}
                    if log is not None and log.get("outcome") == "observed" and type(log_details.get("maxFileSizeMB")) is int else None)
    details = {"dsrmAdminLogonBehavior": dsrm if kind == "value" else None, "dsrmState": kind, "dsrmMeaning": _DSRM.get(dsrm) if kind == "value" else None, "paths": paths,
               "securityLog": security_log, "auditPolicyRead": False, "eventsRead": False, "policyApplied": False, "listComplete": registry.complete}
    sources = [registry.source] + ([log] if security_log is not None and log.get("evidence") else [])
    shown = [f"DSRM hisobi bilan kirish: {_shown(kind, dsrm, _DSRM)}"]
    for key, label in (("ntdsDatabase", "NTDS bazasi"), ("ntdsLogs", "NTDS jurnallari"), ("sysvol", "SYSVOL")):
        shown.append(f"{label}: {paths[key] or 'o‘qilmadi'}")
    if security_log is not None:
        shown.append(f"Security jurnali eng ko‘pi bilan {security_log['sizeMB']} MB, to‘lganda: {security_log['overwritePolicy']}")
    text = ("Domen kontrollerining ichki sozlamalari (faqat reyestr qiymatlari): " + "; ".join(shown) + ". Hodisalar mazmuni va audit siyosati (auditpol) jonli o‘qilmaydi: audit siyosati oflayn import bilan ko‘riladi; "
            "Security jurnali o‘lchami uchun tashkilot mezoni Windows siyosatida (WIN-21)." + _incomplete(registry))
    if kind == "value" and dsrm == 2:
        result = ctx.derive("AD-044", "finding", "DSRM administrator hisobi bilan tarmoq orqali har doim kirish mumkin (DsrmAdminLogonBehavior=2): bu hisobning paroli domen siyosatiga bo‘ysunmaydi. " + text,
                            sources, details)
        ctx.add_finding("AD-044", "DSRM administrator hisobi bilan har doim kirishga ruxsat berilgan", "Yuqori", result,
                        "DsrmAdminLogonBehavior ni 0 yoki 1 ga qaytarish imkonini tasdiqlang va DSRM parolini muntazam almashtiring. " + _ADVICE)
        return result
    if kind == "denied" and not any(paths.values()):
        return ctx.derive("AD-044", "permission_denied", "DC ichki sozlamalarini o‘qishga reyestr ruxsati berilmadi." + _incomplete(registry), [registry.source], details)
    return ctx.derive("AD-044", "observed", text + " Tashkilot mezoni berilmaguncha va audit siyosati o‘qilmaguncha o‘tdi deb belgilanmadi.", sources, details)


STEPS = ((zerologon, ("AD-033",)), (print_spooler, ("AD-034",)), (ntlm, ("AD-036",)), (ldap_protection, ("AD-037",)), (smb, ("AD-038",)), (credential_guard, ("AD-041",)),
         (controller_configuration, ("AD-044",)))
