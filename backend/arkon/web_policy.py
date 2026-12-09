"""Organization web policy applied to measured web facts when results are read (WEB-10, WEB-11).

The audit stores what it observed about every web service (ports, scheme, redirect, banner
products) as a ``web_policy_facts`` evidence record and leaves WEB-10 and WEB-11 ``not_checked``.
The organization policy is applied here, on the copy that ``analysis.enrich`` makes (at every checkpoint
and when a result is read). The engine's live snapshot is never modified and the saved result records the
policy version used, so the same evidence can be judged again under another policy version.

* ``webAccess`` (WEB-10): ``allowedPorts`` lists the web ports the organization allows;
  ``httpPolicy`` is ``allow``, ``redirect_only`` (plain HTTP may only redirect to HTTPS) or ``forbid``.
* ``forbiddenSoftware`` (WEB-11): entries ``product`` or ``product/version-prefix`` compared with the
  product names the web server itself announced. A banner is self-reported, so a match is a suspected
  finding and the absence of a match is never a pass.
"""
from __future__ import annotations

from .network import finding

HTTP_POLICIES = ("allow", "redirect_only", "forbid")
_ACCESS_FIELDS = {"allowedPorts", "httpPolicy"}
_MAX_ENTRY = 128


def validate_web_access(value):
    if not isinstance(value, dict):
        raise ValueError("Veb-kirish siyosati JSON obyekti bo‘lishi kerak.")
    if set(value) - _ACCESS_FIELDS:
        raise ValueError("Veb-kirish siyosatida noma’lum maydon bor (faqat allowedPorts va httpPolicy).")
    ports = value.get("allowedPorts")
    if ports is not None:
        if (not isinstance(ports, list) or not 1 <= len(ports) <= 200
                or any(type(port) is not int or not 1 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports)):
            raise ValueError("allowedPorts 1–65535 oralig‘idagi takrorlanmas butun sonlar ro‘yxati bo‘lishi kerak (1–200 ta).")
    policy = value.get("httpPolicy")
    if policy is not None and policy not in HTTP_POLICIES:
        raise ValueError("httpPolicy allow, redirect_only yoki forbid bo‘lishi kerak.")


def forbidden_rules(entries):
    """Parse ``product`` / ``product/version-prefix`` entries; anything else is ignored, not guessed."""
    rules = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, str) or not entry.strip() or len(entry) > _MAX_ENTRY or any(ord(c) < 32 for c in entry):
            continue
        product, _, prefix = entry.strip().partition("/")
        product, prefix = product.strip().lower(), prefix.strip()
        if product:
            rules.append((product, prefix, entry.strip()))
    return rules


def _version_matches(prefix, version):
    if not prefix:
        return True
    return isinstance(version, str) and (version == prefix or version.startswith(prefix + "."))


def _criterion(policy, field, rules):
    return {"field": field, "rules": rules, "policyVersion": policy.get("version", 1)}


def _facts(control):
    proof = control.get("evidence")
    if (not isinstance(proof, dict) or proof.get("method") != "web_policy_facts" or proof.get("source") != "network"
            or not isinstance(proof.get("details"), dict) or not isinstance(proof["details"].get("services"), list)):
        return None
    return proof["details"]


def _head_proof(device, port, fallback):
    """The HEAD response the banner was read from, so a finding cites the response itself."""
    for service in device.get("services", []):
        if service.get("port") == port:
            heads = [item for item in service.get("observations", [])
                     if isinstance(item, dict) and item.get("method") in {"http_head", "https_head"}]
            if heads:
                return heads[-1]
    return fallback


def _access(device, control, facts, policy, access, snapshot):
    ports, http = access.get("allowedPorts"), access.get("httpPolicy", "allow")
    if ports is None and http == "allow":
        return
    violations, unresolved = [], []
    for service in facts["services"]:
        port = service.get("port")
        if type(port) is not int:
            continue
        scheme = "HTTPS" if service.get("scheme") == "https" else "HTTP"
        if ports is not None and port not in ports:
            violations.append((port, "WEB-POLICY-PORT", f"{scheme}/{port} veb-porti ruxsat etilgan portlar ro‘yxatida yo‘q",
                               "Portni yopish yoki uni tashkilot siyosatidagi ruxsat etilgan ro‘yxatga rasman kiritish kerak."))
        if service.get("scheme") == "https" and http in {"forbid", "redirect_only"}:
            # An https-scheme port is only known to be encrypted when TLS (or an HTTP answer over TLS) was observed.
            # A port that answered neither may serve plain HTTP, so the policy cannot be judged for it.
            if service.get("confirmed") is not True and service.get("tlsConfirmed") is not True:
                unresolved.append(port)
        if service.get("scheme") == "http" and http in {"forbid", "redirect_only"}:
            if service.get("confirmed") is not True:
                unresolved.append(port)
            elif http == "forbid":
                violations.append((port, "WEB-POLICY-HTTP", f"HTTP/{port}: siyosat himoyalanmagan HTTP ni taqiqlaydi",
                                  "Xizmatni HTTPS ga o‘tkazing yoki HTTP portini yoping."))
            elif service.get("redirectsToHttps") is not True and service.get("redirectAmbiguous") is True:
                # The Location answer was repeated, cut or hostless: the redirect is neither observed nor ruled out.
                unresolved.append(port)
            elif service.get("redirectsToHttps") is not True:
                violations.append((port, "WEB-POLICY-HTTP", f"HTTP/{port}: siyosat faqat HTTPS ga yo‘naltirishga ruxsat beradi, ammo yo‘naltirish kuzatilmadi",
                                   "HTTP portida faqat HTTPS manziliga doimiy yo‘naltirish (301/308) qoldiring."))
    complete = facts.get("complete") is True
    if violations:
        outcome = "finding"
        reason = "Veb-kirish siyosatiga mos kelmaydi: " + "; ".join(text for _, _, text, _ in violations) + "."
    elif unresolved or not complete:
        outcome = "not_checked"
        reason = ("HTTP javobi, TLS yoki yo‘naltirish manzili aniq bo‘lmagan portlar (" + ", ".join(map(str, sorted(set(unresolved)))) + ") sababli siyosat to‘liq baholanmadi."
                  if unresolved else "Veb-portlarning hammasi tekshirilmagani uchun siyosatga muvofiqlik tasdiqlanmadi.")
    else:
        outcome = "pass"
        reason = "Tekshirilgan veb-portlarning hammasi tashkilot veb-kirish siyosatiga mos."
    if violations and (unresolved or not complete):
        reason += " Ba’zi veb-portlar to‘liq baholanmadi."
    rules = {key: access[key] for key in ("allowedPorts", "httpPolicy") if key in access}
    criterion = _criterion(policy, "webAccess", rules)
    control.update(status=outcome, outcome=outcome, policyCriterion=criterion, reason=reason)
    for port, code, text, recommendation in violations:
        item = finding(device["ip"], port, code, "Veb-xizmat tashkilot kirish siyosatiga mos kelmadi", "Past", control["evidence"],
                       f"{text[0].upper()}{text[1:]}. {recommendation}")
        item.update(deviceId=device["id"], outcome="finding", policyCriterion=criterion)
        device.setdefault("findings", []).append(item)
        snapshot.setdefault("findings", []).append(item)


def _software(device, control, facts, policy, rules, snapshot):
    matches, products_seen, undecidable = {}, 0, []
    for service in facts["services"]:
        port = service.get("port")
        for product in service.get("products", []) if isinstance(service.get("products"), list) else []:
            if not isinstance(product, dict) or not isinstance(product.get("product"), str):
                continue
            products_seen += 1
            for name, prefix, text in rules:
                if product["product"].strip().lower() != name:
                    continue
                if not prefix or _version_matches(prefix, product.get("version")):
                    matches.setdefault(port, []).append((text, product))
                elif not product.get("version"):
                    undecidable.append(port)
    criterion = _criterion(policy, "forbiddenSoftware", [text for _, _, text in rules])
    if matches:
        listed = "; ".join(f"{port}: " + ", ".join(sorted({text for text, _ in rows})) for port, rows in sorted(matches.items()))
        outcome, reason = "finding", ("Veb-server o‘zi e’lon qilgan dastur taqiqlangan ro‘yxatga mos keldi (" + listed +
                                      "). Banner o‘zi e’lon qilgan ma’lumot bo‘lgani uchun bu gumon darajasida.")
    elif products_seen:
        outcome = "observed"
        reason = ("Veb-serverlar e’lon qilgan dasturlar taqiqlangan ro‘yxatga mos kelmadi. Bu dastur yo‘qligining isboti emas: "
                  "banner yashirilgan yoki o‘zgartirilgan bo‘lishi mumkin.")
        if undecidable:
            reason += " Ba’zi bannerlarda versiya yo‘qligi uchun versiya chegarasi tekshirilmadi."
    else:
        outcome = "not_checked"
        reason = "Veb-server dastur nomini e’lon qilmadi; taqiqlangan ro‘yxat bilan solishtirib bo‘lmadi."
    control.update(status=outcome, outcome=outcome, policyCriterion=criterion, reason=reason)
    for port, rows in sorted(matches.items()):
        names = ", ".join(sorted({text for text, _ in rows}))
        item = finding(device["ip"], port, "WEB-POLICY-SOFTWARE", "Veb-xizmat taqiqlangan dasturni e’lon qildi", "O‘rta",
                       _head_proof(device, port, control["evidence"]),
                       f"Tashkilot siyosatida taqiqlangan dastur ({names}) banner orqali ko‘rindi. Uni almashtiring yoki "
                       "rasman istisno sifatida tasdiqlang; banner haqiqiy ekanini administrator tekshirsin.", confidence="suspected")
        item.update(deviceId=device["id"], outcome="finding", policyCriterion=criterion)
        device.setdefault("findings", []).append(item)
        snapshot.setdefault("findings", []).append(item)


def apply_web_policy(snapshot, policy):
    if snapshot.get("source") != "network" or snapshot.get("demo"):
        return
    access = policy.get("webAccess")
    access = access if isinstance(access, dict) and access else None
    if access is not None:
        try:
            validate_web_access(access)
        except (ValueError, TypeError):
            # A stored policy of the wrong shape is skipped, never trusted: WEB-10 then stays not_checked.
            access = None
    rules = forbidden_rules(policy.get("forbiddenSoftware"))
    if access is None and not rules:
        return
    for device in snapshot.get("devices", []):
        checks = device.get("checks", [])
        for identifier in ("WEB-10", "WEB-11"):
            same = [control for control in checks if control.get("id") == identifier]
            if len(same) != 1 or same[0].get("outcome") != "not_checked":
                continue
            facts = _facts(same[0])
            if facts is None:
                continue
            if identifier == "WEB-10" and access is not None:
                _access(device, same[0], facts, policy, access, snapshot)
            elif identifier == "WEB-11" and rules:
                _software(device, same[0], facts, policy, rules, snapshot)
