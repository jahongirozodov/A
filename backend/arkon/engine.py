"""Local asynchronous audit coordinator with explicit scope and evidence.

The engine has no public listener and does not persist credentials. The desktop
API supplies scoped vault records and an incremental snapshot persistence hook.
"""
from __future__ import annotations

import copy
import ipaddress
import platform
import socket
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Callable

from .collectors import capabilities, collect_for_host
from .network import DEFAULT_PORTS, check, clean_text, evidence, inspect_host, stable_id, utc_now
from .scope import ScopePlan, address_in_scope, parse_scope


PHASES = [
    {"key": "preflight", "label": "Tayyorgarlik", "index": 0},
    {"key": "discovery", "label": "Qurilmalarni aniqlash", "index": 1},
    {"key": "checking", "label": "Xavfsizlik tekshiruvi", "index": 2},
    {"key": "reporting", "label": "Natijalarni tayyorlash", "index": 3},
    {"key": "complete", "label": "Yakunlandi", "index": 4},
]


def _integer(value, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} butun son bo‘lishi kerak.")
    if isinstance(value, str) and not value.isdigit():
        raise ValueError(f"{name} butun son bo‘lishi kerak.")
    if not isinstance(value, (str, int)):
        raise ValueError(f"{name} butun son bo‘lishi kerak.")
    number = int(value)
    if not minimum <= number <= maximum:
        raise ValueError(f"{name} {minimum}–{maximum} oralig‘ida bo‘lishi kerak.")
    return number


def _authorization(value: dict) -> datetime:
    if not isinstance(value, dict) or value.get("confirmed") is not True:
        raise ValueError("Audit uchun vakolat tasdig‘i talab qilinadi.")
    raw = value.get("expiresAt")
    if not isinstance(raw, str):
        raise ValueError("Vakolatning expiresAt muddati kiritilmagan.")
    try:
        expiry = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (ValueError, TypeError) as error:
        raise ValueError("Vakolat muddati ISO sana-vaqt shaklida bo‘lishi kerak.") from error
    if expiry.tzinfo is None:
        raise ValueError("Vakolat muddati timezone bilan kiritilishi kerak.")
    expiry = expiry.astimezone(timezone.utc)
    if expiry <= datetime.now(timezone.utc):
        raise ValueError("Audit vakolatining muddati tugagan.")
    return expiry


def _local_inventory() -> dict:
    inventory = {"hostname": socket.gethostname(), "os": platform.system(),
                 "osRelease": platform.release(), "architecture": platform.machine(),
                 "interfaces": [], "domainMembershipRequired": False}
    try:
        import psutil
        for name, values in psutil.net_if_addrs().items():
            rows = []
            for value in values:
                if value.family in (socket.AF_INET, socket.AF_INET6):
                    rows.append({"address": value.address, "netmask": value.netmask})
            inventory["interfaces"].append({"name": name, "addresses": rows})
    except (ImportError, OSError):
        inventory["interfaceLimitation"] = "Lokal interfeys inventari olinmadi."
    return inventory


class _Run:
    def __init__(self, plan: ScopePlan, request: dict, expiry: datetime):
        self.plan, self.request, self.expiry = plan, request, expiry
        self.resume_event = threading.Event()
        self.resume_event.set()
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.inflight: set = set()
        self.monotonic_started = time.monotonic()
        self.paused_at: float | None = None
        self.paused_total = 0.0
        self.credentials: list[dict] = []
        self.completed = 0
        self.snapshot = {
            "schemaVersion": "2.0", "auditId": "AUD-" + uuid.uuid4().hex[:16].upper(),
            "scope": plan.normalized, "source": "network", "demo": False, "networkRequests": True,
            "startedAt": utc_now(), "finishedAt": None, "elapsedMs": 0, "progress": 0,
            "phase": copy.deepcopy(PHASES[0]), "devices": [], "findings": [], "advisories": [], "events": [],
            "coverage": {"planned": len(plan.addresses), "discovered": 0, "checked": 0,
                         "limited": 0, "unreachable": 0, "pending": len(plan.addresses)},
            "modules": [
                {"id": "preflight", "name": "Scope va vakolat", "status": "running"},
                {"id": "network", "name": "TCP / HTTP / TLS", "status": "waiting"},
                {"id": "authenticated", "name": "Hisob bilan tekshiruvlar", "status": "waiting"},
                {"id": "analysis", "name": "Dalillarni tahlil qilish", "status": "waiting"},
                {"id": "reporting", "name": "Natijalarni saqlash", "status": "waiting"},
            ],
            "partial": True, "complete": False, "resultStatus": "running", "revision": 1,
            "authorization": {"confirmed": True, "expiresAt": expiry.isoformat(),
                              "acknowledgedAt": utc_now()},
            "configuration": {"ports": request["ports"], "timeoutMs": request["timeoutMs"],
                              "concurrency": request["concurrency"], "maxHosts": request["maxHosts"],
                              "exclusions": list(plan.exclusions), "excludedCount": plan.excluded_count,
                              "credentialCount": len(request["credentialIds"]),
                              "resolvedHostnames": plan.hostnames},
            "capabilities": capabilities(), "limitations": [
                "Audit faqat berilgan scope va portlarni tekshiradi; topilgan boshqa tarmoqlar qo‘shilmaydi.",
                "Ochiq port OS, qurilma turi, CVE yoki barcha ichki sozlamalarni tasdiqlamaydi.",
                "Javob yo‘qligi qurilma o‘chirilganini anglatmaydi.",
                "SCADA va ASUTP tekshiruvlari qo‘llanmaydi; bunday manzillar scope orqali istisno qilinishi kerak.",
            ],
            "eventCount": 0,
        }

    def elapsed_ms(self) -> int:
        end = self.paused_at if self.paused_at is not None else time.monotonic()
        return max(0, round((end - self.monotonic_started - self.paused_total) * 1000))


class AuditEngine:
    def __init__(self, on_snapshot: Callable[[dict], None] | None = None,
                 credential_lookup: Callable[[str], dict] | None = None,
                 knowledge_lookup: Callable | None = None):
        self._on_snapshot = on_snapshot
        self._credential_lookup = credential_lookup
        self._knowledge_lookup = knowledge_lookup
        self._lock = threading.RLock()
        self._publish_lock = threading.Lock()
        self._runs: dict[str, _Run] = {}
        self._latest: str | None = None
        self._closed = False

    def start(self, request: dict) -> dict:
        if not isinstance(request, dict):
            raise ValueError("Audit so‘rovi JSON obyekt bo‘lishi kerak.")
        expiry = _authorization(request.get("authorization"))
        maximum = _integer(request.get("maxHosts", 4096), "maxHosts", 1, 65536)
        timeout = _integer(request.get("timeoutMs", 500), "timeoutMs", 100, 10000)
        concurrency = _integer(request.get("concurrency", 16), "concurrency", 1, 64)
        collector_timeout = _integer(request.get("collectorTimeoutMs", 15000), "collectorTimeoutMs", 1000, 60000)
        ports = request.get("ports", DEFAULT_PORTS)
        if not isinstance(ports, list) or not 1 <= len(ports) <= 64:
            raise ValueError("Portlar ro‘yxati 1–64 elementdan iborat bo‘lishi kerak.")
        ports = list(dict.fromkeys(_integer(port, "port", 1, 65535) for port in ports))
        credential_ids = request.get("credentialIds", [])
        if not isinstance(credential_ids, list) or len(credential_ids) > 64 or any(not isinstance(item, str) or not item or len(item) > 200 for item in credential_ids):
            raise ValueError("credentialIds 0–64 ta haqiqiy hisob ID ro‘yxati bo‘lishi kerak.")
        exclusions = request.get("exclusions", [])
        if not isinstance(exclusions, (str, list)):
            raise ValueError("Istisnolar ro‘yxat yoki satr bo‘lishi kerak.")
        raw_scope = request.get("scope", "")
        if not isinstance(raw_scope, (str, list)):
            raise ValueError("Scope IP/CIDR/hostname matni bo‘lishi kerak.")
        if isinstance(raw_scope, list) and any(not isinstance(item, str) for item in raw_scope):
            raise ValueError("Scope elementlari satr bo‘lishi kerak.")
        if isinstance(exclusions, list) and any(not isinstance(item, str) for item in exclusions):
            raise ValueError("Istisno elementlari satr bo‘lishi kerak.")
        with self._lock:
            if self._closed:
                raise RuntimeError("Audit engine yopilgan.")
            if self.is_busy():
                raise RuntimeError("Bitta audit allaqachon bajarilmoqda.")
            plan = parse_scope(raw_scope, exclusions, maximum)
            _authorization(request.get("authorization"))  # DNS resolution may consume time.
            normalized = {"scope": raw_scope, "ports": ports, "exclusions": exclusions,
                          "maxHosts": maximum, "timeoutMs": timeout, "concurrency": concurrency,
                          "collectorTimeoutMs": collector_timeout, "credentialIds": list(dict.fromkeys(credential_ids))}
            run = _Run(plan, normalized, expiry)
            audit_id = run.snapshot["auditId"]
            self._runs[audit_id] = run
            self._latest = audit_id
            self._event(run, "info", f"Audit tasdiqlandi: {len(plan.addresses)} manzil, {len(ports)} TCP port.")
        self._publish(run)
        run.thread = threading.Thread(target=self._worker, args=(run,), name="arkon-audit-" + audit_id[-6:], daemon=True)
        run.thread.start()
        return self.snapshot(audit_id)

    def snapshot(self, run_id: str | None = None) -> dict:
        with self._lock:
            key = run_id or self._latest
            if key not in self._runs:
                raise KeyError("Audit topilmadi.")
            run = self._runs[key]
            result = copy.deepcopy(run.snapshot)
            if result["resultStatus"] in ("running", "paused"):
                result["elapsedMs"] = run.elapsed_ms()
            return result

    def is_busy(self) -> bool:
        """Include bounded draining work and the final persistence callback."""
        with self._lock:
            return any(run.snapshot["resultStatus"] in ("running", "paused")
                       or (run.thread is not None and run.thread.is_alive())
                       or any(not future.done() for future in run.inflight)
                       for run in self._runs.values())

    def control(self, run_id: str, action: str) -> dict:
        if action not in ("pause", "resume", "stop"):
            raise ValueError("Amal pause, resume yoki stop bo‘lishi kerak.")
        with self._lock:
            if run_id not in self._runs:
                raise KeyError("Audit topilmadi.")
            run = self._runs[run_id]
            status = run.snapshot["resultStatus"]
            if status in ("complete", "stopped"):
                return copy.deepcopy(run.snapshot)
            if action == "pause" and status == "running":
                run.paused_at = time.monotonic()
                run.resume_event.clear()
                run.snapshot["resultStatus"] = "paused"
                run.snapshot["elapsedMs"] = run.elapsed_ms()
                self._event(run, "info", "Audit pauzada. Yangi ulanishlar va natija yangilanishlari kutmoqda.")
            elif action == "resume" and status == "paused":
                if datetime.now(timezone.utc) >= run.expiry:
                    self._stop_locked(run, "Vakolat muddati tugadi; audit qayta davom ettirilmadi.")
                else:
                    run.paused_total += time.monotonic() - (run.paused_at or time.monotonic())
                    run.paused_at = None
                    run.snapshot["resultStatus"] = "running"
                    self._event(run, "info", "Audit davom ettirildi.")
                    run.resume_event.set()
            elif action == "stop":
                self._stop_locked(run, "Audit foydalanuvchi tomonidan to‘xtatildi. Qisman natijalar saqlandi.")
            run.snapshot["revision"] += 1
        self._publish(run)
        return self.snapshot(run_id)

    def shutdown(self):
        with self._lock:
            self._closed = True
            active = [run for run in self._runs.values() if run.snapshot["resultStatus"] in ("running", "paused")]
        for run in active:
            self.control(run.snapshot["auditId"], "stop")
        # Running sockets/child processes are bounded by their own timeouts.
        # The UI process is not blocked waiting for every remote service.
        deadline = time.monotonic() + 3.0
        for run in list(self._runs.values()):
            if run.thread and run.thread.is_alive():
                run.thread.join(max(0, deadline - time.monotonic()))

    def _event(self, run: _Run, kind: str, message: str, device_id: str | None = None):
        run.snapshot["eventCount"] += 1
        event = {"id": str(run.snapshot["eventCount"]), "atMs": run.elapsed_ms(),
                 "at": utc_now(), "type": kind, "message": message}
        if device_id:
            event["deviceId"] = device_id
        run.snapshot["events"].append(event)
        if len(run.snapshot["events"]) > 2000:
            run.snapshot["events"] = run.snapshot["events"][-2000:]
            run.snapshot["eventsTruncated"] = True

    def _stop_locked(self, run: _Run, message: str):
        run.snapshot["elapsedMs"] = run.elapsed_ms()
        run.stop_event.set()
        run.resume_event.set()
        run.snapshot.update({"resultStatus": "stopped", "partial": True, "complete": False,
                             "finishedAt": utc_now()})
        for module in run.snapshot["modules"]:
            if module["status"] in ("running", "waiting"):
                module["status"] = "limited"
        self._event(run, "warning", message)

    def _publish(self, run: _Run):
        if self._on_snapshot is None:
            return
        with self._publish_lock:
            snapshot = self.snapshot(run.snapshot["auditId"])
            try:
                self._on_snapshot(snapshot)
            except Exception:
                with self._lock:
                    run.snapshot["persistenceError"] = "Audit natijasini saqlashda xato. Yangi ishlar to‘xtatildi."
                    if run.snapshot["resultStatus"] in ("running", "paused"):
                        self._stop_locked(run, run.snapshot["persistenceError"])

    def _gate(self, run: _Run) -> bool:
        while not run.stop_event.is_set():
            if datetime.now(timezone.utc) >= run.expiry:
                with self._lock:
                    if run.snapshot["resultStatus"] in ("running", "paused"):
                        self._stop_locked(run, "Vakolat muddati tugadi. Audit to‘xtatilib, qisman natijalar saqlandi.")
                self._publish(run)
                return False
            if run.resume_event.wait(0.1):
                return not run.stop_event.is_set()
        return False

    @contextmanager
    def _commit_guard(self, run: _Run):
        """A pause cannot land between the running-state check and mutation."""
        while self._gate(run):
            self._lock.acquire()
            if run.snapshot["resultStatus"] == "running":
                try:
                    yield True
                finally:
                    self._lock.release()
                return
            self._lock.release()
        yield False

    def _load_credentials(self, run: _Run):
        for identifier in run.request["credentialIds"]:
            if not self._gate(run):
                return
            try:
                credential = self._credential_lookup(identifier) if self._credential_lookup else None
                if not isinstance(credential, dict):
                    raise ValueError("Credential mavjud emas.")
                scope = credential.get("scope") or credential.get("scopes")
                if not scope:
                    raise ValueError("Credential scope mavjud emas.")
                # Keep decrypted secrets only inside this run, never snapshot.
                run.credentials.append(dict(credential))
            except Exception:
                with self._commit_guard(run) as allowed:
                    if not allowed:
                        return
                    self._event(run, "warning", f"Hisob yozuvini o‘qib bo‘lmadi: {clean_text(identifier, 80)}. Shu hisobga bog‘liq tekshiruvlar bajarilmaydi.")
                    run.snapshot["limitations"].append("Tanlangan hisoblardan biri ochilmadi yoki scope belgilanmagan.")

    def _inspect(self, run: _Run, ip: str) -> dict:
        gate = lambda: self._gate(run)
        device = inspect_host(ip, run.request["ports"], run.request["timeoutMs"] / 1000,
                              gate=gate, server_name=run.plan.hostnames.get(ip))
        selected = [credential for credential in run.credentials
                    if address_in_scope(ip, credential.get("scope") or credential.get("scopes") or [])]
        if selected and gate():
            auth = collect_for_host(ip, selected, run.request["collectorTimeoutMs"] / 1000, gate)
            device["checks"].extend(auth["checks"])
            device["findings"].extend(auth["findings"])
            device["limitations"].extend(auth["limitations"])
            device["inventory"] = auth["inventory"]
            inventory = auth["inventory"]
            if inventory.get("osName"):
                device["os"] = inventory["osName"]
            if inventory.get("hostname"):
                device["name"] = inventory["hostname"]
            if inventory.get("vendor"):
                device["vendor"] = inventory["vendor"]
            if inventory.get("category") in {"server", "workstation", "network", "camera", "printer", "other"}:
                device["category"] = inventory["category"]
                device["type"] = {"server": "Server", "workstation": "Ishchi stansiya", "network": "Tarmoq qurilmasi", "camera": "Kamera", "printer": "Printer", "other": "Noma’lum"}[inventory["category"]]
            observed_auth = any(item["outcome"] in {"observed", "pass", "finding"} for item in auth["checks"])
            if observed_auth:
                device["responsive"] = True
                device["status"] = "checked"
                device["coverageReason"] = "Tarmoq va dalil qaytargan autentifikatsiyali tekshiruvlar bajarildi; qamrov tekshiruvlar ro‘yxatida ko‘rsatilgan."
            if any(item["outcome"] in {"not_checked", "error", "permission_denied"} for item in auth["checks"]):
                device["status"] = "limited"
                device["coverageReason"] = "Tanlangan tekshiruvlarning bir qismi ruxsat, connector yoki ulanish cheklovi sabab bajarilmadi."
        else:
            device["checks"].append(check("AUTH-NOT-CONFIGURED", "Ichki konfiguratsiya auditi", "not_checked",
                reason="Bu IP uchun mos scope ichidagi hisob tanlanmagan."))
            if device.get("responsive"):
                device["status"] = "limited"
                device["coverageReason"] = "Tarmoq kuzatuvlari bajarildi; mos scope ichidagi hisob tanlanmagani sababli ichki konfiguratsiya tekshirilmadi."
        for item in device["findings"]:
            item["deviceId"], item["device"], item["ip"] = device["id"], device["name"], device["ip"]
        self._match_knowledge(run, device)
        return device

    def _match_knowledge(self, run: _Run, device: dict):
        """Exact inventory matches remain candidates, never confirmed CVEs."""
        device["advisories"] = []
        inventory = device.get("inventory") or {}
        products = {}
        package_text = inventory.get("LIN-PACKAGES")
        if isinstance(package_text, str):
            for line in package_text.splitlines()[:2000]:
                pieces = line.split("\t", 1)
                if len(pieces) == 2 and all(pieces):
                    products[(pieces[0], pieces[1])] = "LIN-PACKAGES"
        if inventory.get("osName") and inventory.get("osVersion"):
            products[(str(inventory["osName"]), str(inventory["osVersion"]))] = "WIN-OS" if inventory.get("os") else "LIN-OS"
        if not products or not self._knowledge_lookup:
            device["checks"].append(check("KNOWLEDGE-MATCH", "Offline advisory mosligi", "not_checked",
                reason="Tasdiqlangan mahsulot/versiya inventari yoki mos bilim bazasi mavjud emas."))
            return
        queried = 0
        try:
            for (product, version), check_id in products.items():
                if not self._gate(run):
                    return
                queried += 1
                matches = self._knowledge_lookup(product, version) or []
                for advisory in matches:
                    if not isinstance(advisory, dict):
                        continue
                    versions = advisory.get("versions") or ([advisory["version"]] if advisory.get("version") else [])
                    if str(advisory.get("product", "")).strip().casefold() != product.strip().casefold() or version not in versions:
                        continue
                    proof = evidence("offline_exact_inventory_match", device["ip"],
                        {"product": product, "version": version, "inventoryCheckId": check_id,
                         "advisoryId": advisory.get("id"), "knowledgeSha256": advisory.get("knowledgeSha256"),
                         "patchOrBackportValidated": False})
                    candidate = {**copy.deepcopy(advisory), "advisoryId": advisory.get("id"),
                        "id": stable_id(device["id"], product, version, advisory.get("id")),
                        "deviceId": device["id"], "ip": device["ip"], "observedProduct": product,
                        "observedVersion": version, "matchBasis": "exact_product_version", "matchStatus": "candidate",
                        "confidence": "tentative", "manualValidationRequired": True, "evidence": proof,
                        "source": "offline_knowledge", "demo": False,
                        "limitation": "Versiya mosligi patch/backport, aniq build yoki real ekspluatatsiya holatini isbotlamaydi."}
                    device["advisories"].append(candidate)
                    if len(device["advisories"]) >= 500:
                        device["limitations"].append("Advisory nomzodlari 500 yozuv chegarasiga yetdi; qolgan mosliklar ko‘rsatilmagan.")
                        break
                if len(device["advisories"]) >= 500:
                    break
            proof = evidence("offline_knowledge_lookup", device["ip"],
                {"queriedProductVersions": queried, "candidateCount": len(device["advisories"]),
                 "confirmedVulnerabilities": 0})
            device["checks"].append(check("KNOWLEDGE-MATCH", "Offline advisory mosligi",
                "tentative" if device["advisories"] else "not_checked", proof,
                "Mosliklar alohida tasdiqlanishi kerak; moslik yo‘qligi zaiflik mavjud emasligini bildirmaydi."))
        except Exception:
            device["checks"].append(check("KNOWLEDGE-MATCH", "Offline advisory mosligi", "error",
                reason="Bilim bazasini tekshirishda xato; CVE holati tasdiqlanmadi."))

    def _worker(self, run: _Run):
        try:
            self._load_credentials(run)
            if not self._gate(run):
                return
            with self._commit_guard(run) as allowed:
                if not allowed:
                    return
                run.snapshot["localHost"] = _local_inventory()
                run.snapshot["phase"] = copy.deepcopy(PHASES[1])
                run.snapshot["modules"][0]["status"] = "complete"
                run.snapshot["modules"][1]["status"] = "running"
                run.snapshot["modules"][2]["status"] = "running" if run.credentials else "limited"
                self._event(run, "info", "Scope tasdiqlandi. Faqat belgilangan IP va portlarga read-only ulanishlar boshlandi.")
                run.snapshot["revision"] += 1
            self._publish(run)
            targets = iter(run.plan.addresses)
            pending = {}
            executor = ThreadPoolExecutor(max_workers=run.request["concurrency"], thread_name_prefix="arkon-host")
            try:
                while True:
                    if not self._gate(run):
                        break
                    while len(pending) < run.request["concurrency"] and self._gate(run):
                        ip = next(targets, None)
                        if ip is None:
                            break
                        future = executor.submit(self._inspect, run, ip)
                        pending[future] = ip
                        with self._lock:
                            run.inflight.add(future)
                        def forget(completed, current=run):
                            with self._lock:
                                current.inflight.discard(completed)
                        future.add_done_callback(forget)
                    if not pending:
                        break
                    finished, _ = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
                    for future in finished:
                        ip = pending.pop(future)
                        try:
                            device = future.result()
                        except Exception:
                            device = {"id": stable_id("device", ip), "name": ip, "ip": ip, "mac": None, "vendor": None,
                                      "type": "Noma’lum", "category": "other", "status": "limited", "responsive": False,
                                      "coverageReason": "Tekshiruv moduli xato bilan yakunlandi; boshqa IP tekshiruvlari davom etadi.",
                                      "services": [], "findings": [], "checks": [check("ENGINE-HOST", "Qurilma tekshiruvi", "error", reason="Collector xatosi.")],
                                      "source": "network", "demo": False}
                        if not self._gate(run):
                            break
                        with self._commit_guard(run) as allowed:
                            if not allowed:
                                break
                            run.completed += 1
                            run.snapshot["devices"].append(device)
                            run.snapshot["findings"].extend(device["findings"])
                            run.snapshot["advisories"].extend(device.get("advisories", []))
                            coverage = run.snapshot["coverage"]
                            coverage[device["status"] if device["status"] in ("checked", "limited", "unreachable") else "limited"] += 1
                            coverage["discovered"] += int(device.get("responsive", False))
                            coverage["pending"] = coverage["planned"] - run.completed
                            run.snapshot["progress"] = round(95 * run.completed / coverage["planned"], 1)
                            run.snapshot["phase"] = copy.deepcopy(PHASES[2])
                            self._event(run, "success" if device["status"] == "checked" else "warning",
                                        f"{ip}: {device['coverageReason']}", device["id"])
                            run.snapshot["revision"] += 1
                        self._publish(run)
            finally:
                for future in pending:
                    future.cancel()
                # Futures receive stop via gate; no unbounded queue was submitted.
                executor.shutdown(wait=False, cancel_futures=True)
            if not self._gate(run):
                return
            with self._commit_guard(run) as allowed:
                if not allowed:
                    return
                run.snapshot["phase"] = copy.deepcopy(PHASES[3])
                run.snapshot["modules"][1]["status"] = "complete"
                auth_checks = [item for device in run.snapshot["devices"] for item in device["checks"] if item["id"].startswith(("WIN-", "LIN-", "AD-", "AUTH-", "SNMP-", "ONVIF-"))]
                run.snapshot["modules"][2]["status"] = "complete" if auth_checks and all(item["outcome"] in {"observed", "pass", "finding", "not_applicable"} for item in auth_checks) else "limited"
                run.snapshot["modules"][3]["status"] = "complete"
                run.snapshot["modules"][4]["status"] = "running"
                run.snapshot["revision"] += 1
            self._publish(run)
            if not self._gate(run):
                return
            with self._commit_guard(run) as allowed:
                if not allowed:
                    return
                run.snapshot.update({"phase": copy.deepcopy(PHASES[4]), "progress": 100,
                                     "resultStatus": "complete", "complete": True, "partial": False,
                                     "finishedAt": utc_now(), "elapsedMs": run.elapsed_ms()})
                run.snapshot["modules"][4]["status"] = "complete"
                self._event(run, "success", "Audit yakunlandi. Bajarilmagan va cheklangan tekshiruvlar natijada alohida ko‘rsatilgan.")
                run.snapshot["revision"] += 1
            self._publish(run)
        except Exception:
            with self._lock:
                if run.snapshot["resultStatus"] in ("running", "paused"):
                    self._stop_locked(run, "Audit koordinatori xatosi. Mavjud qisman natijalar saqlandi.")
            self._publish(run)
        finally:
            # Drop this run's references to decrypted vault values.
            run.credentials.clear()
