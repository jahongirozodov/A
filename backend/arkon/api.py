"""Authenticated local API joining the desktop, engine and encrypted store."""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import importlib.util
import json
import os
import platform
import re
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .nuclei_adapter import NucleiSession, validate_settings as validate_nuclei_settings
from .safe_confirmation import confirmation_from_request, validate_permission
from . import baselines as baseline_sets, diagnostics, egress, redaction, credential_probe, finding_exceptions, general_settings, i18n, license_state, netsource, policy_versions, report_template, retention, risk_settings, software_lists
from . import normative, report_integrity
from .analysis import DEFAULT_COMPLIANCE, DEFAULT_POLICY, check_metrics, compare_runs, enrich, validate_compliance, validate_policy
from .configuration_evidence import configuration_snapshot_format, is_configuration_snapshot
from .engine import AuditEngine
from .imports import parse_import
from .neighbor_correlation import read_neighbor_rows
from .knowledge import KnowledgeStore
from .software_update import MAX_PACKAGE as MAX_SOFTWARE_PACKAGE, SoftwareUpdater
from .knowledge_age import base_state, stale_days, with_threshold
from .local_networks import local_network_suggestions
from .neighbor_inventory import capture_neighbors
from .connection_methods import full_catalog
from .report_service import ReportService, TERMINAL as TERMINAL_STATES
from .remediation_plan import build_plan
from .audit_comparison import compare as compare_audits, previous_comparable, refusal as comparison_refusal
from .risk_model import ALGORITHM as RISK_ALGORITHM, MODEL as RISK_MODEL, fingerprint as risk_model_fingerprint
from .risk_inputs import CATEGORIES as RISK_CATEGORIES, CATEGORY_NAMES as RISK_CATEGORY_NAMES, mitigation_state
from .risk_reassess import build_version, current_view, is_terminal, version_summary
from .risk_register import build_register, build_risk_history, mitigations_by_record
from .retest import OUTCOMES as RETEST_OUTCOMES, device_of, evaluate as evaluate_retest, plan_for as retest_plan, seal as seal_retest
from .scope import address_in_scope
from .vuln_history import build_history
from .vuln_records import apply_workflow, build_records
from .vuln_web import web_services
from .security import COOKIE, LocalBoundary, Sessions, attach_cookie
from .storage import Store, utcnow
from .directions import build_directions
from .inventory_changes import build_changes
from .software_inventory import device_software
from .topology import build_topology
from .windows_neighbors import NeighborTableError, read_windows_neighbors

REPORT_TYPES = {"management", "technical", "inventory", "compliance", "comparison", "action_plan", "risk_register"}


def default_data_dir():
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "ARKON"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "arkon"


def machine_binding():
    """Hash a local machine identifier; activation contains no inventory."""
    value = None
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                value = winreg.QueryValueEx(key, "MachineGuid")[0]
        except OSError:
            pass
    else:
        for path in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
            try:
                value = path.read_text().strip()
                if value:
                    break
            except OSError:
                pass
    if not value:
        raise ValueError("Qurilma identifikatori olinmadi; litsenziya bog‘lash yakunlanmadi.")
    return hashlib.sha256(("ARKON-v1:" + value).encode()).hexdigest()


MAX_JSON_DEPTH = 64


def json_depth(value):
    """How deeply objects and lists are nested in a parsed request body (iterative: a hostile body cannot exhaust the stack here either)."""
    deepest, pending = 0, [(value, 1)]
    while pending:
        item, depth = pending.pop()
        if isinstance(item, dict):
            children = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        deepest = max(deepest, depth)
        if deepest > MAX_JSON_DEPTH:
            return deepest
        pending.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))
    return deepest


def decode_file(payload, maximum=32 * 1024 * 1024):
    name = str(payload.get("filename", "import.json"))
    if len(name) > 200 or Path(name).name != name or "\\" in name:
        raise ValueError("Fayl nomi noto‘g‘ri.")
    content = payload.get("contentBase64")
    if not isinstance(content, str) or len(content) > ((maximum + 2) // 3) * 4:
        raise ValueError("Fayl hajmi chegaradan katta yoki base64 ma’lumoti yo‘q.")
    try:
        blob = base64.b64decode(content, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Fayl kodlanishi noto‘g‘ri.") from exc
    if len(blob) > maximum:
        raise ValueError("Fayl hajmi chegaradan katta.")
    return name, blob


def overlay(run, exceptions=None, at=None):
    """The stored audit with the records kept next to it laid over it (finding workflow, SET-12 exceptions). The stored snapshot is not changed."""
    result = copy.deepcopy(run)
    workflow = result.get("findingWorkflow", {})
    for f in result.get("findings", []):
        if f.get("id") in workflow:
            f["workflow"] = workflow[f["id"]]
    if exceptions:
        finding_exceptions.annotate(result.get("findings", []), exceptions, at or datetime.now(timezone.utc))
    if not isinstance(result.get("vulnerabilities"), list):
        # An audit saved before vulnerability records existed: derive them from its own evidence, nothing is stored or changed.
        result["vulnerabilities"] = build_records(result)
        result.setdefault("webServices", web_services(result, result["vulnerabilities"]))
        result.setdefault("knowledgeBase", base_state(result.get("knowledgeVersion"), threshold_days=stale_days({}), at=result.get("startedAt")))
    result["vulnerabilities"] = apply_workflow(result["vulnerabilities"], workflow)
    levels = {ident: record["confidence"]["level"] for record in result["vulnerabilities"] for ident in record.get("findingIds", [])}
    for f in result.get("findings", []):
        if f.get("id") in levels:
            f["confidenceLevel"] = levels[f["id"]]
    return result


class Application:
    def __init__(self, data_dir, root, *, native=False, enforce_license=False):
        self.root = Path(root).resolve()
        self.data_dir = Path(data_dir).resolve()
        self.store = Store(self.data_dir)
        self.sessions = Sessions(idle_seconds=self.store.get_settings().get("sessionMinutes", 30) * 60)
        # SEC-08: when a person's session ends (logout, idle expiry, revocation) the high-privilege passwords that person typed are forgotten with it.
        self.sessions.on_end = lambda ended: self.store.vault_release_owner(ended.user["username"]) if ended.user else None
        self.native = native
        self.enforce_license = enforce_license
        self.lock = threading.RLock()
        self.inventory_lock = threading.Lock()
        self.retest_lock = threading.Lock()  # one retest at a time; a new audit and a retest never run together
        self.run_context: dict[str, dict] = {}
        self.next_context = None
        self.persistence_error = None
        self.report_job_fallback: dict[str, dict] = {}  # the outcome of an automatic report the store could not keep (shown, never lost)
        self.reports = ReportService(self)
        trust = self.root / "trust"
        update_key = trust / "knowledge-public.pem"
        self.license_key = (trust / "license-public.pem").read_bytes() if (trust / "license-public.pem").exists() else None
        self.knowledge = KnowledgeStore(self.data_dir / "knowledge", public_key=update_key.read_bytes() if update_key.exists() else None)
        software_key = trust / "software-public.pem"  # SEC-13: pinned by the operator; no key, no software update
        self.software = SoftwareUpdater(self.root, self.data_dir, public_key=software_key.read_bytes() if software_key.exists() else None)
        self.engine = AuditEngine(on_snapshot=self.checkpoint, credential_lookup=self.store.vault_get,
                                  neighbor_reader=read_neighbor_rows, credential_release=self.store.vault_release_session)
        # Restart restores evidence, never re-launches a scan.
        for record in self.store.list_runs(10000):
            if record.get("resultStatus") in {"running", "paused"}:
                record.update(resultStatus="interrupted", partial=True, complete=False, finishedAt=utcnow())
                record.setdefault("events", []).append({"atMs": record.get("elapsedMs", 0), "type": "warning", "message": "Dastur uzilgan; qisman natijalar tiklandi. Yangi auditni operator boshlaydi."})
                self.store.save_run(record, actor="startup")

    def checkpoint(self, snapshot):
        try:
            ident = snapshot["auditId"]
            context = self.run_context.get(ident) or self.next_context or {"settings": self.store.get_settings(), "operator": "system"}
            self.run_context[ident] = context
            value = enrich({**snapshot, "knowledgeVersion": context.get("knowledge", {})}, context["settings"], context.get("riskInputs"))
            value["operator"] = context["operator"]
            value["authorization"] = context.get("authorization", {})
            value["knowledgeVersion"] = context.get("knowledge", {})
            if context.get("nuclei"):
                value["nuclei"] = context["nuclei"]
            value["applicationVersion"] = __version__
            self.store.save_run(value, actor=context["operator"])
            self.persistence_error = None
        except Exception as exc:
            self.persistence_error = type(exc).__name__
            # Do not log an exception containing network evidence or credentials.
            # The engine stops scheduling work if checkpoints cannot be saved.
            raise RuntimeError("Audit natijasini saqlash bajarilmadi.") from None
        # REP-01: at the end of an audit (complete, stopped or failed) the default report set is made once. It can never fail the audit:
        # ``generate_set`` records every failure in the audit's report job and in the log.
        if value.get("resultStatus") in TERMINAL_STATES:
            try:
                self.reports.schedule_auto(ident, actor=context["operator"])  # in the background: the audit is already saved and is never held back by it
            except Exception as exc:
                self.report_job_fallback[ident] = {"auditId": ident, "state": "failed", "items": [], "note": "Avtomatik hisobot bajarilmadi: " + type(exc).__name__,
                                                  "startedAt": utcnow(), "finishedAt": utcnow(), "trigger": "auto"}

    def active(self):
        try:
            value = self.engine.snapshot()
        except (KeyError, RuntimeError, ValueError):
            return None
        return value if value and value.get("resultStatus") in {"running", "paused"} else None

    def snapshot(self, ident):
        run = self.store.get_run(ident)
        if run is None:
            raise KeyError("Audit topilmadi.")
        result = overlay(run, self.store.list_exceptions())
        if self.persistence_error:
            result["persistenceWarning"] = "Oxirgi checkpoint saqlanmadi. Xotira/disk holatini tekshiring; ko‘rinayotgan natija oxirgi saqlangan nusxa."
        return result

    def risk_view(self, run, catalogue=None, status=None):
        lookup = catalogue.scores_for if catalogue is not None else None
        return current_view(run, self.store.get_settings(), self.store.risk_inputs(), scores_lookup=lookup, catalogue_status=status)

    def risk_register(self, run):
        return build_register(run, self.risk_view(run), self.store.list_mitigations())

    def license_status(self):
        """SET-21: the structured licence state (``license_state.describe``) plus the long-standing keys the UI and the audit gate read."""
        settings = self.store.get_settings()
        state = license_state.describe(settings.get("licenseBlob"), self.license_key, organization=settings.get("organization") or None,
                                       device_id=machine_binding(), enforced=self.enforce_license)
        # The development-mode wording for "nothing installed" stays what operators of the source build already saw.
        if state["state"] == "none" and not self.enforce_license:
            state["message"] = "Manba/laboratoriya rejimi. Tijorat faollashtirilmagan."
        return {**state, "configured": bool(self.license_key), "enforced": self.enforce_license,
                "mode": "licensed" if self.enforce_license else "development", "organization": state["holder"]}

    def close(self):
        self.engine.shutdown()
        self.reports.wait(60)  # an automatic report in progress is finished (or recorded as failed) before the store closes
        self.store.close()


def create_app(data_dir=None, root=None, *, native=False, enforce_license=False, allow_test_host=False):
    root = Path(root or Path(__file__).resolve().parents[2])
    context = Application(data_dir or default_data_dir(), root, native=native, enforce_license=enforce_license)

    @asynccontextmanager
    async def lifespan(app):
        # SEC-14: reaching "serving" is what makes a freshly applied software update the trusted version; a start that never gets here is rolled back.
        await run_in_threadpool(context.software.confirm_boot)
        egress.install()  # SEC-16: from "serving" on, only loopback and the audit being run may be reached
        try:
            yield
        finally:
            egress.uninstall()
        await run_in_threadpool(context.close)

    app = FastAPI(title="ARKON Desktop", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan)
    app.state.arkon = context
    app.add_middleware(LocalBoundary, allow_test_host=allow_test_host)

    def request_language(request):
        """REP-10: the language of the messages of this answer: the ``Accept-Language`` the interface sends, else the language of the settings, else Uzbek."""
        header = request.headers.get("accept-language") if request is not None else None
        if i18n.from_accept_language(header):
            return i18n.from_accept_language(header)
        try:
            return i18n.normalise(context.store.get_settings().get("language")) or i18n.DEFAULT
        except Exception:
            return i18n.DEFAULT

    def say(request, text):
        # SEC-20: whatever an exception text carried, a secret-shaped part never reaches the answer.
        return i18n.tr(redaction.redact_text(text), request_language(request)) if isinstance(text, str) else text

    @app.exception_handler(ValueError)
    async def bad_value(request, exc):
        return JSONResponse({"detail": say(request, str(exc)), "code": "invalid_input"}, 400)

    @app.exception_handler(KeyError)
    async def not_found(request, exc):
        return JSONResponse({"detail": say(request, "So‘ralgan yozuv topilmadi."), "code": "not_found"}, 404)

    @app.exception_handler(RuntimeError)
    async def conflict(request, exc):
        return JSONResponse({"detail": say(request, str(exc)), "code": "conflict"}, 409)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request, exc):
        return JSONResponse({"detail": say(request, exc.detail)}, exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def internal_error(request, exc):
        return JSONResponse({"detail": say(request, "Amal yakunlanmadi. Lokal xizmat holati va diskni tekshiring."), "code": "internal_error"}, 500)

    def session_for(request, *, roles=None, write=False, anonymous=False, renew=True):
        session = context.sessions.get(request.cookies.get(COOKIE), touch=write and renew)
        if not session:
            raise HTTPException(401, "Sessiya tugagan. Qayta kiring.")
        if write:
            import secrets
            token = request.headers.get("x-csrf-token", "")
            if not token or not secrets.compare_digest(token, session.csrf):
                raise HTTPException(403, "Amal himoya tokeni noto‘g‘ri. Sahifani yangilang.")
        if not anonymous and not session.user:
            raise HTTPException(401, "Avval lokal hisobga kiring.")
        if roles and (not session.user or session.user.get("role") not in roles):
            raise HTTPException(403, "Bu amal uchun vakolat yetarli emas.")
        return session

    async def body(request):
        if "application/json" not in request.headers.get("content-type", ""):
            raise HTTPException(415, "JSON so‘rovi kerak.")
        try:
            value = await request.json()
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise ValueError("JSON so‘rovi noto‘g‘ri.") from exc
        if not isinstance(value, dict):
            raise ValueError("JSON obyekti kerak.")
        if json_depth(value) > MAX_JSON_DEPTH:
            raise ValueError("JSON so‘rovi juda chuqur o‘ralgan.")
        return value

    def bootstrap_value(session):
        return {"version": __version__, "mode": "local", "language": i18n.normalise(context.store.get_settings().get("language")) or i18n.DEFAULT, "languages": list(i18n.LANGUAGES), "setupRequired": not context.store.has_users(),
                "authenticated": bool(session.user), "user": session.user, "csrf": session.csrf,
                "capabilities": {"native": native, "network": True, "encryptedStorage": True,
                    "windows": os.name == "nt", "winrm": os.name == "nt",
                    "ssh": importlib.util.find_spec("paramiko") is not None,
                    "ldap": importlib.util.find_spec("ldap3") is not None,
                    "snmp": importlib.util.find_spec("pysnmp") is not None, "onvif": True, "restconf": True,
                    "vendorApis": False, "demo": False,
                    "licenseEnforced": enforce_license},
                "sessionMinutes": context.store.get_settings().get("sessionMinutes", 30)}

    def source_network(settings):
        """SET-03: the chosen source interface, proven to exist and be up right now (None = the OS route). Raises ValueError, so no audit starts on a guess."""
        choice = netsource.check_choice(settings.get("networkInterface"), at_start=True)
        return netsource.description(choice) if choice else None

    def privileged_ids(ids):
        """The Domain Admin (high-privilege) profiles among the chosen credential ids."""
        return [ident for ident in ids if isinstance(ident, str) and context.store.vault_is_privileged(ident)]

    def reauthenticate(session, ids, payload):
        """SEC-08: using a Domain Admin profile needs the operator to type their own password again, every time. The proof is taken out of the payload before
        anything else sees it (so it can reach neither the engine nor the journal) and is checked like a login: same lockout, same failure counter, id must match
        the signed-in person. Without privileged profiles among ``ids`` it changes nothing."""
        proof = payload.pop("reauthentication", None)
        chosen = privileged_ids(ids)
        if not chosen:
            return False
        username = session.user["username"]
        password = proof.get("password") if isinstance(proof, dict) else None
        if not isinstance(password, str) or not password:
            raise HTTPException(403, "Domain Admin hisobidan foydalanish uchun o‘z parolingizni qayta kiriting.")
        if len(password) > 1024:
            raise ValueError("Hisob maydonlari noto‘g‘ri.")
        if not context.sessions.check_attempt(username):
            raise HTTPException(429, "Kirish urinishlari ko‘p. 5 daqiqadan so‘ng qayta urinib ko‘ring.")
        user = context.store.authenticate(username, password)
        if not user or str(user.get("username", "")).casefold() != str(username).casefold():
            context.sessions.failed(username)
            context.store.log_event(username, "credential.reauth_failed", chosen[0], {"credentials": chosen})
            raise HTTPException(403, "Parol noto‘g‘ri: Domain Admin hisobi ishlatilmadi.")
        context.sessions.succeeded(username)
        context.store.log_event(username, "credential.reauthenticated", chosen[0], {"credentials": chosen})
        return True

    def public_settings():
        settings = context.store.get_settings()
        return {key: value for key, value in settings.items() if key not in {"licenseBlob"}}

    @app.get("/", response_class=HTMLResponse)
    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard():
        html = (context.root / "index.html").read_text(encoding="utf-8")
        if native:
            html = html.replace('<html lang="uz">', '<html lang="uz" data-window-frame="native">', 1)
        marker = '<script>window.ARKON_LOCAL_REQUIRED=true;</script><style id="arkon-boot-mask">#stage{visibility:hidden}body::before{content:"ARKON · Lokal xizmatga ulanmoqda…";position:fixed;top:45%;left:0;width:100%;text-align:center;color:#b8c9ec;font:18px sans-serif}</style>'
        return HTMLResponse(html.replace("<head>", "<head>" + marker, 1))

    @app.get("/api/i18n/catalog")
    def i18n_catalog(request: Request, lang: str = "ru"):
        """The Russian texts of everything the service itself writes (check titles, reasons, recommendations, labels), keyed by their Uzbek source text.
        The interface applies it to the data it shows; it is read-only and holds no audit data."""
        session_for(request)
        language = i18n.normalise(lang)
        if language is None:
            raise ValueError("Til «uz» yoki «ru» bo‘lishi kerak.")
        return {"language": language, "source": "uz", "entries": i18n.entries(language)}

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return Response(status_code=204)

    @app.get("/api/bootstrap")
    def bootstrap(request: Request):
        session = context.sessions.get(request.cookies.get(COOKIE)) or context.sessions.new()
        response = JSONResponse(bootstrap_value(session))
        attach_cookie(response, session)
        return response

    async def login_flow(request, initial=False):
        old = session_for(request, write=True, anonymous=True)
        payload = await body(request)
        username, password = payload.get("username", ""), payload.get("password", "")
        if not isinstance(username, str) or not isinstance(password, str) or len(username) > 128 or len(password) > 1024:
            raise ValueError("Hisob maydonlari noto‘g‘ri.")
        if not context.sessions.check_attempt(username):
            raise HTTPException(429, "Kirish urinishlari ko‘p. 5 daqiqadan so‘ng qayta urinib ko‘ring.")
        if initial:
            await run_in_threadpool(context.store.setup, username, password)
        user = await run_in_threadpool(context.store.authenticate, username, password)
        if not user:
            context.sessions.failed(username)
            raise HTTPException(401, "Login yoki parol noto‘g‘ri.")
        context.sessions.succeeded(username)
        context.sessions.revoke(old.token)
        session = context.sessions.new(user)
        response = JSONResponse(bootstrap_value(session))
        attach_cookie(response, session)
        return response

    @app.post("/api/setup")
    async def setup(request: Request):
        if context.store.has_users():
            raise HTTPException(409, "Dastlabki hisob allaqachon yaratilgan.")
        return await login_flow(request, initial=True)

    @app.post("/api/login")
    async def login(request: Request):
        return await login_flow(request)

    @app.post("/api/logout")
    def logout(request: Request):
        session = session_for(request, write=True)
        context.store.log_event(session.user["username"], "auth.logout")
        context.sessions.revoke(session.token)
        response = JSONResponse({"ok": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.get("/api/settings")
    def get_settings(request: Request):
        session_for(request)
        return public_settings()

    @app.put("/api/settings")
    async def settings(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        if "licenseBlob" in payload:
            raise ValueError("Litsenziya faqat imzo tekshiruvi orqali import qilinadi.")
        reason = payload.pop("policyChangeReason", None)
        if "policy" in payload:
            payload["policy"] = validate_policy(payload["policy"])
        if "compliance" in payload:
            payload["compliance"] = validate_compliance(payload["compliance"])
        if "nuclei" in payload:
            payload["nuclei"] = validate_nuclei_settings(payload["nuclei"])
        if "reportTemplate" in payload:  # SET-17: the logo changes only through its own upload
            payload["reportTemplate"] = report_template.validate(payload["reportTemplate"], current_logo=(context.store.get_settings().get("reportTemplate") or {}).get("logo"))
        if "networkInterface" in payload:  # SET-03: the choice must exist and be up when it is saved
            payload["networkInterface"] = netsource.check_choice(payload["networkInterface"])
        context.store.save_settings(payload, actor=session.user["username"], reason=reason)
        context.sessions.idle_seconds = context.store.get_settings()["sessionMinutes"] * 60
        return public_settings()

    @app.get("/api/audits")
    def audits(request: Request):
        session_for(request)
        active = context.active()
        keys = ("auditId", "scope", "source", "startedAt", "finishedAt", "resultStatus", "coverage", "partial", "progress", "complete", "risk", "checkMetrics")
        items = []
        for run in context.store.list_runs():
            summary = {**{key: run.get(key) for key in keys}, "id": run["auditId"],
                       "findingCount": len(run.get("findings", [])), "deviceCount": len(run.get("devices", []))}
            evidence_format = configuration_snapshot_format(run)
            if evidence_format:
                summary["evidenceFormat"] = evidence_format
            items.append(summary)
        return {"items": items, "activeId": active.get("auditId") if active else None, "persistenceWarning": bool(context.persistence_error)}

    @app.post("/api/audits")
    async def start_audit(request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        if enforce_license and not context.license_status()["valid"]:
            raise HTTPException(403, "Yangi audit uchun amaldagi litsenziya kerak. Tarix va eksport ochiq.")
        if context.persistence_error:
            raise HTTPException(503, "Natijani saqlash muammosi hal qilinmaguncha yangi audit boshlanmaydi.")
        def start_exclusive():
            with context.lock:
                live_session = context.sessions.get(session.token)
                if not live_session or not live_session.user or live_session.user.get("role") not in {"admin", "auditor"}:
                    raise HTTPException(401, "Sessiya o‘zgargan. Qayta kiring.")
                if enforce_license and not context.license_status()["valid"]:
                    raise HTTPException(403, "Yangi audit uchun amaldagi litsenziya kerak.")
                if context.engine.is_busy() or context.retest_lock.locked():
                    raise HTTPException(409, "Bitta audit yoki qayta tekshiruv bajarilmoqda yoki xavfsiz to‘xtatilmoqda. Yakunlanishini kuting.")
                settings = context.store.get_settings()
                for key in ("ports", "timeoutMs", "concurrency", "maxHosts"):
                    payload.setdefault(key, settings.get(key))
                payload.setdefault("exclusions", settings.get("exclude", []))
                ids = payload.get("credentialIds", [])
                if not isinstance(ids, list) or len(ids) > 32:
                    raise ValueError("credentialIds ro‘yxati noto‘g‘ri.")
                for ident in ids:
                    if not isinstance(ident, str) or context.store.vault_get(ident) is None:
                        raise ValueError("Tanlangan audit hisobi mavjud emas.")
                reauthenticate(session, ids, payload)  # SEC-08: a Domain Admin profile needs the operator's own password again
                network = source_network(settings)  # SET-03: refuses to start when the chosen interface is gone or down
                knowledge_status, catalogue = context.knowledge.pin()
                nuclei = nuclei_session(settings, catalogue)
                confirmation = confirmation_from_request(
                    payload.get("safeConfirmation"), context.store.get_v2_permission, session.user["username"],
                    still_valid=lambda ident: not (context.store.get_v2_permission(ident) or {}).get("revokedAt"))
                if confirmation is not None and not nuclei.enabled:
                    raise ValueError("Xavfsiz tasdiqlash (V2) tanlandi, lekin Nuclei Sozlamalarda yoqilmagan; bajariladigan V2 qadam yo‘q.")
                # RISK-03/05/06: the operator's records as they stand when the audit starts; every checkpoint of this audit uses the same ones.
                context.next_context = {"settings": settings, "operator": session.user["username"],
                    "authorization": payload.get("authorization", {}), "knowledge": knowledge_status, "riskInputs": context.store.risk_inputs()}
                if nuclei.enabled:
                    context.next_context["nuclei"] = nuclei.state(probe=False)
                try:
                    snapshot = context.engine.start(payload, knowledge_matcher=catalogue.match_inventory if catalogue else None,
                                                lifecycle_lookup=catalogue.lifecycle_for if catalogue else None,
                                                camera_lifecycle_lookup=catalogue.onvif_lifecycle_for if catalogue else None,
                                                windows_knowledge=catalogue, nuclei=nuclei if nuclei.enabled else None,
                                                safe_confirmation=confirmation, network=network)
                    if confirmation is not None:
                        context.store.log_event(session.user["username"], "audit.v2_confirmed", snapshot["auditId"],
                                                {"permissionId": confirmation.permission["id"], "documentRef": confirmation.permission["documentRef"]})
                    context.run_context[snapshot["auditId"]] = context.next_context
                    if context.store.get_run(snapshot["auditId"]) is None:
                        context.checkpoint(snapshot)
                finally:
                    context.next_context = None
                return context.snapshot(snapshot["auditId"])
        return await run_in_threadpool(start_exclusive)

    @app.get("/api/audits/{ident}")
    def get_audit(ident: str, request: Request):
        session_for(request)
        return context.snapshot(ident)

    @app.get("/api/audits/{ident}/topology")
    def audit_topology(ident: str, request: Request):
        """TZ 6.1: segments, evidenced links and the zone matrix of one stored audit, derived on read; nothing is connected to and nothing is stored."""
        session_for(request)
        run = context.snapshot(ident)
        if is_configuration_snapshot(run):
            raise ValueError("Oflayn konfiguratsiya dalilidan tarmoq topologiyasi shakllanmaydi.")
        try:
            return build_topology(run)
        except (TypeError, AttributeError, KeyError, ValueError, IndexError):  # a stored result that was damaged outside the application: say so instead of failing with a server error
            raise ValueError("Saqlangan audit natijasi shikastlangan: topologiyani hisoblab bo‘lmadi.") from None

    @app.get("/api/audits/{ident}/directions")
    def audit_directions(ident: str, request: Request):
        """TZ 21.1: the results of one stored audit grouped by audit direction (AD, Windows, Linux, antivirus/EDR, camera, network, printer/IoT, web); derived on read."""
        session_for(request)
        path = context.root / "docs" / "check-catalog.json"
        try:
            items = json.loads(path.read_text(encoding="utf-8")).get("items") if path.exists() else None
        except (OSError, ValueError, AttributeError):
            items = None
        return build_directions(context.snapshot(ident), items)

    @app.get("/api/audits/{ident}/devices/{device_id}/software")
    def device_software_view(ident: str, device_id: str, request: Request):
        """TZ 20/21.1: the programs and packages one device of a stored audit reported (registry read, dpkg or rpm), from stored evidence only; nothing is connected to."""
        session_for(request)
        run = context.snapshot(ident)
        device = next((item for item in run.get("devices", []) if isinstance(item, dict) and item.get("id") == device_id), None)
        if device is None:
            raise KeyError("Qurilma bu auditda topilmadi.")
        return device_software(device)

    @app.post("/api/audits/{ident}/control")
    async def control(ident: str, request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        action = payload.get("action")
        if not isinstance(action, str) or action not in {"pause", "resume", "stop"}:
            raise ValueError("Amal pause, resume yoki stop bo‘lishi kerak.")
        snapshot = context.engine.control(ident, action)
        context.store.log_event(session.user["username"], "audit." + action, ident)
        return context.snapshot(ident)

    @app.get("/api/inventory")
    def inventory(request: Request):
        session_for(request)
        return {"items": context.store.get_inventory()}

    @app.get("/api/inventory/changes")
    def inventory_changes(request: Request):
        """LAN-07: what changed between live audits (new / not observed / reappeared assets, IP candidates, service and version changes), from stored evidence only."""
        session_for(request)
        runs = [run for run in context.store.list_runs(10000) if isinstance(run, dict) and run.get("source") == "network"]
        return build_changes(runs, context.store.get_inventory())

    @app.put("/api/inventory/{asset_id}/profile")
    async def inventory_profile(asset_id: str, request: Request):
        """LAN-06: the owner and location an operator writes on an inventory card. The asset must exist; stored audits are never changed."""
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        asset = next((item for item in context.store.get_inventory() if item.get("id") == asset_id), None)
        if asset is None:
            raise ValueError("Qurilma inventarda topilmadi: mas’ul va joy faqat audit ko‘rgan qurilmaga yoziladi.")
        context.store.set_asset_profile(asset_id, payload, actor=session.user["username"])
        return next(item for item in context.store.get_inventory() if item.get("id") == asset_id)

    @app.post("/api/inventory/discover")
    async def discover_inventory(request: Request):
        roles = {"admin", "auditor"}
        session_for(request, roles=roles, write=True, renew=False)
        payload = await body(request)

        def collect():
            with context.inventory_lock:
                session_for(request, roles=roles, write=True, renew=False)
                try:
                    snapshot, summary, intervals = capture_neighbors(payload.get("scope"), read_windows_neighbors)
                except NeighborTableError as exc:
                    raise HTTPException(503, str(exc)) from exc
                with context.lock:
                    session = session_for(request, roles=roles, write=True, renew=False)
                    if snapshot is None:
                        return {"auditId": None, "saved": False, **summary}
                    snapshot.update(operator=session.user["username"], applicationVersion=__version__,
                                    checkMetrics=check_metrics(snapshot))
                    audit_id, saved = context.store.save_neighbor_capture(snapshot, intervals, actor=session.user["username"])
            return {"auditId": audit_id, "saved": saved, **summary}

        return await run_in_threadpool(collect)

    @app.get("/api/network/local")
    def local_networks(request: Request):
        # Suggestion only: reads this computer's own interface table, sends nothing, starts nothing.
        session_for(request, roles={"admin", "auditor"})
        return local_network_suggestions(context.store.get_settings().get("maxHosts"))

    @app.get("/api/network/interfaces")
    def network_interfaces(request: Request):
        """SET-03: read-only list of this computer's interfaces (name, addresses, up/down) and the saved choice. Nothing is sent or changed."""
        session_for(request, roles={"admin", "auditor"})
        listing = netsource.list_interfaces()
        selected = context.store.get_settings().get("networkInterface") or None
        state = None
        if selected:
            try:
                netsource.check_choice(selected, at_start=True)
                state = {"ok": True, "message": ""}
            except ValueError as error:
                state = {"ok": False, "message": str(error)}
        return {**listing, "selected": selected, "selectedState": state}

    @app.get("/api/general/options")
    def general_options(request: Request):
        session_for(request)
        return general_settings.catalogue()

    @app.get("/api/report-template")
    def report_template_get(request: Request):
        session_for(request)
        template = report_template.effective(context.store.get_settings().get("reportTemplate"))
        return {"template": template, "logoStored": context.store.get_report_logo() is not None, **report_template.catalogue()}

    @app.put("/api/report-template")
    async def report_template_put(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        current = context.store.get_settings().get("reportTemplate") or {}
        value = report_template.validate(payload, current_logo=current.get("logo"))
        context.store.save_settings({"reportTemplate": value}, actor=session.user["username"])
        return report_template.effective(context.store.get_settings().get("reportTemplate"))

    @app.put("/api/report-template/logo")
    async def report_logo_put(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        name, blob = decode_file(payload, maximum=report_template.LOGO_UPLOAD_MAX)
        info = report_template.normalise_logo(name, blob)
        context.store.set_report_logo(info, actor=session.user["username"])
        return report_template.effective(context.store.get_settings().get("reportTemplate"))

    @app.delete("/api/report-template/logo")
    def report_logo_delete(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        context.store.remove_report_logo(actor=session.user["username"])
        return report_template.effective(context.store.get_settings().get("reportTemplate"))

    @app.get("/api/report-template/logo")
    def report_logo_get(request: Request):
        session_for(request)
        logo = context.store.get_report_logo()
        if logo is None:
            raise HTTPException(404, "Logotip yuklanmagan.")
        return Response(logo["png"], media_type="image/png", headers={"Cache-Control": "no-store", "X-Content-SHA256": logo["meta"]["sha256"]})

    @app.get("/api/findings")
    def findings(request: Request):
        session_for(request)
        items, exceptions = [], context.store.list_exceptions()
        for r in context.store.list_runs():
            for f in overlay(r, exceptions).get("findings", []):
                items.append({**f, "auditId": r["auditId"], "startedAt": r.get("startedAt")})
        return {"items": items}

    @app.patch("/api/audits/{ident}/findings/{finding_id}")
    async def finding(ident: str, finding_id: str, request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        old = context.snapshot(ident).get("findingWorkflow", {}).get(finding_id, {})
        if session.user["role"] != "admin" and (payload.get("status", old.get("status")) == "risk_accepted" or "riskExpiresAt" in payload):
            raise HTTPException(403, "Xavfni faqat admin qabul qiladi.")
        return context.store.update_finding(ident, finding_id, payload, actor=session.user["username"])

    @app.post("/api/audits/{ident}/findings/{finding_id}/retest")
    async def retest_finding(ident: str, finding_id: str, request: Request):
        """VUL-17: re-run only the checks that produced this finding, against that device, and keep the result as new evidence in the finding workflow."""
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        if enforce_license and not context.license_status()["valid"]:
            raise HTTPException(403, "Qayta tekshirish uchun amaldagi litsenziya kerak. Tarix va eksport ochiq.")
        if context.persistence_error:
            raise HTTPException(503, "Natijani saqlash muammosi hal qilinmaguncha qayta tekshirish boshlanmaydi.")

        def retest_exclusive():
            if not context.retest_lock.acquire(blocking=False):
                raise HTTPException(409, "Boshqa qayta tekshiruv bajarilmoqda. Yakunlanishini kuting.")
            try:
                return execute_retest(session, ident, finding_id, payload)
            finally:
                context.retest_lock.release()
        return await run_in_threadpool(retest_exclusive)

    def execute_retest(session, ident, finding_id, payload):
        username = session.user["username"]
        with context.lock:
            live = context.sessions.get(session.token)
            if not live or not live.user or live.user.get("role") not in {"admin", "auditor"}:
                raise HTTPException(401, "Sessiya o‘zgargan. Qayta kiring.")
            if context.engine.is_busy():
                raise HTTPException(409, "Audit bajarilmoqda yoki xavfsiz to‘xtatilmoqda; qayta tekshirish uning tugashini kutadi.")
        snapshot = context.snapshot(ident)
        record = next((item for item in snapshot.get("vulnerabilities", []) if item.get("workflowId") == finding_id), None)
        if record is None:
            raise KeyError("Finding shu auditda topilmadi.")
        plan = retest_plan(record, snapshot)
        device = device_of(snapshot, record)
        base = {"id": "rt-" + hashlib.sha256(os.urandom(16)).hexdigest()[:12], "at": utcnow(), "by": username, "recordId": record["id"],
                "snapshotUnchanged": True}

        def skipped(reason, plan_value=None):
            entry = seal_retest({**base, "outcome": "insufficient", "label": RETEST_OUTCOMES["insufficient"], "reason": reason, "sources": [], "evidence": [],
                                 "identity": None, "plan": plan_value, "networkRequests": False})
            return {"retest": entry, "workflow": context.store.record_retest(ident, finding_id, entry, actor=username)}
        if "unsupported" in plan or device is None:
            return skipped(plan.get("unsupported") or "Qurilma audit yozuvida topilmadi; qayta tekshirib bo‘lmaydi.")
        settings = context.store.get_settings()
        address = device["ip"]
        configuration = snapshot.get("configuration") if isinstance(snapshot.get("configuration"), dict) else {}
        exclusions = list(settings.get("exclude") or []) + list(configuration.get("exclusions") or [])
        resolved = configuration.get("resolvedHostnames") if isinstance(configuration.get("resolvedHostnames"), dict) else {}
        if not (address_in_scope(address, snapshot.get("scope") or "") or address in resolved):
            raise ValueError("Qurilma shu auditning scope doirasida emas; qayta tekshirish rad etildi.")
        if exclusions and address_in_scope(address, exclusions):
            raise ValueError("Qurilma istisnolar ro‘yxatida; qayta tekshirish rad etildi.")
        ids = payload.get("credentialIds", [])
        if not isinstance(ids, list) or len(ids) > 32 or any(not isinstance(item, str) for item in ids):
            raise ValueError("credentialIds ro‘yxati noto‘g‘ri.")
        if plan["needsCredentials"] and not ids:
            raise ValueError("Bu topilma hisob bilan o‘qiladi: qayta tekshirish uchun scope ichidagi hisobni tanlang.")
        for item in ids:
            if context.store.vault_get(item) is None:
                raise ValueError("Tanlangan audit hisobi mavjud emas.")
        reauthenticate(session, ids if plan["needsCredentials"] else [], payload)  # SEC-08
        network = source_network(settings)
        knowledge_status, catalogue = context.knowledge.pin()
        confirmation = None
        if plan["needsV2"]:
            nuclei = nuclei_session(settings, catalogue)
            confirmation = confirmation_from_request(payload.get("safeConfirmation"), context.store.get_v2_permission, username,
                                                     still_valid=lambda value: not (context.store.get_v2_permission(value) or {}).get("revokedAt"))
            if confirmation is None or not nuclei.enabled:
                return skipped(("Bu topilma Nuclei shabloni (V2) bilan topilgan: qayta tekshirish uchun yozma ruxsat yozuvi tanlanib, har safar operator tasdiqlashi kerak."
                                if confirmation is None else "Nuclei Sozlamalarda yoqilmagan; shablon qayta ishga tushirilmadi.") + " Hech qanday so‘rov yuborilmadi.", plan)
        else:
            nuclei = None
        if plan["needsKnowledge"] and catalogue is None:
            return skipped("Faol imzolangan oflayn bilim bazasi yo‘q; CVE nomzodini qayta solishtirib bo‘lmadi. Hech qanday so‘rov yuborilmadi.", plan)
        engine = AuditEngine(on_snapshot=None, credential_lookup=context.store.vault_get, neighbor_reader=read_neighbor_rows,
                             credential_release=context.store.vault_release_session)
        try:
            ports = plan["ports"] or list(configuration.get("ports") or [443])[:1]
            started = engine.start(
                {"scope": address, "ports": ports, "exclusions": exclusions, "maxHosts": 1, "timeoutMs": settings.get("timeoutMs", 500), "concurrency": 1,
                 "credentialIds": ids if plan["needsCredentials"] else [], "authorization": payload.get("authorization")},
                knowledge_matcher=catalogue.match_inventory if catalogue and plan["needsKnowledge"] else None,
                lifecycle_lookup=catalogue.lifecycle_for if catalogue else None, camera_lifecycle_lookup=catalogue.onvif_lifecycle_for if catalogue else None,
                windows_knowledge=catalogue, nuclei=nuclei, safe_confirmation=confirmation, focus={"stages": plan["stages"], "ports": plan["ports"]},
                network=network)
            deadline = time.monotonic() + 600
            while engine.is_busy() and time.monotonic() < deadline:
                time.sleep(0.1)
            if engine.is_busy():
                engine.control(started["auditId"], "stop")
                for _ in range(100):
                    if not engine.is_busy():
                        break
                    time.sleep(0.1)
            fresh = engine.snapshot(started["auditId"])
        finally:
            engine.shutdown()
        result = evaluate_retest(record, snapshot, fresh)
        entry = seal_retest({**base, **{key: result[key] for key in ("outcome", "label", "reason", "sources", "evidence", "identity")},
                             "plan": {"stages": plan["stages"], "ports": plan["ports"]}, "networkRequests": True,
                             "authorization": {"expiresAt": (payload.get("authorization") or {}).get("expiresAt")},
                             "knowledge": ({"sequence": knowledge_status.get("sequence"), "createdAt": knowledge_status.get("createdAt")}
                                           if plan["needsKnowledge"] else None),
                             "v2": confirmation.summary() if confirmation is not None else None,
                             "complete": bool(fresh.get("complete")), "note": "Qayta tekshiruv audit snapshotini o‘zgartirmaydi; natija topilma jarayonida saqlandi."})
        if confirmation is not None:
            context.store.log_event(username, "retest.v2_confirmed", f"{ident}:{finding_id}",
                                    {"permissionId": confirmation.permission["id"], "documentRef": confirmation.permission["documentRef"]})
        return {"retest": entry, "workflow": context.store.record_retest(ident, finding_id, entry, actor=username)}

    @app.get("/api/vulnerabilities")
    def vulnerability_history(request: Request, assetId: str | None = None, cve: str | None = None):
        """VUL-18: first seen, last seen, closed and reopened for each vulnerability record, per device (assetId) or per CVE, across audits."""
        session_for(request)
        if cve is not None and not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve.strip(), re.IGNORECASE):
            raise ValueError("CVE raqami CVE-YYYY-NNNN shaklida bo‘lishi kerak.")
        if assetId is not None and not re.fullmatch(r"[A-Za-z0-9._:-]{1,80}", assetId):
            raise ValueError("Aktiv identifikatori noto‘g‘ri.")
        return build_history(context.store.list_runs(10000), asset_id=assetId, cve=cve)

    # ---- RISK-01..06, RISK-14..16: the risk model, the operator's records, the register, the history and the re-assessment versions

    def risk_view_of(run, catalogue=None, status=None):
        return context.risk_view(run, catalogue, status)

    def register_of(run):
        return context.risk_register(run)

    @app.get("/api/risk/model")
    def risk_model(request: Request):
        session_for(request)
        return {**RISK_MODEL, "fingerprint": risk_model_fingerprint(), "categories": [{"id": key, "name": RISK_CATEGORY_NAMES[key]} for key in RISK_CATEGORIES]}

    @app.get("/api/risk/assets")
    def risk_assets(request: Request):
        session_for(request)
        return {"items": context.store.list_risk_assets(), "groups": [{"id": key, "name": RISK_CATEGORY_NAMES[key]} for key in RISK_CATEGORIES]}

    @app.put("/api/risk/assets/{kind}/{key}")
    async def risk_asset_put(kind: str, key: str, request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        if kind == "device" and not any(asset.get("id") == key for asset in context.store.get_inventory()):
            raise ValueError("Qurilma inventarda topilmadi: muhimlik faqat audit ko‘rgan qurilmaga belgilanadi.")
        return context.store.set_risk_asset(kind, key, payload, actor=session.user["username"])

    @app.get("/api/risk/mitigations")
    def risk_mitigations(request: Request):
        session_for(request)
        now = utcnow()
        return {"items": [{**item, "state": mitigation_state(item, now)} for item in context.store.list_mitigations()]}

    @app.post("/api/risk/mitigations")
    async def risk_mitigation_add(request: Request):
        # A mitigation lowers a risk level, like a risk acceptance, so only the administrator records it (revoking it only raises the risk).
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        audit_id = payload.pop("auditId", None)
        if not isinstance(audit_id, str):
            raise ValueError("auditId kerak: himoya chorasi shu auditdagi zaiflik yozuviga bog‘lanadi.")
        run = context.snapshot(audit_id)
        record = next((item for item in run.get("vulnerabilities") or [] if isinstance(item, dict) and item.get("id") == payload.get("recordId")), None)
        return context.store.add_mitigation(payload, record, actor=session.user["username"])

    @app.post("/api/risk/mitigations/{ident}/revoke")
    async def risk_mitigation_revoke(ident: str, request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        return context.store.revoke_mitigation(ident, payload.get("reason"), actor=session.user["username"])

    @app.get("/api/risk/history")
    def risk_history(request: Request, assetId: str | None = None):
        session_for(request)
        if assetId is not None and not re.fullmatch(r"[A-Za-z0-9._:-]{1,80}", assetId):
            raise ValueError("Aktiv identifikatori noto‘g‘ri.")
        runs = context.store.list_runs(10000)
        return build_risk_history(runs, {run["auditId"]: context.store.list_reassessments(run["auditId"]) for run in runs}, asset_id=assetId)

    @app.get("/api/audits/{ident}/risk")
    def audit_risk(ident: str, request: Request):
        session_for(request)
        run = context.snapshot(ident)
        view = risk_view_of(run)
        return {**view, "terminal": is_terminal(run), "mitigations": mitigations_by_record(run, context.store.list_mitigations(), view["at"]),
                "versions": [version_summary(item) for item in context.store.list_reassessments(ident)]}

    @app.get("/api/audits/{ident}/risk/register")
    def audit_risk_register(ident: str, request: Request):
        session_for(request)
        return register_of(context.snapshot(ident))

    @app.get("/api/audits/{ident}/reassessments")
    def reassessments(ident: str, request: Request):
        session_for(request)
        return {"items": [version_summary(item) for item in context.store.list_reassessments(ident)]}

    @app.get("/api/audits/{ident}/reassessments/{version}")
    def reassessment(ident: str, version: int, request: Request):
        session_for(request)
        item = next((item for item in context.store.list_reassessments(ident) if item.get("version") == version), None)
        if item is None:
            raise KeyError("Versiya topilmadi.")
        return item

    @app.post("/api/audits/{ident}/reassessments")
    async def reassess(ident: str, request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        if set(payload) - {"reason", "refreshScores"} or payload.get("refreshScores") not in (None, True, False):
            raise ValueError("Qayta baholash maydonlari: reason, refreshScores.")
        catalogue = status = None
        if payload.get("refreshScores") is True:
            status, catalogue = context.knowledge.pin()
            if catalogue is None or not status.get("datasets"):
                raise ValueError("KEV/EPSS yangilash uchun ballar to‘plami bor imzolangan bilim paketi o‘rnatilgan bo‘lishi kerak.")

        def make(run, versions):
            return build_version(run, versions, context.store.get_settings(), context.store.risk_inputs(), payload.get("reason"),
                                 scores_lookup=catalogue.scores_for if catalogue is not None else None, catalogue_status=status)
        return await run_in_threadpool(context.store.add_reassessment, ident, make, session.user["username"])

    def report_options(sections=None, exclude=None, marking=None, notice=None, mask=None, complianceVersion=None, compareId=None):
        """The report options of a download query: comma separated lists, the marking text and the masking choice."""
        options = {}
        if compareId:
            options["compareId"] = compareId
        for key, value in (("sections", sections), ("exclude", exclude)):
            if value is not None:
                options[key] = [item.strip() for item in value.split(",") if item.strip()]
        if marking is not None:
            options["confidentiality"] = {"marking": marking, "notice": notice or ""}
        if mask is not None:
            wanted = {item.strip() for item in mask.split(",") if item.strip()}
            if wanted - set(report_template.MASK_KEYS):
                raise ValueError("Niqoblash tanlovi: ip, hostname, username.")
            options["masking"] = {key: key in wanted for key in report_template.MASK_KEYS}
        if complianceVersion is not None:
            if not re.fullmatch(r"[0-9]{1,7}", str(complianceVersion).strip()):
                raise ValueError("Normativ katalog versiyasi musbat butun son bo‘lishi kerak.")
            options["complianceVersion"] = int(str(complianceVersion).strip())
        return options

    def copy_headers(meta, blob, *, attachment=True):
        headers = {"X-Content-SHA256": meta["file"]["sha256"], "X-Report-Id": meta["id"], "X-Report-Version": str(meta["version"]),
                   "X-Report-Signed": "yes" if meta["manifest"]["signature"].get("state") == "signed" else "no"}
        if attachment:
            headers["Content-Disposition"] = 'attachment; filename="' + meta["file"]["name"] + '"'
        return headers

    @app.get("/api/audits/{ident}/report")
    def report(ident: str, request: Request, format: str = "json", type: str = "technical", compareId: str | None = None, sections: str | None = None, exclude: str | None = None,
               marking: str | None = None, notice: str | None = None, mask: str | None = None, complianceVersion: str | None = None, language: str | None = None):
        """One report as a file. It is also stored as the next immutable version of this audit's report of this type and format (REP-16) and the download is logged (REP-20)."""
        session = session_for(request)
        if type not in REPORT_TYPES:
            raise ValueError("Hisobot turi noto‘g‘ri.")
        options = report_options(sections, exclude, marking, notice, mask, complianceVersion, compareId)
        if language:
            options["language"] = language  # REP-10: validated with the other options; the template's default language applies when it is absent
        meta, blob = context.reports.generate(ident, type, format, options, actor=session.user["username"], trigger="manual")
        context.store.record_report_export(meta["id"], session.user["username"], "direct")
        return Response(blob, media_type=meta["file"]["mime"], headers=copy_headers(meta, blob))

    def copy_summary(meta, approvals=None):
        approvals = approvals if approvals is not None else context.store.list_report_approvals(copy_id=meta["id"])
        state = context.store.approval_state(approvals)
        return {key: value for key, value in meta.items() if key != "manifest"} | {
            "signature": meta["manifest"]["signature"].get("state"), "manifestSha256": meta["manifest"]["manifestSha256"],
            "approved": state["approved"], "approval": state["approval"], "approvalCount": sum(1 for item in approvals if item.get("kind") == "approval")}

    def stored_copy(cid):
        meta = context.store.get_report_copy(cid)
        if meta is None:
            raise KeyError(cid)
        return meta

    @app.get("/api/audits/{ident}/report-copies")
    def report_copies(ident: str, request: Request):
        session_for(request)
        context.snapshot(ident)
        approvals = context.store.list_report_approvals(audit_id=ident)
        items = [copy_summary(meta, [item for item in approvals if item.get("copyId") == meta["id"]]) for meta in context.store.list_report_copies(ident)]
        return {"items": items, "job": context.reports.job_view(ident), "defaults": context.reports.default_set(), "storage": context.store.report_storage(),
                "signing": report_integrity.public_state(context.store.get_report_signing())}

    @app.post("/api/audits/{ident}/report-copies")
    async def report_copy_create(ident: str, request: Request):
        """Generate and store a report as a new immutable version. Body: ``{"type", "format", "options"}``; the file is downloaded from the copy afterwards."""
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        if set(payload) - {"type", "format", "options"}:
            raise ValueError("Maydonlar: type, format, options.")
        meta, _ = await run_in_threadpool(context.reports.generate, ident, payload.get("type"), payload.get("format"), payload.get("options"), actor=session.user["username"], trigger="manual")
        return copy_summary(meta)

    @app.post("/api/audits/{ident}/report-set")
    async def report_set_create(ident: str, request: Request):
        """Generate the default report set of the template again (REP-01): used when the automatic one failed or was switched off."""
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        context.snapshot(ident)
        if context.reports.running(ident):
            raise RuntimeError("Avtomatik hisobotlar hali tayyorlanmoqda. Tugashini kuting.")
        job = await run_in_threadpool(context.reports.generate_set, ident, actor=session.user["username"], trigger="manual")
        return {**job, "stateLabel": context.reports.job_view(ident).get("stateLabel")}

    @app.get("/api/audits/{ident}/report-job")
    def report_job(ident: str, request: Request):
        session_for(request)
        context.snapshot(ident)
        return context.reports.job_view(ident)

    @app.get("/api/report-copies/{cid}")
    def report_copy(cid: str, request: Request):
        session_for(request)
        meta = stored_copy(cid)
        approvals = context.store.list_report_approvals(copy_id=cid)
        return {**copy_summary(meta, approvals), "manifest": meta["manifest"], "approvals": approvals, "exports": context.store.list_report_exports(copy_id=cid)}

    @app.get("/api/report-copies/{cid}/download")
    def report_copy_download(cid: str, request: Request):
        session = session_for(request)
        meta = stored_copy(cid)
        blob = context.store.get_report_blob(cid)
        if blob is None:
            raise KeyError(cid)
        context.store.record_report_export(cid, session.user["username"], "download")
        return Response(blob, media_type=meta["file"]["mime"], headers=copy_headers(meta, blob))

    @app.get("/api/report-copies/{cid}/manifest")
    def report_copy_manifest(cid: str, request: Request):
        session_for(request)
        meta = stored_copy(cid)
        return Response(json.dumps(meta["manifest"], ensure_ascii=False, indent=2, sort_keys=True), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="' + meta["file"]["name"] + '.manifest.json"'})

    @app.get("/api/report-copies/{cid}/package")
    def report_copy_package(cid: str, request: Request):
        """The report file, its manifest and a read-me in one ZIP, so a recipient can check the file without ARKON. Logged as an export."""
        session = session_for(request)
        meta = stored_copy(cid)
        blob = context.store.get_report_blob(cid)
        if blob is None:
            raise KeyError(cid)
        package = report_integrity.build_package(meta["manifest"], blob)
        context.store.record_report_export(cid, session.user["username"], "package")
        return Response(package, media_type="application/zip", headers={"Content-Disposition": 'attachment; filename="' + meta["file"]["name"] + '.zip"',
                                                                       "X-Content-SHA256": hashlib.sha256(package).hexdigest()})

    @app.get("/api/report-copies/{cid}/verify")
    def report_copy_verify(cid: str, request: Request):
        """Check the stored copy against its manifest (and the signature against this installation's key). A copy whose stored bytes changed is reported, not handed out."""
        session_for(request)
        meta = stored_copy(cid)
        key = context.store.get_report_signing()
        try:
            blob = context.store.get_report_blob(cid)
        except RuntimeError as exc:
            return {"valid": False, "checks": [{"name": "store", "ok": False, "text": str(exc)}], "signature": "invalid", "trusted": False}
        if blob is None:
            raise KeyError(cid)
        return report_integrity.verify(meta["manifest"], blob, trusted_public_key=key["publicKey"] if key else None)

    @app.post("/api/reports/verify")
    async def report_verify(request: Request):
        """Check a report file and its manifest (or a package made by ARKON) that were handed over from outside. Nothing is stored."""
        session_for(request, roles={"admin", "auditor", "viewer"}, write=True)
        payload = await body(request)
        key = context.store.get_report_signing()
        trusted = key["publicKey"] if key else None
        if "packageBase64" in payload:
            _, package = decode_file({"filename": "package.zip", "contentBase64": payload["packageBase64"]}, maximum=64 * 1024 * 1024)
            manifest, content = report_integrity.read_package(package)
            return report_integrity.verify(manifest, content, trusted_public_key=trusted)
        manifest = payload.get("manifest")
        content = None
        if payload.get("contentBase64") is not None:
            _, content = decode_file({"filename": "report.bin", "contentBase64": payload["contentBase64"]}, maximum=64 * 1024 * 1024)
        return report_integrity.verify(manifest, content, trusted_public_key=trusted)

    @app.post("/api/report-copies/{cid}/approve")
    async def report_copy_approve(cid: str, request: Request):
        """REP-20: a named person approves one stored version (its hash is part of the record). Approving does not change the report."""
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        if set(payload) - {"comment"}:
            raise ValueError("Maydon: comment.")
        return context.store.add_report_approval(cid, payload.get("comment"), session.user["username"])

    @app.post("/api/report-copies/{cid}/approval/revoke")
    async def report_copy_approval_revoke(cid: str, request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        if set(payload) - {"reason"}:
            raise ValueError("Maydon: reason.")
        return context.store.revoke_report_approval(cid, payload.get("reason"), session.user["username"])

    @app.get("/api/audits/{ident}/report-history")
    def report_history(ident: str, request: Request):
        """REP-20: who approved which version and when, and every export of this audit's reports (format, person, time, hash)."""
        session_for(request)
        context.snapshot(ident)
        return {"approvals": context.store.list_report_approvals(audit_id=ident)[::-1], "exports": context.store.list_report_exports(audit_id=ident)}

    @app.get("/api/report-signing")
    def report_signing(request: Request):
        session_for(request)
        return report_integrity.public_state(context.store.get_report_signing())

    @app.post("/api/report-signing")
    async def report_signing_set(request: Request):
        """Configure the optional local signing key: generate one here (``{"action": "generate"}``) or import an Ed25519 key (``{"privateKeyPem": ...}``). The private key is never returned."""
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        if set(payload) - {"action", "privateKeyPem"} or (payload.get("action") == "generate") == ("privateKeyPem" in payload):
            raise ValueError("Yoki {\"action\": \"generate\"}, yoki {\"privateKeyPem\": ...} yuboring.")
        if context.store.get_report_signing() is not None:
            raise RuntimeError("Imzo kaliti allaqachon sozlangan. Yangisini qo‘yishdan oldin joriysini o‘chiring.")
        record = report_integrity.generate_key(session.user["username"]) if payload.get("action") == "generate" else report_integrity.import_key(payload["privateKeyPem"], session.user["username"])
        context.store.set_report_signing(record, actor=session.user["username"])
        return report_integrity.public_state(record)

    @app.delete("/api/report-signing")
    def report_signing_delete(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        context.store.remove_report_signing(actor=session.user["username"])
        return report_integrity.public_state(None)

    @app.get("/api/audits/{ident}/comparison")
    def audit_comparison(ident: str, request: Request, compareId: str | None = None):
        """REP-06: new, fixed, persisting and reappeared findings between this audit and an earlier comparable one (the previous comparable audit when none is named)."""
        session_for(request)
        newer = context.snapshot(ident)
        runs = context.store.list_runs(10000)
        if compareId:
            older = context.snapshot(compareId)
        else:
            found = previous_comparable(newer, runs)
            if found is None:
                return {"comparable": False, "reason": "Taqqoslash mumkin bo‘lgan (xuddi shu turdagi va doiradagi, yakunlangan) oldingi audit saqlanmagan."}
            older = context.snapshot(found["auditId"])
        reason = comparison_refusal(older, newer)
        if reason:
            return {"comparable": False, "reason": reason}
        return {"comparable": True, **compare_audits(older, newer, runs)}

    @app.get("/api/audits/{ident}/remediation-plan")
    def audit_remediation_plan(ident: str, request: Request):
        """REP-07: what to fix, who owns it, how urgent it is and by when, from the audit's risk register and the operator's workflow records."""
        session_for(request)
        run = context.snapshot(ident)
        return build_plan(run, context.risk_register(run))

    @app.get("/api/vault")
    def vault(request: Request):
        # Auditors may select existing scoped records, never reveal their secrets.
        session_for(request, roles={"admin", "auditor"})
        return {"items": context.store.vault_list()}

    @app.get("/api/connection-methods")
    def connection_methods_catalog(request: Request):
        """CON-03/05/06/08: the methods a stored account may allow, their strength order and the ones that are refused with the reason (read-only, no secrets)."""
        session_for(request, roles={"admin", "auditor", "viewer"})
        return full_catalog()

    @app.post("/api/vault")
    async def vault_put(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        return context.store.vault_put(await body(request), actor=session.user["username"])

    @app.post("/api/vault/{ident}/test")
    async def vault_test(ident: str, request: Request):
        """SET-08: one read-only connection and privilege check of one stored account against one operator-chosen target (see ``credential_probe``)."""
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        if set(payload) - {"target", "confirmed", "reauthentication"}:
            raise ValueError("Sinov faqat «target», «confirmed» va «reauthentication» maydonlarini qabul qiladi.")

        def probe_exclusive():
            if not context.retest_lock.acquire(blocking=False):  # the same exclusivity as a retest: one network action of this kind at a time
                raise HTTPException(409, "Boshqa sinov yoki qayta tekshiruv bajarilmoqda. Yakunlanishini kuting.")
            try:
                with context.lock:
                    if context.engine.is_busy():
                        raise HTTPException(409, "Audit bajarilmoqda yoki xavfsiz to‘xtatilmoqda; hisob sinovi uning tugashini kutadi.")
                credential = context.store.vault_get(ident)
                if credential is None:
                    raise KeyError(ident)
                reauthenticate(session, [ident], payload)  # SEC-08: testing a Domain Admin profile is a use of it
                settings = context.store.get_settings()
                network = source_network(settings)
                result = credential_probe.run(credential, payload.get("target"), settings, confirmed=payload.get("confirmed"), network=network)
                context.store.log_event(session.user["username"], "credential.tested", ident, credential_probe.summary_for_log(result))
                return result
            finally:
                context.retest_lock.release()
        return await run_in_threadpool(probe_exclusive)

    @app.delete("/api/vault/{ident}")
    def vault_delete(ident: str, request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        return {"deleted": context.store.vault_delete(ident, actor=session.user["username"])}

    @app.get("/api/users")
    def users(request: Request):
        session_for(request, roles={"admin"})
        return {"items": context.store.list_users()}

    @app.post("/api/users")
    async def add_user(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        return await run_in_threadpool(context.store.create_user, payload.get("username"), payload.get("password"), payload.get("role", "viewer"), session.user["username"])

    @app.get("/api/logs")
    def logs(request: Request):
        session = session_for(request, roles={"admin", "auditor"})
        items = context.store.list_events()
        if session.user["role"] != "admin":
            items = [i for i in items if i.get("actor") == session.user["username"] and i.get("action", "").startswith(("audit.", "report.", "finding."))]
        return {"items": redaction.redact_value(items), "integrity": context.store.verify_log()}

    @app.get("/api/diagnostics")
    def diagnostics_bundle(request: Request):
        """SEC-20: the diagnostics bundle (see ``diagnostics``): named facts only, redacted once more, as a download. Administrator only; nothing is written."""
        session = session_for(request, roles={"admin"})
        bundle = diagnostics.collect(context)
        context.store.log_event(session.user["username"], "diagnostics.exported")
        return Response(json.dumps(bundle, ensure_ascii=False, indent=2).encode("utf-8"), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="ARKON_Diagnostics.json"'})

    @app.post("/api/logs/verify")
    async def verify_logs(request: Request):
        """SEC-15: verify the journal chain now, optionally against a checkpoint file saved earlier. Read-only: nothing is repaired or rewritten."""
        session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        checkpoint = payload.get("checkpoint")
        if checkpoint is not None and not isinstance(checkpoint, dict):
            raise ValueError("Nazorat nuqtasi JSON obyekti bo‘lishi kerak.")
        return await run_in_threadpool(context.store.verify_log, checkpoint)

    @app.post("/api/logs/checkpoint")
    async def log_checkpoint(request: Request):
        """SEC-15: a sealed checkpoint (entry count + chain head) for the administrator to keep outside the data folder."""
        session = session_for(request, roles={"admin"}, write=True)
        value = await run_in_threadpool(context.store.log_checkpoint, session.user["username"])
        return Response(json.dumps(value, ensure_ascii=False, indent=2).encode("utf-8"), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="ARKON_Journal_Checkpoint.json"'})

    @app.post("/api/password")
    async def change_password(request: Request):
        session = session_for(request, write=True)
        payload = await body(request)
        await run_in_threadpool(context.store.change_password, session.user["id"], payload.get("currentPassword", ""), payload.get("newPassword", ""))
        context.sessions.revoke_all()
        response = JSONResponse({"ok": True, "reauthenticate": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.patch("/api/users/{ident}")
    async def update_user(ident: str, request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        value = context.store.update_user(ident, payload, actor=session.user["username"])
        context.sessions.revoke_all()
        response = JSONResponse({"user": value, "reauthenticate": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.post("/api/retention/prune")
    async def prune(request: Request):
        """Older entry point of the retention action. It deletes by one period, skips audits under legal hold and refuses to remove
        audits that still have finding-workflow records unless ``confirmWorkflow`` is true. New clients use ``/api/retention/apply``."""
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        if payload.get("confirmed") is not True:
            raise ValueError("Arxivdan o‘chirishni aniq tasdiqlang.")
        def prune_exclusive():
            with context.lock:
                if context.engine.is_busy():
                    raise HTTPException(409, "Tozalashdan oldin auditni tugating.")
                days = payload.get("days")
                if type(days) is not int or not 1 <= days <= 36500:
                    raise ValueError("Saqlash muddati 1–36500 kun oralig‘ida bo‘lishi kerak.")
                preview = context.store.prune_preview(days)
                if preview["withWorkflow"] and payload.get("confirmWorkflow") is not True:
                    raise ValueError(f"{preview['withWorkflow']} ta audit topilma jarayoni yozuvlari bilan bog‘langan ({preview['workflowRecords']} yozuv). "
                                     "Ular ham o‘chirilishini «confirmWorkflow» bilan aniq tasdiqlang; aks holda hech narsa o‘chirilmaydi.")
                return context.store.prune_runs(days, actor=session.user["username"])
        return await run_in_threadpool(prune_exclusive)

    def retention_overrides(auditDays=None, evidenceDays=None):
        values = {key: value for key, value in (("auditDays", auditDays), ("evidenceDays", evidenceDays)) if value is not None}
        for value in values.values():
            if type(value) is not int or not retention.MIN_DAYS <= value <= retention.MAX_DAYS:
                raise ValueError(f"Muddat {retention.MIN_DAYS}–{retention.MAX_DAYS} kun oralig‘ida bo‘lishi kerak.")
        return values

    @app.get("/api/retention/plan")
    def retention_plan(request: Request, auditDays: int | None = None, evidenceDays: int | None = None):
        """SET-19 dry-run: what a deletion would remove (and what stops it). Nothing is changed."""
        session_for(request, roles={"admin"})
        plan = context.store.retention_plan(None, retention_overrides(auditDays, evidenceDays))
        return {**plan, "holds": context.store.list_legal_holds()}

    @app.post("/api/retention/archive")
    async def retention_archive(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        classes = retention.clean_classes(payload.get("classes"))
        if "logs" in classes:
            raise ValueError("Jurnal arxivi alohida: /api/retention/logs.")
        overrides = retention_overrides(**{key: payload[key] for key in ("auditDays", "evidenceDays") if key in payload})
        blob, digest, count = await run_in_threadpool(context.store.retention_archive, classes, overrides, session.user["username"])
        return Response(blob, media_type="application/json", headers={"Content-Disposition": 'attachment; filename="ARKON_retention_archive.json"',
                                                                       "X-Content-SHA256": digest, "X-Archive-Count": str(count)})

    @app.post("/api/retention/apply")
    async def retention_apply(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        wanted = retention.validate_apply(await body(request))
        def apply_exclusive():
            with context.lock:
                if context.engine.is_busy() or context.retest_lock.locked():
                    raise HTTPException(409, "Tozalashdan oldin audit yoki qayta tekshiruvni tugating.")
                return context.store.apply_retention(wanted, actor=session.user["username"])
        return await run_in_threadpool(apply_exclusive)

    @app.get("/api/retention/logs")
    def retention_logs(request: Request, days: int | None = None):
        """The events older than the log period as a read-only file. The log itself is never shortened (its chain would break)."""
        session = session_for(request, roles={"admin"})
        period = days if days is not None else retention.effective(context.store.get_settings().get("retention"), context.store.get_settings().get("retentionDays"))["logDays"]
        if not retention.MIN_DAYS <= period <= retention.MAX_DAYS:
            raise ValueError(f"Muddat {retention.MIN_DAYS}–{retention.MAX_DAYS} kun oralig‘ida bo‘lishi kerak.")
        blob, digest, count = context.store.log_archive(period, actor=session.user["username"])
        return Response(blob, media_type="application/json", headers={"Content-Disposition": 'attachment; filename="ARKON_log_archive.json"', "X-Content-SHA256": digest, "X-Archive-Count": str(count)})

    @app.get("/api/retention/holds")
    def retention_holds(request: Request):
        session_for(request, roles={"admin", "auditor"})
        return {"items": context.store.list_legal_holds()}

    @app.post("/api/retention/holds")
    async def retention_hold_set(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        if set(payload) - {"auditId", "reason"}:
            raise ValueError("Ushlab turish faqat «auditId» va «reason» maydonlarini qabul qiladi.")
        return context.store.set_legal_hold(payload.get("auditId"), payload.get("reason"), actor=session.user["username"])

    @app.post("/api/retention/holds/{audit_id}/release")
    async def retention_hold_release(audit_id: str, request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        if set(payload) - {"reason"}:
            raise ValueError("Ushlab turishni olish faqat «reason» maydonini qabul qiladi.")
        return context.store.release_legal_hold(audit_id, payload.get("reason"), actor=session.user["username"])

    @app.post("/api/activity")
    def activity(request: Request):
        session_for(request, write=True)
        return {"ok": True}

    @app.post("/api/import")
    async def import_file(request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        name, blob = decode_file(payload)
        value = await run_in_threadpool(parse_import, name, blob, payload.get("scope"))
        value = enrich(value, context.store.get_settings(), context.store.risk_inputs())
        value["operator"] = session.user["username"]
        value["applicationVersion"] = __version__
        context.store.save_run(value, actor=session.user["username"])
        context.store.log_event(session.user["username"], "audit.imported", value["auditId"], {"file": name, "sha256": hashlib.sha256(blob).hexdigest()})
        return context.snapshot(value["auditId"])

    @app.post("/api/backup")
    async def backup(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        blob = await run_in_threadpool(context.store.backup, payload.get("password", ""))
        context.store.log_event(session.user["username"], "backup.exported", details={"sha256": hashlib.sha256(blob).hexdigest()})
        return Response(blob, media_type="application/octet-stream", headers={"Content-Disposition": 'attachment; filename="ARKON_Backup.arkbak"'})

    @app.post("/api/restore")
    async def restore(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        _, blob = decode_file({**payload, "filename": "backup.arkbak"}, maximum=128 * 1024 * 1024)
        def restore_atomic():
            with context.lock:
                if context.engine.is_busy():
                    raise HTTPException(409, "Tiklashdan oldin auditni to‘xtating.")
                with context.knowledge.locked():
                    result = context.store.restore(payload.get("password", ""), blob, knowledge_validator=context.knowledge.validate_restore)
                    context.knowledge.reload()
                    context.sessions.revoke_all()
                    context.sessions.idle_seconds = context.store.get_settings().get("sessionMinutes", 30) * 60
                    return result
        result = await run_in_threadpool(restore_atomic)
        context.store.log_event(session.user["username"], "backup.restored")
        response = JSONResponse({"ok": True, "reauthenticate": True, "result": result})
        response.delete_cookie(COOKIE, path="/")
        return response

    def nuclei_session(settings, catalogue, describe=False):
        """The Nuclei session of one audit: the operator's settings and the reviewed catalogue of the pinned package.

        A disabled Nuclei needs no catalogue, so an audit started with it off does not read one; the status view
        (``describe``) always does, to show how many reviewed templates the package carries.
        """
        configured = settings.get("nuclei")
        wanted = describe or (isinstance(configured, dict) and configured.get("enabled") is True)
        reviewed, provenance = catalogue.nuclei_catalogue() if catalogue and wanted else (None, {})
        return NucleiSession(configured, reviewed, provenance, catalogue.scores_for if catalogue else None)

    @app.get("/api/knowledge")
    def knowledge(request: Request):
        session_for(request)
        return with_threshold(context.knowledge.status(), stale_days(context.store.get_settings()))

    @app.get("/api/knowledge/search")
    async def knowledge_search(request: Request, q: str = "", limit: int = 50):
        session_for(request)
        return await run_in_threadpool(context.knowledge.search, q, limit)

    @app.post("/api/knowledge/rollback")
    async def knowledge_rollback(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        def rollback_exclusive():
            with context.lock:
                if context.engine.is_busy():
                    raise HTTPException(409, "Bazani qaytarishdan oldin auditni tugating.")
                return context.knowledge.rollback()
        result = await run_in_threadpool(rollback_exclusive)
        context.store.log_event(session.user["username"], "knowledge.rolled_back", details=result)
        return result

    @app.get("/api/v2-permissions")
    def v2_permissions(request: Request):
        session_for(request, roles={"admin", "auditor"})
        return {"items": context.store.list_v2_permissions(), "now": utcnow()}

    @app.post("/api/v2-permissions")
    async def v2_permission_add(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        record = validate_permission(await body(request), actor=session.user["username"])
        return context.store.add_v2_permission(record, actor=session.user["username"])

    @app.post("/api/v2-permissions/{ident}/revoke")
    def v2_permission_revoke(ident: str, request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        return context.store.revoke_v2_permission(ident, actor=session.user["username"])

    @app.get("/api/nuclei")
    async def nuclei_status(request: Request):
        session_for(request)
        settings = context.store.get_settings()
        _, catalogue = context.knowledge.pin()
        return await run_in_threadpool(lambda: nuclei_session(settings, catalogue, describe=True).state(probe=True))

    @app.post("/api/knowledge")
    async def knowledge_import(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        _, blob = decode_file(payload)
        def install_exclusive():
            with context.lock:
                if context.engine.is_busy():
                    raise HTTPException(409, "Bazani yangilashdan oldin auditni tugating.")
                return context.knowledge.install_bundle(blob)
        result = await run_in_threadpool(install_exclusive)
        context.store.log_event(session.user["username"], "knowledge.installed", details=result)
        return result

    @app.get("/api/software-update")
    def software_update_status(request: Request):
        session_for(request, roles={"admin"})
        return context.software.status()

    @app.post("/api/software-update")
    async def software_update_stage(request: Request):
        """SEC-13: verify a signed software package and keep it for the next start. Nothing is installed while the application runs."""
        session = session_for(request, roles={"admin"}, write=True)
        _, blob = decode_file(await body(request), maximum=MAX_SOFTWARE_PACKAGE)
        def stage_exclusive():
            with context.lock:
                if context.engine.is_busy():
                    raise HTTPException(409, "Yangilanishni qabul qilishdan oldin auditni tugating.")
                return context.software.stage(blob)
        try:
            result = await run_in_threadpool(stage_exclusive)
        except ValueError as exc:
            context.store.log_event(session.user["username"], "software.rejected", details={"sha256": hashlib.sha256(blob).hexdigest(), "reason": str(exc)[:200]})
            raise
        context.store.log_event(session.user["username"], "software.staged", details={"sha256": result["pending"]["sha256"], "version": result["pending"]["version"]})
        return result

    @app.delete("/api/software-update")
    def software_update_discard(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        result = context.software.discard_staged()
        context.store.log_event(session.user["username"], "software.discarded")
        return result

    @app.post("/api/software-update/rollback")
    async def software_update_rollback(request: Request):
        """SEC-14: put back the files saved before the last software update. The running process keeps the old code until it restarts."""
        session = session_for(request, roles={"admin"}, write=True)
        def rollback_exclusive():
            with context.lock:
                if context.engine.is_busy():
                    raise HTTPException(409, "Qaytarishdan oldin auditni tugating.")
                return context.software.rollback("Administrator " + session.user["username"] + " qaytardi.")
        result = await run_in_threadpool(rollback_exclusive)
        context.store.log_event(session.user["username"], "software.rolled_back")
        return result

    @app.get("/api/license")
    def license_info(request: Request):
        session_for(request)
        return context.license_status()

    @app.get("/api/license/request")
    def license_request(request: Request):
        session = session_for(request, roles={"admin"})
        value = {"schemaVersion": "1.0", "applicationVersion": __version__, "deviceId": machine_binding(),
                 "organization": public_settings().get("organization", ""), "createdAt": utcnow()}
        context.store.log_event(session.user["username"], "license.requested")
        return Response(json.dumps(value, ensure_ascii=False, indent=2).encode(), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="ARKON_Activation.arkreq"'})

    @app.post("/api/license")
    async def license_import(request: Request):
        """SET-21: only a licence whose signature, dates, organisation and device all check out is stored; the refusal says which one failed."""
        session = session_for(request, roles={"admin"}, write=True)
        _, blob = decode_file(await body(request))
        encoded = base64.b64encode(blob).decode()
        candidate = license_state.describe(encoded, context.license_key, organization=public_settings().get("organization") or None,
                                           device_id=machine_binding(), enforced=enforce_license)
        if not candidate["valid"]:
            context.store.log_event(session.user["username"], "license.rejected", details={"state": candidate["state"], "sha256": candidate["sha256"] or hashlib.sha256(blob).hexdigest()})
            return JSONResponse({"detail": candidate["message"], "code": "license_" + candidate["state"], "state": candidate["state"]}, 400)
        context.store.save_settings({"licenseBlob": encoded}, actor=session.user["username"])
        context.store.log_event(session.user["username"], "license.installed", details={"sha256": candidate["sha256"], "state": candidate["state"]})
        return context.license_status()

    @app.get("/api/policy")
    def policy(request: Request):
        session_for(request)
        return public_settings().get("policy", DEFAULT_POLICY)

    @app.put("/api/policy")
    async def policy_put(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        reason = payload.pop("changeReason", None)
        value = validate_policy(payload)
        return context.store.save_settings({"policy": value}, actor=session.user["username"], reason=reason)["policy"]

    # ---- SET-09: versions of the security policy; SET-10: built-in baselines; SET-11/13: the policy sections that have their own editor

    def current_policy():
        policy = public_settings().get("policy")
        return copy.deepcopy(policy) if isinstance(policy, dict) else copy.deepcopy(DEFAULT_POLICY)

    @app.get("/api/policy/versions")
    def policy_version_list(request: Request):
        session_for(request)
        return {"items": context.store.list_policy_versions(), "current": current_policy().get("version", 1), "sectionLabels": policy_versions.SECTION_LABELS}

    def version_number(value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,7}", value) or not 1 <= int(value) <= 1000000:
            raise ValueError("Siyosat versiyasi musbat butun son bo‘lishi kerak.")
        return int(value)

    @app.get("/api/policy/versions/{number}")
    def policy_version_get(number: str, request: Request):
        session_for(request)
        record = context.store.get_policy_version(version_number(number))
        if record is None:
            raise KeyError(number)
        return record

    @app.get("/api/policy/diff")
    def policy_version_diff(request: Request, older: str, newer: str):
        """The changes between two versions (either order is accepted: the older number is always the base)."""
        session_for(request)
        low, high = sorted((version_number(older), version_number(newer)))
        first, second = context.store.get_policy_version(low), context.store.get_policy_version(high)
        if first is None or second is None:
            raise KeyError("version")
        return policy_versions.compare(first, second)

    @app.post("/api/policy/versions/{number}/restore")
    async def policy_version_restore(number: str, request: Request):
        """A restore never rewrites history: the old content is saved as the next version and says which version it came from."""
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        reason = policy_versions.clean_reason(payload.get("reason"), required=True)
        number = version_number(number)
        record = context.store.get_policy_version(number)
        if record is None:
            raise KeyError(number)
        value = validate_policy({key: item for key, item in record["policy"].items() if key != "version"})
        saved = context.store.save_settings({"policy": value}, actor=session.user["username"], reason=reason,
                                            source={"type": "restore", "fromVersion": number, "fromSha256": record["sha256"]})
        return saved["policy"]

    @app.get("/api/policy/baselines")
    def policy_baselines(request: Request):
        session_for(request)
        catalogue = baseline_sets.load_all(context.root)
        return {"items": [baseline_sets.summary(item) for item in catalogue["items"]], "problems": catalogue["problems"],
                "modes": [{"id": key, "label": label} for key, label in baseline_sets.MODES.items()]}

    def baseline_of(ident):
        item = baseline_sets.find(baseline_sets.load_all(context.root), ident)
        if item is None:
            raise KeyError(ident)
        return item

    @app.get("/api/policy/baselines/{ident}")
    def policy_baseline_get(ident: str, request: Request):
        session_for(request)
        item = baseline_of(ident)
        return {**baseline_sets.summary(item), "policy": item["policy"], "rationale": item.get("rationale", {})}

    @app.post("/api/policy/baselines/{ident}/preview")
    async def policy_baseline_preview(ident: str, request: Request):
        """What applying a baseline would change. Nothing is saved."""
        session_for(request)
        payload = await body(request)
        item = baseline_of(ident)
        planned = baseline_sets.plan(current_policy(), item, payload.get("mode", "fill_missing"))
        validate_policy(planned["policy"])
        return {"baseline": baseline_sets.summary(item), "mode": payload.get("mode", "fill_missing"), "rows": planned["rows"], "counts": planned["counts"],
                "changes": planned["changes"], "willChange": bool(planned["changes"]), "currentVersion": current_policy().get("version", 1)}

    @app.post("/api/policy/baselines/{ident}/apply")
    async def policy_baseline_apply(ident: str, request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        mode = payload.get("mode", "fill_missing")
        item = baseline_of(ident)
        planned = baseline_sets.plan(current_policy(), item, mode)
        if not planned["changes"]:
            raise ValueError("Siyosatda shu baseline bo‘yicha o‘zgartiriladigan maydon yo‘q: yangi versiya yaratilmadi.")
        reason = policy_versions.clean_reason(payload.get("reason")) or baseline_sets.default_reason(item, mode)
        value = validate_policy({key: field for key, field in planned["policy"].items() if key != "version"})
        saved = context.store.save_settings({"policy": value}, actor=session.user["username"], reason=reason, source=baseline_sets.source_of(item, mode))
        return saved["policy"]

    # ---- SET-12: exceptions to findings

    @app.get("/api/exceptions")
    def exceptions_list(request: Request):
        session_for(request)
        now = datetime.now(timezone.utc)
        return {"items": [finding_exceptions.view(item, now) for item in context.store.list_exceptions()], "maxDays": finding_exceptions.MAX_DAYS}

    @app.post("/api/exceptions")
    async def exception_add(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        value = context.store.add_exception(await body(request), actor=session.user["username"])
        return finding_exceptions.view(value, datetime.now(timezone.utc))

    @app.post("/api/exceptions/{ident}/revoke")
    async def exception_revoke(ident: str, request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        value = context.store.revoke_exception(ident, payload.get("reason"), actor=session.user["username"])
        return finding_exceptions.view(value, datetime.now(timezone.utc))

    EDITABLE_SECTIONS = {"riskSettings", "softwareLists"}

    @app.put("/api/policy/sections/{name}")
    async def policy_section_put(name: str, request: Request):
        """Save one policy section that has its own editor (the rest of the policy is kept) as a new policy version."""
        session = session_for(request, roles={"admin"}, write=True)
        if name not in EDITABLE_SECTIONS:
            raise KeyError(name)
        payload = await body(request)
        if "value" not in payload:
            raise ValueError("«value» maydoni kerak.")
        policy = current_policy()
        policy[name] = payload["value"]
        value = validate_policy(policy)
        return context.store.save_settings({"policy": value}, actor=session.user["username"], reason=payload.get("changeReason"), source={"type": "section", "section": name})["policy"]

    @app.get("/api/risk/settings")
    def risk_settings_get(request: Request):
        session_for(request)
        return risk_settings.view(current_policy())

    @app.get("/api/policy/software-lists")
    def software_lists_get(request: Request):
        session_for(request)
        policy = current_policy()
        value = policy.get("softwareLists") or {"mode": "deny_only", "entries": []}
        return {"value": value, "summary": software_lists.describe(value), "policyVersion": policy.get("version", 1), "listLabels": software_lists.LIST_LABELS,
                "modeLabels": software_lists.MODE_LABELS, "platforms": list(software_lists.PLATFORMS)}

    @app.get("/api/compliance")
    def compliance(request: Request):
        session_for(request)
        return public_settings().get("compliance", DEFAULT_COMPLIANCE)

    @app.put("/api/compliance")
    async def compliance_put(request: Request):
        """REP-13/14: save the normative catalogue (documents, clauses, mapping of checks to clauses) as the next immutable numbered version."""
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        reason = payload.pop("changeReason", None)
        value = validate_compliance(payload)
        return context.store.save_settings({"compliance": value}, actor=session.user["username"], reason=reason)["compliance"]

    @app.get("/api/compliance/versions")
    def compliance_versions(request: Request):
        session_for(request)
        return {"items": context.store.list_compliance_versions()}

    @app.get("/api/compliance/versions/{version}")
    def compliance_version(version: int, request: Request):
        session_for(request)
        record = context.store.get_compliance_version(version)
        if record is None:
            raise KeyError("Versiya topilmadi.")
        return record

    @app.get("/api/audits/{ident}/compliance")
    def audit_compliance(ident: str, request: Request, version: int | None = None):
        """The audit's compliance result: as it was judged (default) or recomputed against another stored version of the catalogue (a view, nothing is stored)."""
        session_for(request)
        snapshot = context.snapshot(ident)
        if version is None:
            return {**(snapshot.get("compliance") or {}), "recomputed": False, "used": snapshot.get("complianceUsed")}
        record = context.store.get_compliance_version(version)
        if record is None:
            raise KeyError("Versiya topilmadi.")
        return {**normative.evaluate(snapshot, record["specification"]), "recomputed": True, "used": snapshot.get("complianceUsed"),
                "note": "Bu audit natijasi tanlangan katalog versiyasi bo‘yicha qayta hisoblangan ko‘rinish; saqlangan audit va uning hisoboti o‘zgarmagan."}

    @app.get("/api/compare")
    def compare(request: Request, older: str, newer: str):
        session_for(request)
        return compare_runs(context.snapshot(older), context.snapshot(newer))

    @app.get("/api/catalog")
    def catalog(request: Request):
        session_for(request)
        path = context.root / "docs" / "check-catalog.json"
        return json.loads(path.read_text()) if path.exists() else {"items": []}

    return app
