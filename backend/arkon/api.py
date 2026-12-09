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
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.concurrency import run_in_threadpool

from . import __version__
from .nuclei_adapter import NucleiSession, validate_settings as validate_nuclei_settings
from .analysis import DEFAULT_COMPLIANCE, DEFAULT_POLICY, check_metrics, compare_runs, enrich, validate_compliance, validate_policy
from .configuration_evidence import configuration_snapshot_format
from .engine import AuditEngine
from .imports import parse_import
from .neighbor_correlation import read_neighbor_rows
from .knowledge import KnowledgeStore, verify_license
from .local_networks import local_network_suggestions
from .neighbor_inventory import capture_neighbors
from .reports import render_report
from .security import COOKIE, LocalBoundary, Sessions, attach_cookie
from .storage import Store, utcnow
from .windows_neighbors import NeighborTableError, read_windows_neighbors

REPORT_TYPES = {"management", "technical", "inventory", "compliance", "comparison", "action_plan"}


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


def overlay(run):
    result = copy.deepcopy(run)
    workflow = result.get("findingWorkflow", {})
    for f in result.get("findings", []):
        if f.get("id") in workflow:
            f["workflow"] = workflow[f["id"]]
    return result


class Application:
    def __init__(self, data_dir, root, *, native=False, enforce_license=False):
        self.root = Path(root).resolve()
        self.data_dir = Path(data_dir).resolve()
        self.store = Store(self.data_dir)
        self.sessions = Sessions(idle_seconds=self.store.get_settings().get("sessionMinutes", 30) * 60)
        self.native = native
        self.enforce_license = enforce_license
        self.lock = threading.RLock()
        self.inventory_lock = threading.Lock()
        self.run_context: dict[str, dict] = {}
        self.next_context = None
        self.persistence_error = None
        trust = self.root / "trust"
        update_key = trust / "knowledge-public.pem"
        self.license_key = (trust / "license-public.pem").read_bytes() if (trust / "license-public.pem").exists() else None
        self.knowledge = KnowledgeStore(self.data_dir / "knowledge", public_key=update_key.read_bytes() if update_key.exists() else None)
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
            value = enrich(snapshot, context["settings"])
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
        result = overlay(run)
        if self.persistence_error:
            result["persistenceWarning"] = "Oxirgi checkpoint saqlanmadi. Xotira/disk holatini tekshiring; ko‘rinayotgan natija oxirgi saqlangan nusxa."
        return result

    def license_status(self):
        blob = self.store.get_settings().get("licenseBlob")
        status = {"configured": bool(self.license_key), "enforced": self.enforce_license,
                  "mode": "licensed" if self.enforce_license else "development", "valid": False}
        if not blob:
            return {**status, "message": "Litsenziya o‘rnatilmagan." if self.enforce_license else "Manba/laboratoriya rejimi. Tijorat faollashtirilmagan."}
        try:
            verified = verify_license(base64.b64decode(blob), self.license_key,
                                      organization=self.store.get_settings().get("organization") or None,
                                      device_id=machine_binding())
            return {**status, **verified}
        except (ValueError, TypeError) as exc:
            return {**status, "message": str(exc)}

    def close(self):
        self.engine.shutdown()
        self.store.close()


def create_app(data_dir=None, root=None, *, native=False, enforce_license=False, allow_test_host=False):
    root = Path(root or Path(__file__).resolve().parents[2])
    context = Application(data_dir or default_data_dir(), root, native=native, enforce_license=enforce_license)

    @asynccontextmanager
    async def lifespan(app):
        yield
        await run_in_threadpool(context.close)

    app = FastAPI(title="ARKON Desktop", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan)
    app.state.arkon = context
    app.add_middleware(LocalBoundary, allow_test_host=allow_test_host)

    @app.exception_handler(ValueError)
    async def bad_value(request, exc):
        return JSONResponse({"detail": str(exc), "code": "invalid_input"}, 400)

    @app.exception_handler(KeyError)
    async def not_found(request, exc):
        return JSONResponse({"detail": "So‘ralgan yozuv topilmadi.", "code": "not_found"}, 404)

    @app.exception_handler(RuntimeError)
    async def conflict(request, exc):
        return JSONResponse({"detail": str(exc), "code": "conflict"}, 409)

    @app.exception_handler(Exception)
    async def internal_error(request, exc):
        return JSONResponse({"detail": "Amal yakunlanmadi. Lokal xizmat holati va diskni tekshiring.", "code": "internal_error"}, 500)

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
        except (ValueError, UnicodeError) as exc:
            raise ValueError("JSON so‘rovi noto‘g‘ri.") from exc
        if not isinstance(value, dict):
            raise ValueError("JSON obyekti kerak.")
        return value

    def bootstrap_value(session):
        return {"version": __version__, "mode": "local", "setupRequired": not context.store.has_users(),
                "authenticated": bool(session.user), "user": session.user, "csrf": session.csrf,
                "capabilities": {"native": native, "network": True, "encryptedStorage": True,
                    "windows": os.name == "nt", "winrm": os.name == "nt",
                    "ssh": importlib.util.find_spec("paramiko") is not None,
                    "ldap": importlib.util.find_spec("ldap3") is not None,
                    "snmp": importlib.util.find_spec("pysnmp") is not None, "onvif": True, "restconf": True,
                    "vendorApis": False, "demo": False,
                    "licenseEnforced": enforce_license},
                "sessionMinutes": context.store.get_settings().get("sessionMinutes", 30)}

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
        if "policy" in payload:
            payload["policy"] = validate_policy(payload["policy"])
        if "compliance" in payload:
            payload["compliance"] = validate_compliance(payload["compliance"])
        if "nuclei" in payload:
            payload["nuclei"] = validate_nuclei_settings(payload["nuclei"])
        context.store.save_settings(payload, actor=session.user["username"])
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
                if context.engine.is_busy():
                    raise HTTPException(409, "Bitta audit bajarilmoqda yoki xavfsiz to‘xtatilmoqda. Yakunlanishini kuting.")
                settings = context.store.get_settings()
                for key in ("ports", "timeoutMs", "concurrency", "maxHosts"):
                    payload.setdefault(key, settings.get(key))
                payload.setdefault("exclusions", settings.get("exclude", []))
                ids = payload.get("credentialIds", [])
                if not isinstance(ids, list) or len(ids) > 32:
                    raise ValueError("credentialIds ro‘yxati noto‘g‘ri.")
                for ident in ids:
                    if context.store.vault_get(ident) is None:
                        raise ValueError("Tanlangan audit hisobi mavjud emas.")
                knowledge_status, catalogue = context.knowledge.pin()
                nuclei = nuclei_session(settings, catalogue)
                context.next_context = {"settings": settings, "operator": session.user["username"],
                    "authorization": payload.get("authorization", {}), "knowledge": knowledge_status}
                if nuclei.enabled:
                    context.next_context["nuclei"] = nuclei.state(probe=False)
                try:
                    snapshot = context.engine.start(payload, knowledge_matcher=catalogue.match_inventory if catalogue else None,
                                                lifecycle_lookup=catalogue.lifecycle_for if catalogue else None,
                                                camera_lifecycle_lookup=catalogue.onvif_lifecycle_for if catalogue else None,
                                                windows_knowledge=catalogue, nuclei=nuclei if nuclei.enabled else None)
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

    @app.post("/api/audits/{ident}/control")
    async def control(ident: str, request: Request):
        session = session_for(request, roles={"admin", "auditor"}, write=True)
        payload = await body(request)
        action = payload.get("action")
        if action not in {"pause", "resume", "stop"}:
            raise ValueError("Amal pause, resume yoki stop bo‘lishi kerak.")
        snapshot = context.engine.control(ident, action)
        context.store.log_event(session.user["username"], "audit." + action, ident)
        return context.snapshot(ident)

    @app.get("/api/inventory")
    def inventory(request: Request):
        session_for(request)
        return {"items": context.store.get_inventory()}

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

    @app.get("/api/findings")
    def findings(request: Request):
        session_for(request)
        items = []
        for r in context.store.list_runs():
            for f in overlay(r).get("findings", []):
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

    @app.get("/api/audits/{ident}/report")
    def report(ident: str, request: Request, format: str = "json", type: str = "technical", compareId: str | None = None):
        session = session_for(request)
        if type not in REPORT_TYPES:
            raise ValueError("Hisobot turi noto‘g‘ri.")
        settings = public_settings()
        settings["reportType"] = type
        snapshot = context.snapshot(ident)
        if compareId:
            snapshot["comparison"] = compare_runs(context.snapshot(compareId), snapshot)
            settings["comparison"] = context.snapshot(compareId)
        if type == "comparison" and not compareId:
            raise ValueError("Taqqoslash uchun avvalgi auditni tanlang.")
        blob, mime, filename = render_report(snapshot, format, settings=settings)
        context.store.log_event(session.user["username"], "report.exported", ident,
                               {"format": format, "type": type, "sha256": hashlib.sha256(blob).hexdigest()})
        return Response(blob, media_type=mime, headers={"Content-Disposition": 'attachment; filename="' + filename + '"', "X-Content-SHA256": hashlib.sha256(blob).hexdigest()})

    @app.get("/api/vault")
    def vault(request: Request):
        # Auditors may select existing scoped records, never reveal their secrets.
        session_for(request, roles={"admin", "auditor"})
        return {"items": context.store.vault_list()}

    @app.post("/api/vault")
    async def vault_put(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        return context.store.vault_put(await body(request), actor=session.user["username"])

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
        return {"items": items, "integrity": context.store.verify_log()}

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
        session = session_for(request, roles={"admin"}, write=True)
        payload = await body(request)
        if payload.get("confirmed") is not True:
            raise ValueError("Arxivdan o‘chirishni aniq tasdiqlang.")
        def prune_exclusive():
            with context.lock:
                if context.engine.is_busy():
                    raise HTTPException(409, "Tozalashdan oldin auditni tugating.")
                return context.store.prune_runs(payload.get("days"), actor=session.user["username"])
        return await run_in_threadpool(prune_exclusive)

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
        value = enrich(value, context.store.get_settings())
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
        return context.knowledge.status()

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
        session = session_for(request, roles={"admin"}, write=True)
        _, blob = decode_file(await body(request))
        verified = verify_license(blob, context.license_key, organization=public_settings().get("organization") or None, device_id=machine_binding())
        context.store.save_settings({"licenseBlob": base64.b64encode(blob).decode()}, actor=session.user["username"])
        context.store.log_event(session.user["username"], "license.installed", details={"sha256": verified["sha256"]})
        return context.license_status()

    @app.get("/api/policy")
    def policy(request: Request):
        session_for(request)
        return public_settings().get("policy", DEFAULT_POLICY)

    @app.put("/api/policy")
    async def policy_put(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        value = validate_policy(await body(request))
        return context.store.save_settings({"policy": value}, actor=session.user["username"])["policy"]

    @app.get("/api/compliance")
    def compliance(request: Request):
        session_for(request)
        return public_settings().get("compliance", DEFAULT_COMPLIANCE)

    @app.put("/api/compliance")
    async def compliance_put(request: Request):
        session = session_for(request, roles={"admin"}, write=True)
        value = validate_compliance(await body(request))
        value["version"] = public_settings().get("compliance", DEFAULT_COMPLIANCE).get("version", 1) + 1
        context.store.save_settings({"compliance": value}, actor=session.user["username"])
        return value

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
