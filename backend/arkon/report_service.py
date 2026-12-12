"""REP-01, 16, 17, 20: generating a report and keeping it: the immutable versioned copy, its manifest, the automatic report at the end of an audit.

``ReportService`` is the one place that turns a stored audit into a stored report copy. The API (manual generation, the old download endpoint) and the audit
engine's end-of-audit hook (automatic generation) both call ``generate``; so every report that exists has a copy, a manifest and a log entry.

* A copy is never changed. Generating again makes the next version of the same audit, type and format; the earlier versions stay readable.
* The automatic report never raises into the audit: a failure is written into the audit's report job (what was generated, what failed and why) and into the
  hash-chained log, and the audit page shows it. Nothing is silent.
* Nothing here reaches outside the machine: the report is built from stored data and written to the local encrypted store.
"""
from __future__ import annotations

import hashlib
import threading
from uuid import uuid4

from . import __version__, i18n, normative, report_integrity, report_template
from .audit_comparison import compare, previous_comparable, refusal
from .remediation_plan import build_plan
from .reports import FORMATS, REPORT_TYPES, render_with_info
from .storage import canonical, utcnow

OPTION_KEYS = {"compareId", "sections", "exclude", "confidentiality", "masking", "complianceVersion", "language"}
TERMINAL = {"complete", "stopped", "failed", "interrupted"}
JOB_STATES = {"running": "Bajarilmoqda", "ok": "Tayyor", "partial": "Qisman", "failed": "Bajarilmadi", "disabled": "O‘chirilgan", "skipped": "O‘tkazib yuborildi"}


class SkipReport(Exception):
    """An automatic report that cannot be made for a stated reason which is not an error (for example no earlier audit to compare with)."""


def _identifier(value, label):
    if not isinstance(value, str) or not value or len(value) > 180:
        raise ValueError(f"{label} noto‘g‘ri.")
    return value


def normalise_options(options) -> dict:
    """The options a report may be asked with; anything else is refused, so a typo is never silently ignored."""
    if options is None:
        return {}
    if not isinstance(options, dict):
        raise ValueError("Hisobot sozlamalari JSON obyekt bo‘lishi kerak.")
    unknown = sorted(set(options) - OPTION_KEYS)
    if unknown:
        raise ValueError("Hisobot sozlamasida noma’lum maydon: " + ", ".join(map(str, unknown[:5])) + ".")
    result = {}
    if options.get("compareId") not in (None, ""):
        result["compareId"] = _identifier(options["compareId"], "Taqqoslash auditi")
    for key in ("sections", "exclude"):
        if options.get(key) is not None:
            value = options[key]
            if not isinstance(value, list) or len(value) > 40 or any(not isinstance(item, str) or len(item) > 40 for item in value):
                raise ValueError("Bo‘limlar ro‘yxati matnlardan iborat bo‘lishi kerak.")
            repeated = sorted({item for item in value if value.count(item) > 1})
            if repeated:
                raise ValueError("Bo‘limlar ro‘yxatida takrorlangan nom bor: " + ", ".join(repeated[:5]) + ". Har bir bo‘lim bir marta ko‘rsatiladi.")
            result[key] = list(value)
    if options.get("confidentiality") is not None:
        value = options["confidentiality"]
        if not isinstance(value, dict) or set(value) - {"marking", "notice"}:
            raise ValueError("Maxfiylik maydonlari: marking, notice.")
        checked = report_template.validate({"confidentiality": value})["confidentiality"]  # the same rules as the template
        result["confidentiality"] = checked
    if options.get("masking") is not None:
        value = options["masking"]
        if not isinstance(value, dict) or set(value) - set(report_template.MASK_KEYS) or any(not isinstance(item, bool) for item in value.values()):
            raise ValueError("Niqoblash tanlovi: ip, hostname, username (yoqilgan/o‘chirilgan).")
        result["masking"] = {key: bool(value.get(key, False)) for key in report_template.MASK_KEYS}
    if options.get("complianceVersion") is not None:
        version = options["complianceVersion"]
        if type(version) is not int or not 1 <= version <= 1000000:
            raise ValueError("Normativ katalog versiyasi musbat butun son bo‘lishi kerak.")
        result["complianceVersion"] = version
    if options.get("language") not in (None, ""):  # REP-10: only a language the product has; an unknown code is refused, never turned into Uzbek
        if not isinstance(options["language"], str) or options["language"] not in i18n.LANGUAGES:
            raise ValueError("Hisobot tili «uz» (o‘zbekcha) yoki «ru» (ruscha) bo‘lishi kerak.")
        result["language"] = options["language"]
    return result


class ReportService:
    def __init__(self, application):
        self.app = application
        self.lock = threading.RLock()  # one copy is made at a time, so the version number a report shows is the one it is stored under
        self._pending: set[str] = set()  # audits whose automatic set is being made right now
        self._threads: list[threading.Thread] = []
        self._pending_lock = threading.Lock()

    # -- the inputs of one report ------------------------------------------------------------------------------------------------------
    def settings_for(self, kind, options):
        store = self.app.store
        settings = {key: value for key, value in store.get_settings().items() if key != "licenseBlob"}
        settings["reportType"] = kind
        settings["exceptions"] = store.list_exceptions()
        logo = store.get_report_logo()  # SET-17 / REP-12: name, requisites, logo, marking
        settings["reportLogo"] = logo["png"] if logo else None
        settings["signing"] = {"configured": store.get_report_signing() is not None}
        for key in ("sections", "exclude", "confidentiality", "masking"):
            if key in options:
                settings[key] = options[key]
        if options.get("language"):  # else the template's default language applies (reports._language)
            settings["reportLanguage"] = options["language"]
        return settings

    def inputs(self, ident, kind, options, *, automatic=False):
        """``(snapshot, settings)`` for one report: the audit with its records laid over it, the plan, the comparison and the compliance view the report needs."""
        app, store = self.app, self.app.store
        snapshot = app.snapshot(ident)
        settings = self.settings_for(kind, options)
        register = app.risk_register(snapshot)
        if kind == "risk_register":
            snapshot["riskRegister"] = register
        settings["riskRegister"] = register
        keys = options.get("sections") if options.get("sections") is not None else None
        if kind in {"management", "technical", "action_plan"} or (keys and {"actions", "topRisks"} & set(keys)):
            settings["plan"] = build_plan(snapshot, register)
        if options.get("complianceVersion") is not None:
            record = store.get_compliance_version(options["complianceVersion"])
            if record is None:
                raise ValueError("Normativ katalogning bunday versiyasi yo‘q.")
            settings["complianceResult"] = normative.evaluate(snapshot, record["specification"])
        wants_comparison = kind in {"management", "comparison"} or options.get("compareId")
        if wants_comparison:
            runs = store.list_runs(10000)
            older, note = None, None
            if options.get("compareId"):
                older = app.snapshot(options["compareId"])
            elif kind == "comparison" and not automatic:
                raise ValueError("Taqqoslash uchun avvalgi auditni tanlang.")
            else:
                found = previous_comparable(snapshot, runs)
                older = app.snapshot(found["auditId"]) if found else None
                if older is None:
                    note = "Taqqoslash mumkin bo‘lgan (xuddi shu turdagi va doiradagi, yakunlangan) oldingi audit saqlanmagan."
            if older is not None:
                reason = refusal(older, snapshot)
                if reason and (options.get("compareId") or kind == "comparison"):
                    raise ValueError(reason)
                if reason:
                    older, note = None, reason
            if older is not None:
                settings["comparisonResult"] = compare(older, snapshot, runs)
            else:
                settings["comparisonNote"] = note
                if kind == "comparison" and automatic:
                    raise SkipReport(note)
        return snapshot, settings

    def _versions(self, snapshot, info, settings):
        risk = snapshot.get("risk") if isinstance(snapshot.get("risk"), dict) else {}
        algorithm = risk.get("algorithm") if isinstance(risk.get("algorithm"), dict) else {}
        policy = snapshot.get("policyUsed") if isinstance(snapshot.get("policyUsed"), dict) else {}
        base = snapshot.get("knowledgeBase") if isinstance(snapshot.get("knowledgeBase"), dict) else {}
        template = dict(report_template.effective(settings.get("reportTemplate")))
        template.pop("logo", None)
        return {"application": snapshot.get("applicationVersion") or __version__, "generator": __version__,
                "riskAlgorithm": {"id": algorithm.get("id") or risk.get("version"), "fingerprint": algorithm.get("fingerprint")} if (algorithm or risk.get("version")) else None,
                "policy": {"version": policy.get("version"), "sha256": policy.get("sha256")} if policy else None,
                "knowledgeBase": {"date": base.get("date"), "sequence": base.get("sequence"), "state": base.get("state")} if base else None,
                "normative": info.get("normative"), "template": {"sha256": hashlib.sha256(canonical(template)).hexdigest(), "logoSha256": info.get("logoSha256")}}

    # -- one copy ----------------------------------------------------------------------------------------------------------------------
    def generate(self, ident, kind, fmt, options=None, *, actor, trigger="manual", automatic=False):
        """Make, store and return ``(copy record, file bytes)``. Raises ``ValueError`` with the reason when the report cannot be made or kept."""
        if not isinstance(kind, str) or kind not in REPORT_TYPES:
            raise ValueError("Hisobot turi noto‘g‘ri.")
        fmt = str(fmt).lower()
        if fmt not in FORMATS:
            raise ValueError("Hisobot formati qo‘llanmaydi.")
        options = normalise_options(options)
        store = self.app.store
        with self.lock:
            snapshot, settings = self.inputs(ident, kind, options, automatic=automatic)
            version = store.next_report_version(ident, kind, fmt)
            copy_id = "rep-" + uuid4().hex[:20]
            settings["copy"] = {"id": copy_id, "version": version}
            content, mime, filename, info = render_with_info(snapshot, fmt, settings)
            signing = store.get_report_signing()
            meta = {"id": copy_id, "reportId": copy_id, "auditId": ident, "type": kind, "typeLabel": REPORT_TYPES[kind], "reportType": kind, "format": fmt, "version": version,
                    "generatedAt": info["generatedAt"], "generatedBy": str(actor)[:128], "trigger": trigger,
                    "file": {"name": filename, "mime": mime, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()},
                    "source": {"snapshotSha256": info["snapshotSha256"], "reportDataSha256": info["reportDataSha256"], "maskedDataSha256": info["maskedDataSha256"]},
                    "versions": self._versions(snapshot, info, settings),
                    "confidentiality": {"marking": info["marking"], "notice": info["notice"]}, "masking": info["masking"],
                    "language": info["language"], "untranslated": info["untranslated"],
                    "options": {"sections": info["sections"], "compareId": options.get("compareId") or info.get("baselineId"), "complianceVersion": options.get("complianceVersion"),
                                "exclude": options.get("exclude") or []}}
            meta["manifest"] = report_integrity.build_manifest(copy_meta=meta, content=content, signing_record=signing)
            return store.add_report_copy(meta, content, actor), content

    # -- the automatic report ----------------------------------------------------------------------------------------------------------
    def default_set(self):
        """The report types and formats the organisation's template asks for at the end of an audit (REP-01)."""
        template = report_template.effective(self.app.store.get_settings().get("reportTemplate"))
        auto = template["autoReport"]
        return {"enabled": auto["enabled"], "types": list(auto["types"]), "formats": list(auto["formats"] or template["defaultFormats"])}

    def generate_set(self, ident, *, actor, trigger="auto"):
        """Generate the default set for one audit and record the outcome (the audit's report job). Never raises: every failure is part of the returned job."""
        store = self.app.store
        if trigger != "auto" and self.running(ident):
            raise RuntimeError("Avtomatik hisobotlar hali tayyorlanmoqda. Tugashini kuting.")
        started = utcnow()
        job = {"auditId": ident, "trigger": trigger, "startedAt": started, "finishedAt": None, "state": "failed", "items": [], "note": None}
        try:
            plan = self.default_set()
            if not plan["enabled"]:
                job.update(state="disabled", note="Avtomatik hisobot shablon sozlamasida o‘chirilgan.", finishedAt=utcnow())
                return store.set_report_job(ident, job)
            for kind in plan["types"]:
                for fmt in plan["formats"]:
                    entry = {"type": kind, "format": fmt}
                    try:
                        meta, _ = self.generate(ident, kind, fmt, {}, actor=actor, trigger=trigger, automatic=True)
                        entry.update(state="ok", copyId=meta["id"], version=meta["version"], sha256=meta["file"]["sha256"])
                    except SkipReport as skip:
                        entry.update(state="skipped", error=str(skip)[:300])
                    except (ValueError, RuntimeError, OSError, ImportError, KeyError) as exc:
                        entry.update(state="failed", error=(str(exc) if not isinstance(exc, KeyError) else "Audit topilmadi.")[:300])
                    job["items"].append(entry)
            states = {item["state"] for item in job["items"]}
            if not job["items"]:
                # Nothing was asked for (the template names no type or format): that is not a failure, and it is said, not left blank.
                job.update(state="skipped", note="Shablonda avtomatik tayyorlanadigan hisobot turi yoki formati tanlanmagan: hech narsa tayyorlanmadi.")
            elif states == {"skipped"}:
                job.update(state="skipped", note="Barcha hisobotlar sababi bilan o‘tkazib yuborildi (qarang: qatorlar); xato yuz bermadi.")
            else:
                job["state"] = "ok" if states <= {"ok", "skipped"} and "ok" in states else "failed" if "ok" not in states else "partial"
            if job["state"] == "ok" and "skipped" in states:
                job["note"] = "Ba’zi hisobotlar sababi bilan o‘tkazib yuborildi (qarang: qatorlar)."
        except Exception as exc:  # the audit must finish whatever happens here; the failure is recorded, not swallowed
            job.update(state="failed", note="Avtomatik hisobot bajarilmadi: " + type(exc).__name__)
        job["finishedAt"] = utcnow()
        try:
            store.set_report_job(ident, job)
            failures = [item for item in job["items"] if item["state"] == "failed"]
            store.log_event(actor, "report.auto.completed" if job["state"] in {"ok", "skipped"} else "report.auto.failed", ident,
                            {"state": job["state"], "generated": sum(1 for item in job["items"] if item["state"] == "ok"), "failed": len(failures),
                             "firstError": (failures[0]["error"] if failures else job.get("note") or "")[:200]})
        except Exception:  # the store itself failed: keep the outcome in memory so the API can still show it
            self.app.report_job_fallback[ident] = job
        return job

    def schedule_auto(self, ident, *, actor):
        """REP-01: make the default set for a finished audit in the background, once. The audit is already saved and closed; making reports never delays or fails it."""
        with self._pending_lock:
            if ident in self._pending or self.app.store.get_report_job(ident) is not None or ident in self.app.report_job_fallback:
                return False
            self._pending.add(ident)
            worker = threading.Thread(target=self._auto, args=(ident, actor), name="arkon-auto-report", daemon=True)
            self._threads = [item for item in self._threads if item.is_alive()] + [worker]
        worker.start()
        return True

    def _auto(self, ident, actor):
        try:
            self.generate_set(ident, actor=actor, trigger="auto")
        except Exception as exc:  # generate_set does not raise; this is the last line of defence for the thread itself
            self.app.report_job_fallback[ident] = {"auditId": ident, "state": "failed", "items": [], "note": "Avtomatik hisobot bajarilmadi: " + type(exc).__name__,
                                                  "startedAt": utcnow(), "finishedAt": utcnow(), "trigger": "auto"}
        finally:
            with self._pending_lock:
                self._pending.discard(ident)

    def running(self, ident):
        with self._pending_lock:
            return ident in self._pending

    def wait(self, timeout=120.0):
        """Wait for the automatic sets in progress (shutdown and tests); ``True`` when none is left."""
        import time
        end = time.monotonic() + timeout
        with self._pending_lock:
            threads = list(self._threads)
        for worker in threads:
            worker.join(max(0.0, end - time.monotonic()))
        return not any(worker.is_alive() for worker in threads)

    def job_view(self, ident):
        job = self.app.store.get_report_job(ident) or self.app.report_job_fallback.get(ident)
        if job is None and self.running(ident):
            return {"auditId": ident, "state": "running", "stateLabel": JOB_STATES["running"], "items": [], "trigger": "auto", "note": "Avtomatik hisobotlar tayyorlanmoqda."}
        if job is None:
            return {"auditId": ident, "state": "none", "stateLabel": "Avtomatik hisobot hali bajarilmagan", "items": []}
        return {**job, "stateLabel": JOB_STATES.get(job.get("state"), job.get("state"))}
