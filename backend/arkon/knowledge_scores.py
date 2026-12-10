"""CVSS, CISA KEV and FIRST EPSS data carried by a signed 1.6 knowledge package (VUL-04, VUL-05, VUL-06).

Each dataset is a normalised JSON file named in the signed manifest, so its SHA-256 is signed. They are three
independent datasets: a missing one is *unknown*, never "not listed" or "zero", and a CVE that a loaded dataset
does not mention is "absent" in that dataset's dated version. KEV and EPSS only describe how urgently a CVE
deserves attention; nothing here turns a version-match candidate into a confirmed finding.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import re

from .cvss import validate_metric


STALE_AFTER_DAYS = 30
SCORE_FILES = {"cvss": "cvss.json", "kev": "kev.json", "epss": "epss.json"}
MAX_RECORDS = 600_000
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_MODEL = re.compile(r"v?[0-9]{4}\.[0-9]{2}\.[0-9]{2}")
_RANSOMWARE = ("Known", "Unknown")


def _object(value, keys, label, optional=()):
    if not isinstance(value, dict) or set(value) - set(keys) - set(optional) or set(keys) - set(value):
        raise ValueError(f"{label} maydonlari yaroqsiz.")
    return value


def _text(value, label, limit=256):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or value != value.strip() or not value.isprintable():
        raise ValueError(f"{label} qiymati yaroqsiz.")
    return value


def _cve(value):
    if not isinstance(value, str) or _CVE.fullmatch(value) is None:
        raise ValueError("CVE identifikatori yaroqsiz.")
    return value


def instant(value, label="Sana"):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError(f"{label} UTC siljishi bilan ISO vaqt bo‘lishi kerak.")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{label} ISO vaqt sifatida yaroqsiz.") from exc
    if result.tzinfo is None:
        raise ValueError(f"{label} UTC siljishi bilan berilishi kerak.")
    return result.astimezone(timezone.utc)


def day(value, label="Sana"):
    if not isinstance(value, str) or _DAY.fullmatch(value) is None:
        raise ValueError(f"{label} YYYY-MM-DD shaklida bo‘lishi kerak.")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{label} kalendar bo‘yicha yaroqsiz.") from exc


def _source(value):
    source = _object(value, ("name", "url", "retrievedAt"), "Manba tavsifi")
    _text(source["name"], "Manba nomi", 128)
    url = _text(source["url"], "Manba manzili", 512)
    if not url.startswith("https://") or "@" in url.split("/")[2] or " " in url:
        raise ValueError("Manba manzili foydalanuvchi ma’lumotisiz https manzil bo‘lishi kerak.")
    retrieved = instant(source["retrievedAt"], "Manbaning olingan vaqti")
    if retrieved > datetime.now(timezone.utc) + timedelta(days=1):
        raise ValueError("Manbaning olingan vaqti kelajakda.")
    return {"name": source["name"], "url": url, "retrievedAt": source["retrievedAt"]}


def _records(value, label):
    if not isinstance(value, list) or len(value) > MAX_RECORDS:
        raise ValueError(f"{label} yozuvlari ro‘yxati yaroqsiz yoki juda katta.")
    return value


def _age(moment, now):
    return max(0, (now - moment).days)


class ScoreCatalogue:
    """The datasets of one package; read only after construction."""

    def __init__(self):
        self.cvss: dict[str, list[dict]] = {}
        self.kev: dict[str, dict] = {}
        self.epss: dict[str, tuple[float, float]] = {}
        self.cvss_source = self.kev_meta = self.epss_meta = None

    # -- compilation ------------------------------------------------------------------------------------------
    def add_cvss(self, document):
        document = _object(document, ("schema", "source", "records"), "cvss.json")
        if document["schema"] != "1.0":
            raise ValueError("cvss.json sxemasi qo‘llanmaydi.")
        self.cvss_source = _source(document["source"])
        for row in _records(document["records"], "CVSS"):
            row = _object(row, ("id", "metrics"), "CVSS yozuvi")
            identifier = _cve(row["id"])
            if identifier in self.cvss:
                raise ValueError("CVSS yozuvida CVE takrorlangan.")
            metrics = row["metrics"]
            if not isinstance(metrics, list) or not 1 <= len(metrics) <= 8:
                raise ValueError("CVSS yozuvida 1–8 ta metrika bo‘lishi kerak.")
            checked = [validate_metric(metric) for metric in metrics]
            if len({(item["version"], item["source"], item["type"]) for item in checked}) != len(checked):
                raise ValueError("CVSS metrikasi bir manba va turdan takrorlangan.")
            self.cvss[identifier] = sorted(checked, key=lambda item: (item["version"], item["type"] != "Primary", item["source"]))

    def add_kev(self, document):
        document = _object(document, ("schema", "source", "catalogVersion", "dateReleased", "records"), "kev.json")
        if document["schema"] != "1.0":
            raise ValueError("kev.json sxemasi qo‘llanmaydi.")
        source = _source(document["source"])
        released = instant(document["dateReleased"], "KEV katalogi sanasi")
        if released > datetime.now(timezone.utc) + timedelta(days=1):
            raise ValueError("KEV katalogi sanasi kelajakda.")
        for row in _records(document["records"], "KEV"):
            row = _object(row, ("cveID", "dateAdded", "dueDate", "knownRansomwareCampaignUse"), "KEV yozuvi",
                          optional=("vendorProject", "product", "vulnerabilityName"))
            identifier = _cve(row["cveID"])
            if identifier in self.kev:
                raise ValueError("KEV yozuvida CVE takrorlangan.")
            added, due = day(row["dateAdded"], "KEV dateAdded"), day(row["dueDate"], "KEV dueDate")
            if due < added or added > released.date() + timedelta(days=1):
                raise ValueError("KEV sanalari ketma-ketligi noto‘g‘ri.")
            if row["knownRansomwareCampaignUse"] not in _RANSOMWARE:
                raise ValueError("KEV knownRansomwareCampaignUse Known yoki Unknown bo‘lishi kerak.")
            entry = {"cveID": identifier, "dateAdded": row["dateAdded"], "dueDate": row["dueDate"],
                     "knownRansomwareCampaignUse": row["knownRansomwareCampaignUse"]}
            for optional in ("vendorProject", "product", "vulnerabilityName"):
                if optional in row:
                    entry[optional] = _text(row[optional], "KEV " + optional)
            self.kev[identifier] = entry
        self.kev_meta = {"source": source, "catalogVersion": _text(document["catalogVersion"], "KEV katalog versiyasi", 64),
                         "dateReleased": document["dateReleased"], "released": released}

    def add_epss(self, document):
        document = _object(document, ("schema", "source", "modelVersion", "modelDate", "scores"), "epss.json")
        if document["schema"] != "1.0":
            raise ValueError("epss.json sxemasi qo‘llanmaydi.")
        source = _source(document["source"])
        model_version = _text(document["modelVersion"], "EPSS model versiyasi", 32)
        if _MODEL.fullmatch(model_version) is None:
            raise ValueError("EPSS model versiyasi vYYYY.MM.DD shaklida bo‘lishi kerak.")
        model_date = instant(document["modelDate"], "EPSS model sanasi")
        if model_date > datetime.now(timezone.utc) + timedelta(days=1):
            raise ValueError("EPSS model sanasi kelajakda.")
        for row in _records(document["scores"], "EPSS"):
            if not isinstance(row, list) or len(row) != 3:
                raise ValueError("EPSS yozuvi [CVE, score, percentile] bo‘lishi kerak.")
            identifier, score, percentile = _cve(row[0]), row[1], row[2]
            for number in (score, percentile):
                if type(number) not in (int, float) or isinstance(number, bool) or not 0 <= number <= 1:
                    raise ValueError("EPSS score va percentile 0–1 oralig‘ida bo‘lishi kerak.")
            if identifier in self.epss:
                raise ValueError("EPSS yozuvida CVE takrorlangan.")
            self.epss[identifier] = (float(score), float(percentile))
        self.epss_meta = {"source": source, "modelVersion": model_version, "modelDate": document["modelDate"],
                          "model": model_date}

    @property
    def loaded(self) -> bool:
        return any((self.cvss_source, self.kev_meta, self.epss_meta))

    # -- reading ----------------------------------------------------------------------------------------------
    def summary(self, now: datetime | None = None) -> dict:
        """Dated, counted description of each loaded dataset; ``None`` for a dataset the package does not carry."""
        now = now or datetime.now(timezone.utc)
        result = {"cvss": None, "kev": None, "epss": None}
        if self.cvss_source:
            retrieved = instant(self.cvss_source["retrievedAt"])
            result["cvss"] = {"records": len(self.cvss), "source": self.cvss_source["name"], "url": self.cvss_source["url"],
                              "date": self.cvss_source["retrievedAt"], "ageDays": _age(retrieved, now),
                              "stale": now - retrieved > timedelta(days=STALE_AFTER_DAYS)}
        if self.kev_meta:
            released = self.kev_meta["released"]
            result["kev"] = {"records": len(self.kev), "source": self.kev_meta["source"]["name"], "url": self.kev_meta["source"]["url"],
                             "catalogVersion": self.kev_meta["catalogVersion"], "date": self.kev_meta["dateReleased"],
                             "ageDays": _age(released, now), "stale": now - released > timedelta(days=STALE_AFTER_DAYS)}
        if self.epss_meta:
            model = self.epss_meta["model"]
            result["epss"] = {"records": len(self.epss), "source": self.epss_meta["source"]["name"], "url": self.epss_meta["source"]["url"],
                              "modelVersion": self.epss_meta["modelVersion"], "date": self.epss_meta["modelDate"],
                              "ageDays": _age(model, now), "stale": now - model > timedelta(days=STALE_AFTER_DAYS)}
        return result

    def lookup(self, cve: object, now: datetime | None = None, summary: dict | None = None) -> dict | None:
        """The three datasets' view of one CVE, or None when the package carries no score dataset at all."""
        if not self.loaded:
            return None
        now = now or datetime.now(timezone.utc)
        datasets = summary if summary is not None else self.summary(now)
        key = cve if isinstance(cve, str) else ""
        result = {"cvss": {"state": "unknown"}, "kev": {"state": "unknown"}, "epss": {"state": "unknown"}}
        if datasets["cvss"]:
            metrics = self.cvss.get(key, [])
            by_version = {}
            for metric in metrics:
                by_version.setdefault(metric["version"], metric)
            result["cvss"] = {"state": "scored" if metrics else "absent", "v31": by_version.get("3.1"), "v40": by_version.get("4.0"),
                              "metricCount": len(metrics), "source": datasets["cvss"]["source"], "date": datasets["cvss"]["date"],
                              "stale": datasets["cvss"]["stale"], "ageDays": datasets["cvss"]["ageDays"]}
        if datasets["kev"]:
            record = self.kev.get(key)
            common = {"catalogVersion": datasets["kev"]["catalogVersion"], "date": datasets["kev"]["date"],
                      "source": datasets["kev"]["source"], "stale": datasets["kev"]["stale"], "ageDays": datasets["kev"]["ageDays"]}
            result["kev"] = {"state": "listed", **record, **common} if record else {"state": "not_listed", **common}
        if datasets["epss"]:
            row = self.epss.get(key)
            common = {"modelVersion": datasets["epss"]["modelVersion"], "modelDate": datasets["epss"]["date"],
                      "source": datasets["epss"]["source"], "stale": datasets["epss"]["stale"], "ageDays": datasets["epss"]["ageDays"]}
            result["epss"] = ({"state": "scored", "score": row[0], "percentile": row[1], **common} if row
                              else {"state": "not_scored", **common})
        return result


def compile_scores(files: dict[str, object]) -> ScoreCatalogue | None:
    """Build the catalogue from decoded dataset documents keyed by file name; None when the package has no dataset."""
    catalogue = ScoreCatalogue()
    for name, adder in (("cvss.json", catalogue.add_cvss), ("kev.json", catalogue.add_kev), ("epss.json", catalogue.add_epss)):
        if name in files:
            adder(files[name])
    return catalogue if catalogue.loaded else None

