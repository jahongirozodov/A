"""Build the reviewed Nuclei template catalogue of a signed package from local template files (VUL-08).

The issuer keeps a directory of template files and a ``reviews.json`` in which a named person approved each file:

    {"source": {"name": "...", "url": "https://...", "retrievedAt": "2026-01-01T00:00:00Z"},
     "reviews": [{"file": "name.yaml", "reviewer": "Name Surname", "reviewedAt": "2026-01-01", "allowedTags": ["tech"]}]}

Only reviewed files are used; the rest of the directory is ignored and counted. Every reviewed file must pass the same
read-only gate the application applies (``nuclei_templates.inspect_template``) and the whole catalogue must compile
with the application's own ``compile_catalogue`` before anything is written. Nothing is downloaded: the issuer obtains
templates themselves, reads them, and is responsible for the licence of each (the ProjectDiscovery community templates
are MIT-licensed; third-party templates carry their own terms).
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

_ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(_ROOT / "backend")]
from arkon.knowledge import decode_knowledge_json  # noqa: E402
from arkon.nuclei_templates import CATALOGUE_FILE, MAX_TEMPLATES, TemplateRejected, compile_catalogue, inspect_template  # noqa: E402
from arkon.simple_yaml import MAX_BYTES  # noqa: E402
from arkon.storage import canonical  # noqa: E402


def _read_template(directory: Path, name: str) -> bytes:
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or name.startswith(".") or not name.endswith(".yaml"):
        raise ValueError(f"Shablon fayli nomi yaroqsiz: {name!r}.")
    path = directory / name
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError(f"Shablon fayli topilmadi, symlink yoki juda katta: {name}.")
    return path.read_bytes()


def build_catalogue(templates_dir, reviews_path) -> tuple[dict[str, bytes], dict]:
    """Return ({published path: bytes}, report). The files are exactly what goes into the package."""
    directory = Path(templates_dir).expanduser()
    reviews_file = Path(reviews_path).expanduser()
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Shablonlar katalogi topilmadi yoki symlink.")
    if reviews_file.is_symlink() or not reviews_file.is_file() or reviews_file.stat().st_size > 1024 * 1024:
        raise ValueError("Ko‘rib chiqish fayli topilmadi, symlink yoki juda katta.")
    document = decode_knowledge_json(reviews_file.read_bytes())
    if not isinstance(document, dict) or set(document) != {"source", "reviews"} or not isinstance(document["reviews"], list):
        raise ValueError("Ko‘rib chiqish fayli {source, reviews} shaklida bo‘lishi kerak.")
    if not 1 <= len(document["reviews"]) <= MAX_TEMPLATES:
        raise ValueError(f"Ko‘rib chiqilgan shablonlar soni 1–{MAX_TEMPLATES} bo‘lishi kerak.")
    files, rows, seen_files = {}, [], set()
    for review in document["reviews"]:
        if not isinstance(review, dict) or set(review) != {"file", "reviewer", "reviewedAt", "allowedTags"}:
            raise ValueError("Ko‘rib chiqish yozuvi file, reviewer, reviewedAt va allowedTags maydonlaridan iborat bo‘lishi kerak.")
        if review["file"] in seen_files:
            raise ValueError(f"Shablon ikki marta ko‘rib chiqilgan: {review['file']}.")
        seen_files.add(review["file"])
        body = _read_template(directory, review["file"])
        try:
            inspected = inspect_template(body)
        except TemplateRejected as exc:
            raise ValueError(f"{review['file']}: {exc}") from exc
        published = f"templates/{inspected['id']}.yaml"
        if published in files:
            raise ValueError(f"Shablon identifikatori takrorlangan: {inspected['id']}.")
        files[published] = body
        rows.append({"id": inspected["id"], "file": published, "sha256": hashlib.sha256(body).hexdigest(), "reviewer": review["reviewer"],
                     "reviewedAt": review["reviewedAt"], "allowedTags": review["allowedTags"]})
    rows.sort(key=lambda row: row["id"])
    catalogue_document = {"schema": "1.0", "source": document["source"], "templates": rows}
    try:
        compile_catalogue(catalogue_document, files, {name: hashlib.sha256(body).hexdigest() for name, body in files.items()})
    except (TemplateRejected, ValueError) as exc:
        raise ValueError(f"Katalog tekshiruvdan o‘tmadi: {exc}") from exc
    files[CATALOGUE_FILE] = canonical(catalogue_document)
    unreviewed = sorted(item.name for item in directory.iterdir() if item.is_file() and item.name.endswith(".yaml") and item.name not in seen_files)
    return files, {"templates": len(rows), "unreviewedIgnored": len(unreviewed), "unreviewedExamples": unreviewed[:20],
                   "ids": [row["id"] for row in rows]}
