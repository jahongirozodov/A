"""A fake ``nuclei`` executable for the adapter tests. It is a small Python script in a private directory that is the only
entry of the PATH handed to the adapter; no real Nuclei, template download or network host outside 127.0.0.1 is involved."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys

FAKE = r'''#!{python}
import json, os, sys, time, urllib.request

here = os.path.dirname(os.path.abspath(__file__))
argv = sys.argv[1:]
behaviour = json.load(open(os.path.join(here, "behaviour.json"), encoding="utf-8"))
call = {{"argv": argv, "env": sorted(os.environ), "cwd": os.getcwd(), "proxy": {{k: v for k, v in os.environ.items() if "proxy" in k.lower()}}}}
templates = {{}}
if "-t" in argv:
    folder = argv[argv.index("-t") + 1]
    call["templateDirectory"] = folder
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), "rb") as stream:
            templates[name] = stream.read().decode("utf-8", "replace")
call["templates"] = templates
call["folderMode"] = oct(os.stat(argv[argv.index("-t") + 1]).st_mode & 0o777) if "-t" in argv else None
with open(os.path.join(here, "calls.jsonl"), "a", encoding="utf-8") as log:
    log.write(json.dumps(call) + "\n")

if "-version" in argv:
    if behaviour.get("version_exit"):
        sys.exit(behaviour["version_exit"])
    print("[INF] Nuclei Engine Version: v3.2.1")
    sys.exit(0)

mode = behaviour.get("mode", "ok")
targets = [argv[i + 1] for i, item in enumerate(argv) if item == "-u"]


def match(template_id, matched_at, **extra):
    row = {{"template-id": template_id, "info": {{"name": "Fixture version page", "severity": "info"}}, "type": "http",
            "host": matched_at.rsplit("/", 1)[0] if matched_at.count("/") > 2 else matched_at, "matched-at": matched_at,
            "extracted-results": behaviour.get("extracted", ["Fixture-Server/1.2"]), "timestamp": "2026-01-01T00:00:00Z", "matcher-status": True}}
    row.update(extra)
    print(json.dumps(row), flush=True)


if mode == "ok":
    for target in targets:
        with urllib.request.urlopen(target + "/fixture-version", timeout=5) as reply:
            body = reply.read().decode("utf-8", "replace")
        if "Fixture-Server/1.2" in body:
            match("fixture-version-page", target + "/fixture-version")
elif mode == "static":
    for target in targets:
        match("fixture-version-page", target + "/fixture-version")
elif mode == "foreign_host":
    match("fixture-version-page", "http://192.0.2.77:80/fixture-version")
elif mode == "other_port":
    match("fixture-version-page", "http://127.0.0.1:1/fixture-version")
elif mode == "hostname":
    match("fixture-version-page", "http://localhost:80/fixture-version")
elif mode == "userinfo":
    match("fixture-version-page", "http://user:pw@127.0.0.1:80/fixture-version")
elif mode == "unknown_template":
    for target in targets:
        match("not-in-the-catalogue", target + "/x")
elif mode == "garbage":
    print("this is not json", flush=True)
    print("[1,2,3]", flush=True)
    for target in targets:
        match("fixture-version-page", target + "/fixture-version")
elif mode == "long_line":
    sys.stdout.write("x" * 200000 + "\n")
    sys.stdout.flush()
    for target in targets:
        match("fixture-version-page", target + "/fixture-version")
elif mode == "flood":
    line = json.dumps({{"template-id": "fixture-version-page", "pad": "p" * 4000}})
    while True:
        print(line, flush=True)
elif mode == "hang":
    time.sleep(120)
elif mode == "fail":
    sys.exit(behaviour.get("exit", 3))
'''


def install_fake(directory: Path, **behaviour) -> Path:
    """Create the fake executable and its behaviour file in ``directory``; returns the directory (use it as the PATH)."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / ("nuclei_fake.py" if os.name == "nt" else "nuclei")
    script.write_text(FAKE.format(python=sys.executable), encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    if os.name == "nt":
        (directory / "nuclei.cmd").write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    set_behaviour(directory, **behaviour)
    return directory


def binary_of(directory: Path) -> str:
    """Absolute path of the fake executable installed by ``install_fake`` (the file the operator would configure in Settings)."""
    directory = Path(directory)
    return str(directory / ("nuclei.cmd" if os.name == "nt" else "nuclei"))


def sha256_of(path: str) -> str:
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def pinned(directory: Path) -> dict:
    """The two Settings values (binaryPath, binarySha256) that pin the fake executable."""
    path = binary_of(directory)
    return {"binaryPath": path, "binarySha256": sha256_of(path)}


def set_behaviour(directory: Path, **behaviour):
    (Path(directory) / "behaviour.json").write_text(json.dumps(behaviour), encoding="utf-8")


def calls(directory: Path) -> list[dict]:
    path = Path(directory) / "calls.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
