"""Builds the Splunkbase package of SOC Response Actions for Microsoft Defender and runs Splunk AppInspect on it.

    python produto/soc_response_defender/build.py            # package + AppInspect (cloud tag)
    python produto/soc_response_defender/build.py --sem-inspect

The package goes to produto/soc_response_defender/dist/ (outside Git). It never includes local/,
local.meta, __pycache__, .pyc, hidden files or editor leftovers, and it sets Unix permissions
(644 for files, 755 for folders and for bin/*.py), because AppInspect checks them.
"""
import argparse
import configparser
import io
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
APP_DIR = BASE / "app" / "soc_response_defender"
DIST = BASE / "dist"
AGENT_FILES = [BASE / "agent" / n for n in ("ApprovedResponseAgent.ps1", "Prepare-IdentityAgent.ps1", "README.md")]
SKIP_DIRS = {"local", "__pycache__", ".git", ".vscode", ".idea"}
SKIP_FILES = {"local.meta", ".DS_Store", "Thumbs.db"}


def app_version():
    cp = configparser.RawConfigParser(strict=False)
    cp.read(APP_DIR / "default" / "app.conf", encoding="utf-8")
    v_id, v_launcher = cp.get("id", "version"), cp.get("launcher", "version")
    manifest = json.loads((APP_DIR / "app.manifest").read_text(encoding="utf-8"))
    v_manifest = manifest["info"]["id"]["version"]
    if len({v_id, v_launcher, v_manifest}) != 1:
        sys.exit(f"Different versions: [id] {v_id}, [launcher] {v_launcher}, app.manifest {v_manifest}")
    return v_id


def check_sources():
    for py in (APP_DIR / "bin").glob("*.py"):
        with tempfile.TemporaryDirectory() as tmp:
            py_compile.compile(str(py), cfile=os.path.join(tmp, "x.pyc"), doraise=True)
    for f in APP_DIR.rglob("*"):
        if f.is_file() and f.suffix in {".conf", ".meta", ".xml", ".html", ".js", ".py", ".spec", ".md", ".po", ".css", ".manifest"}:
            data = f.read_bytes()
            if b"\r\n" in data:
                sys.exit(f"CRLF line endings (use LF): {f.relative_to(APP_DIR)}")
            data.decode("utf-8")


    for f in AGENT_FILES:
        data = f.read_bytes()
        if f.suffix == ".ps1" and any(b > 127 for b in data):
            sys.exit(f"Non-ASCII agent script (PowerShell 5.1 reads it as ANSI): {f.name}")
        if b"\r\n" in data:
            sys.exit(f"CRLF line endings (use LF): agent/{f.name}")


def keep(rel):
    parts = rel.parts
    if any(p in SKIP_DIRS or p.startswith(".") for p in parts):
        return False
    return rel.name not in SKIP_FILES and rel.suffix not in {".pyc", ".pyo", ".bak", ".tmp"}


def build():
    version = app_version()
    check_sources()
    DIST.mkdir(exist_ok=True)
    out = DIST / f"soc_response_defender-{version}.tgz"
    with tarfile.open(out, "w:gz", format=tarfile.GNU_FORMAT) as tar:
        for path in sorted(APP_DIR.rglob("*")):
            rel = path.relative_to(APP_DIR)
            if not keep(rel):
                continue
            name = "soc_response_defender/" + rel.as_posix()
            info = tarfile.TarInfo(name)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = int(path.stat().st_mtime)
            if path.is_dir():
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
            else:
                data = path.read_bytes()
                info.size = len(data)
                info.mode = 0o755 if rel.parts[0] == "bin" and rel.suffix == ".py" else 0o644
                tar.addfile(info, io.BytesIO(data))
        # The response agent ships inside the app (agent/), from the single source in ../agent.
        for path in AGENT_FILES:
            data = path.read_bytes()
            info = tarfile.TarInfo("soc_response_defender/agent/" + path.name)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = int(path.stat().st_mtime)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    print(f"Package: {out}")
    return out


def inspect(pkg):
    exe = shutil.which("splunk-appinspect")
    if not exe:
        cand = Path(os.environ.get("APPDATA", "")) / "Python" / f"Python{sys.version_info.major}{sys.version_info.minor}" / "Scripts" / "splunk-appinspect.exe"
        exe = str(cand) if cand.exists() else None
    if not exe:
        sys.exit("splunk-appinspect not found (pip install --user splunk-appinspect)")
    report = DIST / "appinspect.json"
    for tags in (["--included-tags", "cloud"], []):
        cmd = [exe, "inspect", str(pkg), "--mode", "precert", "--data-format", "json", "--output-file", str(report)] + tags
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        data = json.loads(report.read_text(encoding="utf-8"))
        summary = data["summary"]
        label = "cloud" if tags else "all checks"
        print(f"AppInspect ({label}): " + ", ".join(f"{k} {v}" for k, v in summary.items() if v and k != "not_applicable"))
        for r in data["reports"]:
            for g in r["groups"]:
                for c in g["checks"]:
                    if c["result"] in ("failure", "error", "warning", "manual_check"):
                        msg = (c["messages"][0].get("message", "") if c["messages"] else "").replace("\n", " ")
                        print(f"  {c['result'].upper():12} {c['name']}: {msg[:220]}")
        if summary.get("failure") or summary.get("error"):
            return 1
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--sem-inspect", action="store_true", help="only build the package")
    a = ap.parse_args()
    package = build()
    sys.exit(0 if a.sem_inspect else inspect(package))
