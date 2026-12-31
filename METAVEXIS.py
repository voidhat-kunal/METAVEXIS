#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
METAVEXIS - Advanced Modular Digital Forensics & Metadata Extraction Platform
=============================================================================
Single-file desktop application (PySide6).  All GUI, extraction engines,
sanitisation, reporting, settings and database logic live in this one file.

    python METAVEXIS.py

Analysis is 100% local.  Evidence files are opened read-only and are never
executed, modified or uploaded.  See README.md for details.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import html as htmlmod
import importlib
import io
import json
import logging
import math
import mimetypes
import os
import re
import shutil
import sqlite3
import stat as statmod
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import uuid
import zipfile
from collections import Counter, OrderedDict
from logging.handlers import RotatingFileHandler
from math import gcd
from pathlib import Path
from string import Template
from xml.etree import ElementTree as ET

APP_NAME = "METAVEXIS"
APP_FULL = "METAVEXIS - Digital Forensics & Metadata Platform"
APP_VERSION = "1.1.1"
APP_ID = "metavexis.forensics.app"


# --------------------------------------------------------------------------
# Optional dependency detection (everything except PySide6 is optional)
# --------------------------------------------------------------------------
def _try_import(name):
    try:
        return importlib.import_module(name)
    except Exception:
        return None


PIL_Image = _try_import("PIL.Image")
PIL_ExifTags = _try_import("PIL.ExifTags")
PIL_Iptc = _try_import("PIL.IptcImagePlugin")
PIL_ImageCms = _try_import("PIL.ImageCms")
pillow_heif = _try_import("pillow_heif")
exifread = _try_import("exifread")
piexif = _try_import("piexif")
pypdf = _try_import("pypdf")
docx = _try_import("docx")
openpyxl = _try_import("openpyxl")
olefile = _try_import("olefile")
reportlab = _try_import("reportlab")
mutagen = _try_import("mutagen")
pymediainfo = _try_import("pymediainfo")
matplotlib = _try_import("matplotlib")
av = _try_import("av")                      # PyAV - stream analysis
os.environ.setdefault("OPENCV_LOG_LEVEL", "SILENT")
os.environ.setdefault("OPENCV_FFMPEG_LOGLEVEL", "-8")
cv2 = _try_import("cv2")                    # OpenCV - frame processing
if cv2 is not None:                         # opencv-python can hijack Qt plugin paths on Linux
    os.environ.pop("QT_QPA_PLATFORM_PLUGIN_PATH", None)
imageio_ffmpeg = _try_import("imageio_ffmpeg")  # FFmpeg binary fallback

if pillow_heif is not None and PIL_Image is not None:
    try:
        pillow_heif.register_heif_opener()
    except Exception:
        pass


def _ver(mod):
    return getattr(mod, "__version__", None) or getattr(mod, "VERSION", None) or "installed"


# --------------------------------------------------------------------------
# Paths, resources, logging
# --------------------------------------------------------------------------
def resource_path(rel: str) -> Path:
    """Resolve bundled resources for both source runs and PyInstaller builds."""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return Path(base) / rel
    return Path(__file__).resolve().parent / rel


def exe_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def app_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", str(Path.home())))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share")))
    d = base / APP_NAME
    d.mkdir(parents=True, exist_ok=True)
    return d


LOG = logging.getLogger("metavexis")


def setup_logging(enabled=True, level="INFO"):
    LOG.handlers.clear()
    LOG.setLevel(getattr(logging, level, logging.INFO))
    if enabled:
        try:
            h = RotatingFileHandler(app_dir() / "metavexis.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
            LOG.addHandler(h)
        except Exception:
            pass
    else:
        LOG.addHandler(logging.NullHandler())


class Cancelled(Exception):
    """Raised inside workers when the user cancels an operation."""


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
DEFAULTS = {
    "theme": "Forest Dark", "accent": "#a6ff3c",
    "export_dir": str(Path.home() / "METAVEXIS_Output"),
    "report_org": "", "report_investigator": "", "report_charts": True, "report_mask_gps": False,
    "exiftool": "", "ffmpeg": "", "ffprobe": "", "mediainfo": "",
    "hash_md5": True, "hash_sha1": True, "hash_sha256": True, "hash_sha512": False,
    "chunk_mb": 4, "max_hash_mb": 4096, "keyframe_limit": 24, "folder_hash_all": True,
    "folder_meta_scan_limit": 3000, "hash_blake2b": False, "tools_prompt_declined": False, "auto_install_python": True,
    "store_paths": True, "logging": True, "log_level": "INFO",
}


class Config:
    def __init__(self):
        self.path = app_dir() / "settings.json"
        self.data = dict(DEFAULTS)
        try:
            if self.path.exists():
                self.data.update(json.loads(self.path.read_text(encoding="utf-8")))
        except Exception:
            pass

    def get(self, k, default=None):
        return self.data.get(k, DEFAULTS.get(k, default))

    def set(self, k, v):
        self.data[k] = v

    def save(self):
        try:
            self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        except Exception as e:
            LOG.error("Could not save settings: %s", e)

    def hashes(self):
        algos = [a for a in ("md5", "sha1", "sha256", "sha512") if self.get("hash_" + a)]
        return algos or ["sha256"]


CFG = Config()
setup_logging(CFG.get("logging"), CFG.get("log_level"))


# --------------------------------------------------------------------------
# External tools
# --------------------------------------------------------------------------
_TOOL_CACHE = {}


def _tool_dirs(name):
    """Extra locations where freshly installed tools usually land (winget, portable copies...)."""
    dirs = [exe_dir() / "tools", exe_dir(), app_dir() / "tools"]
    if os.name == "nt":
        la = os.environ.get("LOCALAPPDATA", "")
        pf = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
        if la:
            dirs.append(Path(la) / "Microsoft" / "WinGet" / "Links")
            pk = Path(la) / "Microsoft" / "WinGet" / "Packages"
            if pk.exists():
                try:
                    for d in pk.iterdir():
                        dirs.append(d)
                        dirs.extend(d.glob("*/bin"))
                        dirs.extend(d.glob("bin"))
                except Exception:
                    pass
        for p in pf:
            dirs += [Path(p) / "MediaInfo", Path(p) / "MediaInfo CLI", Path(p) / "ffmpeg" / "bin", Path(p) / "exiftool"]
        dirs += [Path(r"C:\ffmpeg\bin"), Path(r"C:\ProgramData\chocolatey\bin")]
    return dirs


def find_tool(name: str):
    """Locate an optional external tool: configured path -> PATH (shutil.which) -> known install dirs -> imageio-ffmpeg (ffmpeg only)."""
    cfg = CFG.get(name, "")
    if cfg and Path(cfg).is_file():
        return cfg
    if name in _TOOL_CACHE:
        return _TOOL_CACHE[name]
    found = shutil.which(name)
    if not found:
        exe = name + (".exe" if os.name == "nt" else "")
        alt = {"exiftool": ["exiftool(-k).exe"]}.get(name, [])
        for d in _tool_dirs(name):
            for cand in [exe] + alt:
                p = Path(d) / cand
                try:
                    if p.is_file():
                        found = str(p)
                        break
                except Exception:
                    pass
            if found:
                break
    if not found and name == "ffmpeg" and imageio_ffmpeg is not None:
        try:
            found = imageio_ffmpeg.get_ffmpeg_exe()
        except Exception:
            found = None
    if not found and name == "ffprobe":
        ff = find_tool("ffmpeg")           # a sibling ffprobe may sit next to ffmpeg
        if ff:
            sib = Path(ff).with_name("ffprobe" + (".exe" if os.name == "nt" else ""))
            if sib.is_file():
                found = str(sib)
    _TOOL_CACHE[name] = found
    return found


def clear_tool_cache():
    _TOOL_CACHE.clear()


def run_cmd(args, timeout=120, binary=False):
    """Run an external command safely (no shell, no evidence execution)."""
    kw = {}
    if os.name == "nt":
        kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    p = subprocess.run([str(a) for a in args], capture_output=True, timeout=timeout, **kw)
    out = p.stdout if binary else p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    return p.returncode, out, err


# --------------------------------------------------------------------------
# Generic utilities
# --------------------------------------------------------------------------
def human_size(n):
    try:
        n = float(n)
    except Exception:
        return str(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or u == "TB":
            return f"{int(n)} B" if u == "B" else f"{n:.2f} {u}"
        n /= 1024


def fmt_ts(ts):
    try:
        return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def now_iso():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def safe_str(v, limit=800):
    if v is None:
        return ""
    if isinstance(v, bytes):
        if len(v) > 64:
            return f"<{len(v)} bytes binary>"
        try:
            s = v.decode("utf-8").strip("\x00")
            if s.isprintable():
                return s
        except Exception:
            pass
        return v.hex()
    if isinstance(v, (list, tuple)):
        s = ", ".join(safe_str(x, 120) for x in v[:32])
        return s + (" ..." if len(v) > 32 else "")
    if isinstance(v, dict):
        s = json.dumps(v, default=str)
    elif isinstance(v, float):
        s = f"{v:.6g}"
    else:
        s = str(v)
    s = s.replace("\x00", "").strip()
    return s if len(s) <= limit else s[:limit] + " ..."


def validate_path(p):
    """Validate user supplied path. Returns Path or raises ValueError."""
    if not p:
        raise ValueError("Empty path")
    pp = Path(str(p)).expanduser()
    if not pp.exists():
        raise ValueError(f"Path does not exist: {pp}")
    return pp


def mime_of(path):
    m, _ = mimetypes.guess_type(str(path))
    return m or "application/octet-stream"


def fs_info(path):
    p = Path(path)
    st = p.stat()
    created = getattr(st, "st_birthtime", None) or st.st_ctime
    return OrderedDict([
        ("Filename", p.name), ("File Path", str(p.resolve())), ("Extension", p.suffix.lower()),
        ("MIME Type", mime_of(p)), ("File Size", f"{human_size(st.st_size)} ({st.st_size:,} bytes)"),
        ("Created", fmt_ts(created)), ("Modified", fmt_ts(st.st_mtime)), ("Accessed", fmt_ts(st.st_atime)),
        ("Permissions", statmod.filemode(st.st_mode)),
    ]), st


def parse_dt(s):
    """Parse common metadata datetime formats (EXIF, ISO-8601); returns naive datetime or None."""
    if not s:
        return None
    m = re.match(r"\s*(\d{4})[:\-](\d{2})[:\-](\d{2})(?:[ T](\d{2}):(\d{2}):(\d{2}))?", str(s).replace("\x00", ""))
    if not m:
        return None
    try:
        y, mo, d, h, mi, sec = [int(x) if x else 0 for x in m.groups()]
        return dt.datetime(y, mo, d, h, mi, sec)
    except Exception:
        return None


def new_record(kind, path):
    return {"kind": kind, "path": str(path), "name": Path(path).name, "summary": OrderedDict(),
            "metadata": OrderedDict(), "gps": None, "hashes": {}, "anomalies": [], "warnings": [],
            "missing": [], "completeness": 0.0, "extra": {}, "error": None}


def count_props(rec):
    return sum(len(v) for v in rec.get("metadata", {}).values())


# --------------------------------------------------------------------------
# Hash analysis (chunk based)
# --------------------------------------------------------------------------
class HashAnalyzer:
    @staticmethod
    def compute(path, algos=None, cancel=None, progress=None):
        algos = algos or CFG.hashes()
        chunk = max(1, int(CFG.get("chunk_mb"))) * 1024 * 1024
        size = os.path.getsize(path)
        limit = int(CFG.get("max_hash_mb")) * 1024 * 1024
        if size > limit:
            return {a: f"skipped (file larger than {CFG.get('max_hash_mb')} MB limit)" for a in algos}
        hs = {}
        for a in algos:
            try:
                hs[a] = hashlib.new(a, usedforsecurity=False)
            except TypeError:
                hs[a] = hashlib.new(a)
        done = 0
        with open(path, "rb") as f:
            while True:
                if cancel and cancel():
                    raise Cancelled()
                b = f.read(chunk)
                if not b:
                    break
                for h in hs.values():
                    h.update(b)
                done += len(b)
                if progress and size:
                    progress(done / size)
        return {a: h.hexdigest() for a, h in hs.items()}

    @staticmethod
    def entropy(data: bytes) -> float:
        if not data:
            return 0.0
        c = Counter(data)
        n = len(data)
        return -sum((v / n) * math.log2(v / n) for v in c.values())

    @classmethod
    def entropy_profile(cls, path, blocks=128, block_size=65536):
        size = os.path.getsize(path)
        out = []
        if size == 0:
            return out
        with open(path, "rb") as f:
            for i in range(blocks):
                off = (size * i) // blocks
                f.seek(off)
                d = f.read(min(block_size, max(1, size // blocks)))
                if d:
                    out.append((off, cls.entropy(d)))
        return out


# --------------------------------------------------------------------------
# Dependency manager (detection + background installation; Qt-free)
# --------------------------------------------------------------------------
class DependencyManager:
    """Detects optional Python packages and external executables and installs what is missing.
    Python packages are installed with `sys.executable -m pip install <pkg>`.
    External executables (FFmpeg/FFprobe/MediaInfo/ExifTool) are NOT pip packages: they are located with
    shutil.which() / configured paths / known install folders and, with the user's permission, installed
    through winget (Windows) or downloaded into the application's own 'tools' folder."""

    # (pip name, import name, module-level variable that caches the module or None)
    PY_PACKAGES = [("Pillow", "PIL.Image", "PIL_Image"), ("ExifRead", "exifread", "exifread"), ("piexif", "piexif", "piexif"),
                   ("pypdf", "pypdf", "pypdf"), ("python-docx", "docx", "docx"), ("openpyxl", "openpyxl", "openpyxl"),
                   ("olefile", "olefile", "olefile"), ("reportlab", "reportlab", "reportlab"), ("matplotlib", "matplotlib", "matplotlib"),
                   ("pillow-heif", "pillow_heif", "pillow_heif"), ("pymediainfo", "pymediainfo", "pymediainfo"), ("av", "av", "av"),
                   ("opencv-python", "cv2", "cv2"), ("imageio-ffmpeg", "imageio_ffmpeg", "imageio_ffmpeg"), ("mutagen", "mutagen", "mutagen")]
    TOOLS = ("ffmpeg", "ffprobe", "mediainfo", "exiftool")
    WINGET_IDS = {"ffmpeg": "Gyan.FFmpeg", "ffprobe": "Gyan.FFmpeg", "mediainfo": "MediaArea.MediaInfo.CLI", "exiftool": "OliverBetz.ExifTool"}
    FFMPEG_ZIP = "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip"
    LINUX_HINT = {"ffmpeg": "sudo apt install ffmpeg", "ffprobe": "sudo apt install ffmpeg", "mediainfo": "sudo apt install mediainfo",
                  "exiftool": "sudo apt install libimage-exiftool-perl"}

    @staticmethod
    def frozen():
        return bool(getattr(sys, "frozen", False))

    # ---------------------------------------------------------------- detect
    @classmethod
    def missing_python(cls):
        return [pkg for pkg, imp, _ in cls.PY_PACKAGES if _try_import(imp) is None]

    @staticmethod
    def mediainfo_library_ok():
        try:
            return bool(pymediainfo is not None and pymediainfo.MediaInfo.can_parse())
        except Exception:
            return False

    @classmethod
    def tool_status(cls):
        """name -> (path or None, note).  MediaInfo counts as available through pymediainfo's bundled library."""
        out = {}
        for t in cls.TOOLS:
            p = find_tool(t)
            note = ""
            if p and t == "ffmpeg" and imageio_ffmpeg is not None:
                try:
                    if p == imageio_ffmpeg.get_ffmpeg_exe():
                        note = "imageio-ffmpeg fallback"
                except Exception:
                    pass
            if not p and t == "mediainfo" and cls.mediainfo_library_ok():
                p, note = "pymediainfo (bundled library)", "library"
            out[t] = (p, note)
        return out

    @classmethod
    def missing_tools(cls):
        return [t for t, (p, _) in cls.tool_status().items() if not p]

    @classmethod
    def scan(cls):
        return {"python": cls.missing_python(), "tools": cls.missing_tools(), "frozen": cls.frozen()}

    @staticmethod
    def _register_user_site():
        """A first `pip --user` install creates the user site-packages folder, which is not on sys.path yet."""
        try:
            import site
            us = site.getusersitepackages()
            if us and os.path.isdir(us) and us not in sys.path:
                site.addsitedir(us)
        except Exception as e:
            LOG.debug("user site registration failed: %s", e)

    @classmethod
    def reload_modules(cls):
        """Re-import modules after installation so the running app can use them immediately."""
        cls._register_user_site()
        importlib.invalidate_caches()
        g = globals()
        for pkg, imp, var in cls.PY_PACKAGES:
            if var and g.get(var) is None:
                g[var] = _try_import(imp)
        if g.get("PIL_Image") is not None:
            for var, imp in (("PIL_ExifTags", "PIL.ExifTags"), ("PIL_Iptc", "PIL.IptcImagePlugin"), ("PIL_ImageCms", "PIL.ImageCms")):
                if g.get(var) is None:
                    g[var] = _try_import(imp)
        if g.get("pillow_heif") is not None and g.get("PIL_Image") is not None:
            try:
                g["pillow_heif"].register_heif_opener()
            except Exception:
                pass
        clear_tool_cache()

    # --------------------------------------------------------------- install
    @classmethod
    def _stream_cmd(cls, cmd, log, cancel, timeout=900):
        kw = {"creationflags": 0x08000000} if os.name == "nt" else {}
        p = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", **kw)
        t0 = time.time()
        tail = []
        try:
            for line in p.stdout:
                line = line.rstrip()
                if line:
                    tail.append(line)
                    tail = tail[-40:]
                    log(line[:200])
                if cancel and cancel():
                    p.terminate()
                    raise Cancelled()
                if time.time() - t0 > timeout:
                    p.terminate()
                    raise TimeoutError("installation timed out")
            p.wait()
        finally:
            if p.poll() is None:
                p.kill()
        return p.returncode, "\n".join(tail)

    @classmethod
    def install_python(cls, packages, progress=None, cancel=None):
        """Install missing pip packages one by one.  progress(pct, message).  Returns summary dict."""
        rep = progress or (lambda p, m: None)
        res = {"installed": [], "failed": [], "skipped": [], "restart": False}
        if cls.frozen():
            LOG.info("Bundled build: pip installation skipped (packages must be included at build time).")
            res["skipped"] = list(packages)
            rep(100, "Bundled executable: Python packages cannot be installed at runtime - optional features stay disabled.")
            return res
        n = max(1, len(packages))
        for i, pkg in enumerate(packages):
            if cancel and cancel():
                raise Cancelled()
            imp = dict((p, m) for p, m, _ in cls.PY_PACKAGES).get(pkg, pkg)
            if _try_import(imp) is not None:          # never reinstall what already works
                res["skipped"].append(pkg)
                continue
            rep(int(100 * i / n), f"Installing {pkg} ({i + 1}/{len(packages)}) ...")
            cmd = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-input"]
            if sys.prefix == getattr(sys, "base_prefix", sys.prefix):
                cmd.append("--user")                 # outside a venv: user site, no admin rights
            cmd.append(pkg)
            try:
                rc, tail = cls._stream_cmd(cmd, lambda l: rep(int(100 * i / n), l), cancel)
            except Cancelled:
                raise
            except Exception as e:
                rc, tail = -1, str(e)
            cls._register_user_site()
            importlib.invalidate_caches()
            if rc == 0 and _try_import(imp) is not None:
                res["installed"].append(pkg)
                LOG.info("Installed Python package %s", pkg)
                rep(int(100 * (i + 1) / n), f"{pkg}: installed and verified")
                if pkg in ("matplotlib",):
                    res["restart"] = True
            else:
                low = tail.lower()
                if "externally-managed" in low or "pep 668" in low:
                    why = "this Python is externally managed (PEP 668) - run METAVEXIS inside a virtual environment"
                elif any(k in low for k in ("no matching distribution", "name or service not known", "connection", "getaddrinfo", "timed out", "temporary failure")):
                    why = "no internet connection or the package index is unreachable"
                elif "permission" in low:
                    why = "permission denied (try a virtual environment)"
                else:
                    why = (tail.splitlines()[-1] if tail else f"pip exit code {rc}")
                res["failed"].append((pkg, why))
                LOG.warning("Installation of %s failed: %s", pkg, why)
                rep(int(100 * (i + 1) / n), f"{pkg}: FAILED - {why}")
        cls.reload_modules()
        rep(100, "Python package check finished")
        return res

    @staticmethod
    def verify_tool(name):
        p = find_tool(name)
        if not p:
            return False
        try:
            arg = {"exiftool": "-ver", "mediainfo": "--Version"}.get(name, "-version")
            rc, out, err = run_cmd([p, arg], timeout=20)
            return rc == 0 or bool(out or err)
        except Exception:
            return False

    @classmethod
    def _download_ffmpeg(cls, log, cancel):
        import urllib.request
        tools = app_dir() / "tools"
        tools.mkdir(parents=True, exist_ok=True)
        zpath = tools / "ffmpeg_download.zip"
        log(f"Downloading FFmpeg build from {cls.FFMPEG_ZIP} ...")
        with urllib.request.urlopen(cls.FFMPEG_ZIP, timeout=60) as r, open(zpath, "wb") as f:
            total = int(r.headers.get("Content-Length", 0) or 0)
            done = 0
            while True:
                if cancel and cancel():
                    raise Cancelled()
                b = r.read(1 << 20)
                if not b:
                    break
                f.write(b)
                done += len(b)
                if total:
                    log(f"Downloaded {done / 1048576:.0f} / {total / 1048576:.0f} MB")
        with zipfile.ZipFile(zpath) as z:
            for m in z.namelist():
                base = m.replace("\\", "/").split("/")[-1].lower()
                if "/bin/" in m.replace("\\", "/") and base in ("ffmpeg.exe", "ffprobe.exe"):
                    (tools / base).write_bytes(z.read(m))
                    log(f"Extracted {base}")
        zpath.unlink(missing_ok=True)

    @classmethod
    def install_tools(cls, names, progress=None, cancel=None):
        """Install missing external executables (only call after the user granted permission)."""
        rep = progress or (lambda p, m: None)
        res = {"installed": [], "failed": [], "manual": []}
        names = list(dict.fromkeys(names))
        for i, name in enumerate(names):
            if cancel and cancel():
                raise Cancelled()
            if find_tool(name) or (name == "mediainfo" and cls.mediainfo_library_ok()):
                continue
            rep(int(100 * i / max(1, len(names))), f"Installing {name} ...")
            ok = False
            try:
                if os.name == "nt":
                    wg = shutil.which("winget")
                    if wg:
                        rc, tail = cls._stream_cmd([wg, "install", "--id", cls.WINGET_IDS[name], "-e", "--accept-package-agreements",
                                                    "--accept-source-agreements", "--silent"], lambda l: rep(-1, l), cancel)
                        clear_tool_cache()
                        ok = bool(find_tool(name))
                        if not ok and rc != 0:
                            LOG.warning("winget failed for %s: %s", name, tail)
                    if not ok and name in ("ffmpeg", "ffprobe"):
                        cls._download_ffmpeg(lambda m: rep(-1, m), cancel)
                        clear_tool_cache()
                        ok = bool(find_tool(name))
                    if not ok and not wg:
                        res["manual"].append((name, "winget is not available - download from the tool's website and set its path in Settings"))
                elif sys.platform == "darwin" and shutil.which("brew"):
                    pk = {"ffprobe": "ffmpeg"}.get(name, name)
                    cls._stream_cmd(["brew", "install", pk], lambda l: rep(-1, l), cancel)
                    clear_tool_cache()
                    ok = bool(find_tool(name))
                else:
                    res["manual"].append((name, cls.LINUX_HINT.get(name, "install it with your package manager")))
                    continue
            except Cancelled:
                raise
            except Exception as e:
                LOG.warning("Tool installation failed for %s: %s", name, e)
                res["failed"].append((name, str(e)))
                continue
            clear_tool_cache()
            if ok and cls.verify_tool(name):
                res["installed"].append(name)
                LOG.info("Installed tool %s -> %s", name, find_tool(name))
                rep(int(100 * (i + 1) / len(names)), f"{name}: installed and verified")
            else:
                res["failed"].append((name, "installation did not produce a working executable"))
                rep(int(100 * (i + 1) / len(names)), f"{name}: could not be installed automatically")
        rep(100, "Tool setup finished")
        return res


# --------------------------------------------------------------------------
# Database (local history, SQLite)
# --------------------------------------------------------------------------
class Database:
    def __init__(self):
        self.path = app_dir() / "history.db"
        with self._c() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS sessions(
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, module TEXT, target TEXT,
                items INTEGER, props INTEGER, report_id TEXT)""")

    def _c(self):
        return sqlite3.connect(str(self.path))

    def add_session(self, module, target, items, props, report_id=""):
        if not CFG.get("store_paths"):
            target = "(hidden by privacy setting)"
        try:
            with self._c() as c:
                c.execute("INSERT INTO sessions(ts,module,target,items,props,report_id) VALUES(?,?,?,?,?,?)",
                          (now_iso(), module, str(target)[:500], int(items), int(props), report_id))
        except Exception as e:
            LOG.error("DB write failed: %s", e)

    def query(self, sql, args=()):
        try:
            with self._c() as c:
                return c.execute(sql, args).fetchall()
        except Exception as e:
            LOG.error("DB read failed: %s", e)
            return []

    def stats(self):
        q = lambda s: (self.query(s) or [(0,)])[0][0] or 0
        return {
            "sessions": q("SELECT COUNT(*) FROM sessions"),
            "images": q("SELECT SUM(items) FROM sessions WHERE module='image'"),
            "videos": q("SELECT SUM(items) FROM sessions WHERE module='video'"),
            "files": q("SELECT SUM(items) FROM sessions WHERE module='file'"),
            "folders": q("SELECT COUNT(*) FROM sessions WHERE module='folder'"),
            "props": q("SELECT SUM(props) FROM sessions"),
            "sanitized": q("SELECT SUM(items) FROM sessions WHERE module='sanitize'"),
        }

    def clear(self):
        try:
            with self._c() as c:
                c.execute("DELETE FROM sessions")
        except Exception as e:
            LOG.error("DB clear failed: %s", e)


DB = Database()


# --------------------------------------------------------------------------
# Binary format helpers (shared by analysers and sanitiser)
# --------------------------------------------------------------------------
def jpeg_segments(data: bytes):
    """Yield (marker, offset, total_len, payload_head) for JPEG segments up to SOS."""
    out = []
    if data[:2] != b"\xff\xd8":
        return out
    i = 2
    n = len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            break
        m = data[i + 1]
        if m == 0xFF:
            i += 1
            continue
        if m == 0xDA or m == 0xD9:
            out.append((m, i, n - i, b""))
            break
        if m == 0x01 or 0xD0 <= m <= 0xD8:
            i += 2
            continue
        ln = struct.unpack(">H", data[i + 2:i + 4])[0]
        out.append((m, i, 2 + ln, data[i + 4:i + 4 + 40]))
        i += 2 + ln
    return out


def png_chunks(data: bytes):
    out = []
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return out
    i = 8
    while i + 12 <= len(data):
        ln = struct.unpack(">I", data[i:i + 4])[0]
        typ = data[i + 4:i + 8]
        out.append((typ.decode("latin-1"), i, ln, data[i + 8:i + 8 + ln]))
        i += 12 + ln
        if typ == b"IEND":
            break
    return out


def riff_chunks(data: bytes):
    out = []
    if data[:4] != b"RIFF":
        return out
    i = 12
    while i + 8 <= len(data):
        fc = data[i:i + 4].decode("latin-1")
        ln = struct.unpack("<I", data[i + 4:i + 8])[0]
        out.append((fc, i, ln, data[i + 8:i + 8 + min(ln, 4096)]))
        i += 8 + ln + (ln & 1)
    return out


# --------------------------------------------------------------------------
# Image analysis
# --------------------------------------------------------------------------
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".bmp", ".gif", ".heic", ".heif",
              ".cr2", ".cr3", ".nef", ".arw", ".dng", ".orf", ".rw2", ".raf", ".pef", ".srw"}
RAW_EXTS = {".cr2", ".cr3", ".nef", ".arw", ".dng", ".orf", ".rw2", ".raf", ".pef", ".srw"}
EDIT_SOFTWARE = ("photoshop", "lightroom", "gimp", "paint.net", "affinity", "capture one", "snapseed",
                 "picsart", "canva", "pixelmator", "darktable", "luminar", "facetune", "lavf", "imagemagick",
                 "adobe", "photoscape", "corel", "krita")
FORMAT_EXT = {"JPEG": {".jpg", ".jpeg", ".jpe"}, "PNG": {".png"}, "WEBP": {".webp"}, "TIFF": {".tif", ".tiff"},
              "BMP": {".bmp"}, "GIF": {".gif"}, "HEIF": {".heic", ".heif"}, "MPO": {".jpg", ".jpeg"}}
BIT_DEPTH = {"1": 1, "L": 8, "P": 8, "RGB": 24, "RGBA": 32, "CMYK": 32, "YCbCr": 24, "LAB": 24, "HSV": 24,
             "I": 32, "F": 32, "LA": 16, "I;16": 16, "RGBX": 32}
IPTC_NAMES = {(2, 5): "Object Name", (2, 15): "Category", (2, 25): "Keywords", (2, 55): "Date Created",
              (2, 60): "Time Created", (2, 80): "By-line (Author)", (2, 85): "By-line Title", (2, 90): "City",
              (2, 92): "Sub-location", (2, 95): "Province/State", (2, 101): "Country", (2, 105): "Headline",
              (2, 110): "Credit", (2, 115): "Source", (2, 116): "Copyright Notice", (2, 120): "Caption/Abstract",
              (2, 122): "Writer/Editor"}
ICC_SPACES = {b"RGB ": "RGB", b"GRAY": "Grayscale", b"CMYK": "CMYK", b"Lab ": "Lab", b"XYZ ": "XYZ"}


def _norm(v):
    try:
        if hasattr(v, "numerator") and hasattr(v, "denominator") and not isinstance(v, int):
            return float(v)
    except Exception:
        pass
    if isinstance(v, tuple):
        return tuple(_norm(x) for x in v)
    if isinstance(v, bytes) and len(v) > 64:
        return f"<{len(v)} bytes>"
    return v


def _gps_to_deg(vals, ref):
    try:
        d, m, s = [float(x) for x in vals]
        deg = d + m / 60 + s / 3600
        if str(ref).upper() in ("S", "W"):
            deg = -deg
        return deg
    except Exception:
        return None


def aspect_str(w, h):
    if not w or not h:
        return ""
    g = gcd(int(w), int(h))
    return f"{int(w) // g}:{int(h) // g} ({w / h:.3f})"


def pil_open(path):
    return PIL_Image.open(path) if PIL_Image else None


def parse_xmp(data: bytes):
    """Flat XMP property extraction (attributes + simple elements)."""
    a = data.find(b"<x:xmpmeta")
    if a < 0:
        a = data.find(b"<?xpacket")
    if a < 0:
        return {}
    b = data.find(b"</x:xmpmeta>", a)
    txt = data[a:(b + 12) if b > 0 else a + 200000].decode("utf-8", "replace")
    props = OrderedDict()
    for m in re.finditer(r'\s([A-Za-z0-9]+:[A-Za-z0-9_]+)="([^"]*)"', txt):
        k = m.group(1)
        if k.split(":")[0] in ("xmlns", "x", "rdf", "xml"):
            continue
        props.setdefault(k, m.group(2))
    for m in re.finditer(r"<([A-Za-z0-9]+:[A-Za-z0-9_]+)(?:\s[^>]*)?>([^<>]{1,500})</\1>", txt):
        k = m.group(1)
        if k.split(":")[0] in ("rdf", "x") or not m.group(2).strip():
            continue
        props.setdefault(k, m.group(2).strip())
    for m in re.finditer(r"<rdf:li[^>]*>([^<]{1,300})</rdf:li>", txt):
        props.setdefault("rdf:li#%d" % len(props), m.group(1).strip())
    return props


class ImageAnalyzer:
    KEY_FIELDS = ("Make", "Model", "LensModel", "DateTimeOriginal", "ExposureTime", "FNumber",
                  "ISOSpeedRatings", "FocalLength", "Software", "GPS")

    @classmethod
    def analyze(cls, path, cancel=None, progress=None, with_hash=True):
        rec = new_record("image", path)
        try:
            validate_path(path)
            fs, st = fs_info(path)
            rec["fs"] = fs
            ext = Path(path).suffix.lower()
            raw = Path(path).read_bytes() if st.st_size <= 256 * 1024 * 1024 else Path(path).open("rb").read(32 * 1024 * 1024)
            md = rec["metadata"]
            md["File System"] = OrderedDict((k, v) for k, v in fs.items() if k in
                                            ("File Path", "Created", "Modified", "Accessed", "Permissions"))
            img = None
            width = height = None
            fmt = mode = None
            if PIL_Image:
                try:
                    img = PIL_Image.open(path)
                    width, height = img.size
                    fmt, mode = img.format, img.mode
                except Exception as e:
                    rec["warnings"].append(f"Pillow could not decode image: {e}")
            else:
                rec["warnings"].append("Pillow is not installed - image decoding unavailable.")
            if ext in (".heic", ".heif") and pillow_heif is None:
                rec["warnings"].append("HEIC/HEIF support needs 'pillow-heif' (pip install pillow-heif); ExifTool can be used instead.")
            if ext in RAW_EXTS and img is None:
                rec["warnings"].append("RAW format: pixel decoding unsupported; metadata read via ExifRead/ExifTool where available.")

            # ---- EXIF via Pillow ----
            exif_tags = {}
            gps_raw = {}
            ex = None
            if img is not None:
                try:
                    ex = img.getexif()
                    T = PIL_ExifTags.TAGS
                    ifd0 = OrderedDict()
                    for tid, val in ex.items():
                        ifd0[T.get(tid, f"Tag 0x{tid:04X}")] = safe_str(_norm(val))
                    exif_ifd = OrderedDict()
                    try:
                        for tid, val in ex.get_ifd(0x8769).items():
                            exif_ifd[T.get(tid, f"Tag 0x{tid:04X}")] = safe_str(_norm(val))
                    except Exception:
                        pass
                    interop = OrderedDict()
                    try:
                        for tid, val in ex.get_ifd(0xA005).items():
                            interop[PIL_ExifTags.TAGS.get(tid, f"Tag 0x{tid:04X}")] = safe_str(_norm(val))
                    except Exception:
                        pass
                    gps = OrderedDict()
                    try:
                        for tid, val in ex.get_ifd(0x8825).items():
                            name = PIL_ExifTags.GPSTAGS.get(tid, f"GPS 0x{tid:04X}")
                            gps_raw[name] = _norm(val)
                            gps[name] = safe_str(_norm(val))
                    except Exception:
                        pass
                    ifd0.pop("GPSInfo", None)
                    ifd0.pop("ExifOffset", None)
                    for k in ("ExifOffset",):
                        ifd0.pop(k, None)
                    if ifd0:
                        md["EXIF (IFD0)"] = ifd0
                    if exif_ifd:
                        md["EXIF (Exif IFD)"] = exif_ifd
                    if interop:
                        md["EXIF (Interop)"] = interop
                    if gps:
                        md["GPS"] = gps
                    exif_tags = {**ifd0, **exif_ifd}
                except Exception as e:
                    rec["warnings"].append(f"EXIF parse issue: {e}")

            # ---- ExifRead fallback (RAW / TIFF / failed Pillow) ----
            if not exif_tags and exifread is not None:
                try:
                    with open(path, "rb") as f:
                        tags = exifread.process_file(f, details=False)
                    cats = OrderedDict()
                    for k, v in tags.items():
                        if k.startswith(("JPEGThumbnail", "TIFFThumbnail")):
                            continue
                        grp, _, name = k.partition(" ")
                        cname = "GPS" if grp == "GPS" else f"EXIF ({grp})"
                        cats.setdefault(cname, OrderedDict())[name] = safe_str(str(v))
                        if grp != "GPS":
                            exif_tags[name] = str(v)
                        else:
                            gps_raw[name] = v
                    md.update(cats)
                    if "GPS" in cats:
                        gps_raw = {"_exifread": tags}
                except Exception as e:
                    rec["warnings"].append(f"ExifRead failed: {e}")

            # ---- GPS coordinates ----
            if gps_raw:
                lat = lon = None
                if "_exifread" in gps_raw:
                    t = gps_raw["_exifread"]
                    try:
                        la, lo = t["GPS GPSLatitude"].values, t["GPS GPSLongitude"].values
                        lat = _gps_to_deg(la, t["GPS GPSLatitudeRef"].values)
                        lon = _gps_to_deg(lo, t["GPS GPSLongitudeRef"].values)
                    except Exception:
                        pass
                else:
                    lat = _gps_to_deg(gps_raw.get("GPSLatitude"), gps_raw.get("GPSLatitudeRef", "N"))
                    lon = _gps_to_deg(gps_raw.get("GPSLongitude"), gps_raw.get("GPSLongitudeRef", "E"))
                if lat is not None and lon is not None:
                    alt = gps_raw.get("GPSAltitude")
                    rec["gps"] = (round(lat, 6), round(lon, 6), float(alt) if isinstance(alt, (int, float)) else None)
                    md.setdefault("GPS", OrderedDict())["Decimal Coordinates"] = f"{lat:.6f}, {lon:.6f}"

            # ---- XMP ----
            xmp = parse_xmp(raw)
            if xmp:
                md["XMP"] = OrderedDict((k, safe_str(v)) for k, v in xmp.items())
            # ---- IPTC ----
            if img is not None and PIL_Iptc is not None and fmt == "JPEG":
                try:
                    iptc = PIL_Iptc.getiptcinfo(img)
                    if iptc:
                        md["IPTC"] = OrderedDict((IPTC_NAMES.get(k, f"IPTC {k[0]}:{k[1]}"), safe_str(v)) for k, v in iptc.items())
                except Exception:
                    pass
            # ---- ICC ----
            icc = img.info.get("icc_profile") if img is not None else None
            if icc and len(icc) >= 128:
                d = OrderedDict()
                d["Profile Size"] = f"{len(icc):,} bytes"
                d["Color Space"] = ICC_SPACES.get(icc[16:20], icc[16:20].decode("latin-1"))
                d["Profile Class"] = icc[12:16].decode("latin-1")
                d["Version"] = f"{icc[8]}.{icc[9] >> 4}"
                d["Connection Space"] = icc[20:24].decode("latin-1").strip()
                if PIL_ImageCms:
                    try:
                        prof = PIL_ImageCms.ImageCmsProfile(io.BytesIO(icc))
                        d["Description"] = PIL_ImageCms.getProfileDescription(prof).strip()
                        cp = PIL_ImageCms.getProfileCopyright(prof).strip()
                        if cp:
                            d["Copyright"] = cp
                    except Exception:
                        pass
                md["ICC Profile"] = d
            # ---- Format specific structures ----
            if raw[:2] == b"\xff\xd8":
                seg = OrderedDict()
                names = {0xE0: "APP0 JFIF", 0xE1: "APP1 Exif/XMP", 0xE2: "APP2 ICC/MPF", 0xED: "APP13 Photoshop/IPTC",
                         0xEE: "APP14 Adobe", 0xFE: "COM Comment", 0xDB: "DQT", 0xC0: "SOF0", 0xC2: "SOF2", 0xC4: "DHT", 0xDA: "SOS"}
                for i, (m, off, ln, head) in enumerate(jpeg_segments(raw)):
                    seg[f"{i + 1:02d} {names.get(m, f'0x{m:02X}')}"] = f"offset {off}, {ln} bytes" + (f", id={head[:12]!r}" if m in (0xE0, 0xE1, 0xE2, 0xED) else "")
                    if m == 0xFE:
                        md.setdefault("JPEG Comment", OrderedDict())[f"Comment @{off}"] = safe_str(raw[off + 4:off + 2 + ln])
                md["JPEG Segments"] = seg
            elif raw[:8] == b"\x89PNG\r\n\x1a\n":
                ch = OrderedDict()
                txt = OrderedDict()
                for i, (typ, off, ln, pl) in enumerate(png_chunks(raw)):
                    ch[f"{i + 1:02d} {typ}"] = f"offset {off}, {ln} bytes"
                    if typ == "tEXt" and b"\x00" in pl:
                        k, _, v = pl.partition(b"\x00")
                        txt[k.decode("latin-1")] = safe_str(v.decode("latin-1"))
                    elif typ in ("zTXt", "iTXt"):
                        kname = pl.split(b"\x00")[0].decode("latin-1")
                        txt[f"{typ}:{kname}"] = f"<{ln} bytes>"
                    elif typ == "tIME" and len(pl) == 7:
                        y, mo, d, h, mi, s = struct.unpack(">HBBBBB", pl)
                        txt["Last Modified (tIME)"] = f"{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}"
                md["PNG Chunks"] = ch
                if txt:
                    md["PNG Text Chunks"] = txt
            elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
                rc = OrderedDict()
                for i, (fc, off, ln, pl) in enumerate(riff_chunks(raw)):
                    rc[f"{i + 1:02d} {fc.strip()}"] = f"offset {off}, {ln} bytes"
                    if fc == "VP8X" and len(pl) >= 10:
                        fl = pl[0]
                        rc["   VP8X flags"] = ", ".join(n for b_, n in ((0x20, "ICC"), (0x10, "Alpha"), (0x08, "EXIF"), (0x04, "XMP"), (0x02, "Animation")) if fl & b_) or "none"
                md["RIFF Chunks"] = rc
            # ---- Thumbnail ----
            thumb = None
            if piexif is not None and raw[:2] == b"\xff\xd8":
                try:
                    thumb = piexif.load(path).get("thumbnail")
                except Exception:
                    thumb = None
            if thumb and PIL_Image:
                try:
                    t = PIL_Image.open(io.BytesIO(thumb))
                    md["Embedded Thumbnail"] = OrderedDict([("Present", "Yes"), ("Dimensions", f"{t.size[0]} x {t.size[1]}"),
                                                              ("Size", f"{len(thumb):,} bytes")])
                    if width and height and abs((t.size[0] / t.size[1]) - (width / height)) > 0.05:
                        rec["anomalies"].append(("warning", "Embedded thumbnail aspect ratio differs from main image (possible crop/edit after capture)."))
                except Exception:
                    pass

            # ---- ExifTool (optional advanced engine) ----
            et = find_tool("exiftool")
            if et:
                try:
                    rc_, out, _ = run_cmd([et, "-json", "-G1", "-a", "-s", "-struct", path], timeout=60)
                    if out.strip():
                        data = json.loads(out)[0]
                        cats = OrderedDict()
                        for k, v in data.items():
                            if k == "SourceFile":
                                continue
                            g, _, n = k.partition(":")
                            cats.setdefault(f"ExifTool: {g}", OrderedDict())[n or g] = safe_str(v)
                        md.update(cats)
                except Exception as e:
                    rec["warnings"].append(f"ExifTool run failed: {e}")

            # ---- Summary ----
            s = rec["summary"]
            s["Filename"] = Path(path).name
            s["Extension"] = ext
            s["MIME Type"] = mime_of(path) if fmt is None else (PIL_Image.MIME.get(fmt, mime_of(path)) if PIL_Image else mime_of(path))
            s["File Size"] = fs["File Size"]
            if not width and exif_tags:
                width = exif_tags.get("ExifImageWidth") or exif_tags.get("ImageWidth")
                height = exif_tags.get("ExifImageHeight") or exif_tags.get("ImageLength")
                try:
                    width, height = int(width), int(height)
                except Exception:
                    width = height = None
            s["Dimensions"] = f"{width} x {height}" if width else "Unknown"
            s["Width"], s["Height"] = width or 0, height or 0
            s["Aspect Ratio"] = aspect_str(width, height)
            s["Megapixels"] = f"{(width * height) / 1e6:.2f} MP" if width and height else ""
            s["Color Mode"] = mode or ""
            s["Bit Depth"] = f"{BIT_DEPTH.get(mode, '?')} bits/pixel" if mode else ""
            s["Format"] = fmt or ext.strip(".").upper()
            if img is not None and getattr(img, "n_frames", 1) > 1:
                s["Frames"] = img.n_frames
            make, model = exif_tags.get("Make", ""), exif_tags.get("Model", "")
            cam = f"{make} {model}".strip()
            if model and make and model.lower().startswith(make.lower()):
                cam = model
            s["Camera"] = cam
            s["Lens"] = exif_tags.get("LensModel", "")
            s["Software"] = exif_tags.get("Software", "")
            s["Date Taken"] = exif_tags.get("DateTimeOriginal", "")
            for k, lbl in (("ExposureTime", "Exposure"), ("FNumber", "Aperture (f/)"), ("ISOSpeedRatings", "ISO"), ("FocalLength", "Focal Length (mm)")):
                if exif_tags.get(k):
                    s[lbl] = exif_tags[k]
            s["GPS"] = f"{rec['gps'][0]}, {rec['gps'][1]}" if rec["gps"] else "None"
            s["Thumbnail"] = "Embedded" if thumb else "None"
            s["ICC Profile"] = "Yes" if icc else "No"
            md["Camera & Exposure"] = OrderedDict((k, v) for k, v in exif_tags.items() if k in (
                "Make", "Model", "LensModel", "LensMake", "ExposureTime", "FNumber", "ISOSpeedRatings", "ExposureProgram",
                "FocalLength", "FocalLengthIn35mmFilm", "Flash", "WhiteBalance", "MeteringMode", "ExposureBias", "ExposureBiasValue",
                "BodySerialNumber", "LensSerialNumber", "SerialNumber"))
            if not md["Camera & Exposure"]:
                md.pop("Camera & Exposure")

            # ---- Completeness ----
            present = 0
            missing = []
            for k in cls.KEY_FIELDS:
                ok = bool(rec["gps"]) if k == "GPS" else bool(exif_tags.get(k))
                present += ok
                if not ok:
                    missing.append(k)
            rec["completeness"] = present / len(cls.KEY_FIELDS)
            rec["missing"] = missing

            # ---- Anomalies ----
            A = rec["anomalies"]
            sw = (exif_tags.get("Software", "") or "").lower()
            xmp_tool = (xmp.get("xmp:CreatorTool", "") if xmp else "").lower()
            for name in EDIT_SOFTWARE:
                if name in sw or name in xmp_tool:
                    A.append(("warning", f"Editing/processing software indicated: '{exif_tags.get('Software') or xmp.get('xmp:CreatorTool')}'."))
                    break
            if rec["gps"]:
                A.append(("info", f"Embedded GPS location present ({rec['gps'][0]}, {rec['gps'][1]}) - privacy-sensitive."))
            if fmt and ext and fmt in FORMAT_EXT and ext not in FORMAT_EXT[fmt]:
                A.append(("critical", f"Extension '{ext}' does not match detected image format {fmt}."))
            if not exif_tags and fmt in ("JPEG", "TIFF") and ext not in RAW_EXTS:
                A.append(("info", "No EXIF found in a format that normally carries it - metadata may have been stripped."))
            d_orig = parse_dt(exif_tags.get("DateTimeOriginal"))
            d_mod = parse_dt(exif_tags.get("DateTime"))
            if d_orig and d_mod and abs((d_mod - d_orig).total_seconds()) > 60:
                A.append(("warning", f"EXIF DateTime ({d_mod}) differs from DateTimeOriginal ({d_orig}) - file was modified after capture."))
            if d_orig and d_orig > dt.datetime.now():
                A.append(("critical", "EXIF capture date is in the future."))
            fm = dt.datetime.fromtimestamp(st.st_mtime)
            if d_orig and fm < d_orig - dt.timedelta(days=1):
                A.append(("warning", "File-system modification time is earlier than EXIF capture time (timestamp inconsistency)."))
            if raw[:2] == b"\xff\xd8":
                tail = raw[-2:]
                if tail != b"\xff\xd9":
                    A.append(("warning", "JPEG does not end with an EOI marker (truncated or appended data)."))
                else:
                    eoi = raw.rfind(b"\xff\xd9")
                    if eoi != len(raw) - 2:
                        A.append(("warning", "Data present after JPEG end marker."))
            if st.st_size == 0:
                A.append(("critical", "File is empty (0 bytes)."))
            if with_hash:
                rec["hashes"] = HashAnalyzer.compute(path, cancel=cancel)
            rec["extra"]["dims"] = (width or 0, height or 0)
            rec["extra"]["capture_date"] = d_orig
            rec["extra"]["thumb"] = bool(thumb)
        except Cancelled:
            raise
        except Exception as e:
            rec["error"] = str(e)
            rec["warnings"].append(f"Extraction failure: {e}")
            LOG.error("Image analysis failed for %s: %s\n%s", path, e, traceback.format_exc())
        return rec


# --------------------------------------------------------------------------
# Video analysis (FFprobe + MediaInfo + PyAV + OpenCV + Mutagen)
# --------------------------------------------------------------------------
VIDEO_EXTS = {".mp4", ".mov", ".avi", ".mkv", ".wmv", ".flv", ".webm", ".mpeg", ".mpg", ".m4v", ".3gp", ".ts", ".mts", ".m2ts",
              ".ogv", ".vob", ".divx", ".asf", ".f4v", ".3g2"}
AUDIO_EXTS = {".mp3", ".wav", ".flac", ".aac", ".m4a", ".ogg", ".opus", ".wma", ".aiff"}
EDITOR_HINTS = ("premiere", "final cut", "davinci", "handbrake", "lavf", "vegas", "camtasia", "after effects",
                "shotcut", "kdenlive", "openshot", "imovie", "ffmpeg", "obs", "avid", "adobe")
HANDLER_DEFAULTS = {"videohandler", "soundhandler", "subtitlehandler", "sound media handler", "video media handler"}
NA = "Not Available – This video does not expose this property."
STD_FPS = (12, 15, 23.976, 24, 25, 29.97, 30, 47.952, 48, 50, 59.94, 60, 72, 90, 100, 119.88, 120)
# codec families typically carried by each container (uncommon combinations are reported as compatibility notes, never as tampering)
CONTAINER_VIDEO = {
    "mp4": {"h264", "hevc", "mpeg4", "av1", "vp9", "mpeg2video", "mjpeg", "h263", "png", "prores"},
    "mov": {"h264", "hevc", "mpeg4", "prores", "mjpeg", "av1", "dnxhd", "png", "rawvideo", "h263", "mpeg2video", "vp9"},
    "avi": {"mpeg4", "msmpeg4v3", "msmpeg4v2", "mjpeg", "h264", "wmv1", "wmv2", "rawvideo", "huffyuv", "mpeg2video", "dvvideo", "ffv1", "flv1"},
    "matroska": None, "webm": {"vp8", "vp9", "av1"},
    "flv": {"flv1", "h264", "vp6f", "vp6", "mpeg4", "hevc", "av1", "vp9"}, "asf": {"wmv1", "wmv2", "wmv3", "vc1", "msmpeg4v3", "mpeg4", "h264"},
    "mpeg": {"mpeg1video", "mpeg2video"}, "mpegts": {"h264", "hevc", "mpeg2video", "mpeg4", "vc1", "av1"}, "ogg": {"theora", "vp8", "vp9", "av1"},
}
CONTAINER_AUDIO = {
    "mp4": {"aac", "mp3", "ac3", "eac3", "alac", "opus", "mp2", "flac", "mp4als", "dts", "pcm_s16le", "amr_nb", "amr_wb"},
    "mov": None, "avi": {"mp3", "ac3", "pcm_s16le", "pcm_u8", "aac", "mp2", "wmav2", "wmav1", "adpcm_ms", "dts", "vorbis"}, "matroska": None,
    "webm": {"vorbis", "opus"}, "flv": {"mp3", "aac", "pcm_s16le", "adpcm_swf", "nellymoser", "speex", "pcm_alaw", "pcm_mulaw"},
    "asf": {"wmav1", "wmav2", "wmapro", "wmalossless", "mp3", "aac", "ac3", "pcm_s16le"}, "mpeg": {"mp2", "mp3", "ac3", "pcm_s16be", "pcm_dvd"},
    "mpegts": {"aac", "aac_latm", "ac3", "eac3", "mp2", "mp3", "dts", "opus", "truehd", "pcm_bluray"}, "ogg": {"vorbis", "opus", "flac", "speex"},
}


def _fraction(s):
    try:
        a, b = str(s).split("/")
        return float(a) / float(b) if float(b) else 0.0
    except Exception:
        try:
            return float(s)
        except Exception:
            return 0.0


def parse_iso6709(s):
    m = re.match(r"([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?", str(s).strip())
    if not m:
        return None
    try:
        return (round(float(m.group(1)), 6), round(float(m.group(2)), 6), float(m.group(3)) if m.group(3) else None)
    except Exception:
        return None


def fmt_duration(sec):
    try:
        sec = float(sec)
    except Exception:
        return ""
    h, r = divmod(sec, 3600)
    m, s = divmod(r, 60)
    return f"{int(h):02d}:{int(m):02d}:{s:06.3f}"


def _num(v, default=None):
    try:
        f = float(str(v).split()[0].replace(",", ""))
        return f
    except Exception:
        return default


def _missing(v):
    if v is None:
        return True
    s = str(v).strip().lower()
    return s in ("", "n/a", "unknown", "none", "0", "0.0", "0/0", "0:0", "[0][0][0][0]", "nan")


def _row(name, *cands, fmt=None):
    """First available candidate wins; keeps the value's source.  Missing -> explicit 'Not Available' row."""
    for v, src in cands:
        if not _missing(v):
            try:
                return (name, fmt(v) if fmt else str(v), src)
            except Exception:
                return (name, str(v), src)
    return (name, NA, "—")


def _is_na(row):
    return row[1] == NA


def _kbps(v):
    return f"{float(v) / 1000:,.0f} kb/s"


def _secs(v):
    return f"{float(v):.3f} s ({fmt_duration(v)})"


def _chroma(pix):
    p = str(pix or "").lower()
    for k, v in (("444", "4:4:4"), ("422", "4:2:2"), ("420", "4:2:0"), ("411", "4:1:1"), ("410", "4:1:0"), ("440", "4:4:0")):
        if k in p:
            return v
    if p.startswith(("gray", "y8", "y16")):
        return "4:0:0 (monochrome)"
    if p.startswith(("rgb", "bgr", "gbr", "argb", "rgba", "bgra")):
        return "4:4:4 (RGB)"
    return None


def _depth_from_pix(pix):
    m = re.search(r"(\d{2})(?:le|be)?$", str(pix or "").lower()) or re.search(r"p(\d{2})", str(pix or "").lower())
    if m and 8 < int(m.group(1)) <= 16:
        return int(m.group(1))
    return 8 if pix else None


def _g(obj, attr, default=None):
    try:
        v = getattr(obj, attr)
        return default if v is None else v
    except Exception:
        return default


# ---------------------------------------------------------------- FFprobe
class FFprobeAnalyzer:
    """Primary engine: container/stream inspection without decoding (fast, safe for large files)."""

    @staticmethod
    def available():
        return bool(find_tool("ffprobe"))

    @classmethod
    def run(cls, path, extra=(), timeout=180):
        ff = find_tool("ffprobe")
        if not ff:
            return None
        rc, out, err = run_cmd([ff, "-v", "error", "-show_format", "-show_streams", "-show_chapters", "-of", "json", *extra, path], timeout=timeout)
        data = {}
        if out.strip():
            try:
                data = json.loads(out)
            except Exception:
                data = {}
        return {"data": data, "rc": rc, "stderr": err.strip(), "tool": ff}

    @classmethod
    def analyze(cls, path):
        r = cls.run(path)
        res = {"ok": False, "format": {}, "streams": [], "chapters": [], "warnings": [], "tool": None}
        if r is None:
            return res
        res["tool"] = r["tool"]
        d = r["data"]
        if d.get("streams") or d.get("format", {}).get("format_name"):
            res.update(ok=True, format=d.get("format", {}), streams=d.get("streams", []), chapters=d.get("chapters", []))
        if r["stderr"]:
            lines = [l for l in r["stderr"].splitlines() if l.strip()]
            res["warnings"].append("FFprobe reported: " + " | ".join(lines[:4]))
        if not res["ok"]:
            res["warnings"].append("FFprobe could not read a valid container structure (file may be corrupted, truncated or not a media file).")
        return res

    @classmethod
    def probe_json(cls, path):
        r = cls.run(path)
        return r["data"] if r else None


# --------------------------------------------------------------- MediaInfo
class MediaInfoAnalyzer:
    """Supplemental engine (pymediainfo library or the MediaInfo CLI)."""

    @staticmethod
    def available():
        return DependencyManager.mediainfo_library_ok() or bool(find_tool("mediainfo"))

    @classmethod
    def analyze(cls, path):
        res = {"ok": False, "general": {}, "video": [], "audio": [], "text": [], "other": [], "tool": None}
        tracks = None
        try:
            if DependencyManager.mediainfo_library_ok():
                tracks = pymediainfo.MediaInfo.parse(path).to_data().get("tracks", [])
                res["tool"] = "MediaInfo (pymediainfo)"
        except Exception as e:
            LOG.warning("pymediainfo failed: %s", e)
        if tracks is None:
            mi = find_tool("mediainfo")
            if mi:
                try:
                    rc, out, _ = run_cmd([mi, "--Output=JSON", path], timeout=90)
                    tracks = json.loads(out)["media"]["track"]
                    res["tool"] = "MediaInfo CLI"
                except Exception as e:
                    LOG.warning("mediainfo CLI failed: %s", e)
        if not tracks:
            return res
        for t in tracks:
            d = {str(k).lower(): v for k, v in t.items()}
            ty = str(d.get("track_type") or d.get("@type") or "").lower()
            bucket = {"general": None, "video": "video", "audio": "audio", "text": "text"}.get(ty, "other")
            if ty == "general":
                res["general"] = d
            else:
                res[bucket].append(d)
        res["ok"] = True
        return res


# ---------------------------------------------------------- PyAV / OpenCV / Mutagen
def pyav_probe(path):
    """PyAV container inspection (ffprobe-shaped result).  Used as fallback and as a supplemental source."""
    if av is None:
        return None
    res = {"ok": False, "format": {}, "streams": [], "chapters": [], "warnings": [], "tool": "PyAV"}
    try:
        c = av.open(str(path))
    except Exception as e:
        res["warnings"].append(f"PyAV could not open the file: {e}")
        return res
    try:
        res["format"] = {"format_name": _g(c.format, "name"), "format_long_name": _g(c.format, "long_name"),
                         "duration": (c.duration / 1e6) if c.duration else None, "bit_rate": c.bit_rate or None,
                         "start_time": (c.start_time / 1e6) if c.start_time is not None else None, "tags": dict(c.metadata), "nb_streams": len(c.streams)}
        for s in c.streams:
            cc = _g(s, "codec_context")
            tb = _g(s, "time_base")
            d = {"index": s.index, "codec_type": s.type, "codec_name": _g(cc, "name"), "codec_long_name": _g(_g(cc, "codec"), "long_name"),
                 "profile": _g(cc, "profile"), "tags": dict(_g(s, "metadata", {})), "bit_rate": _g(cc, "bit_rate"),
                 "time_base": f"{tb.numerator}/{tb.denominator}" if tb is not None else None, "nb_frames": _g(s, "frames") or None, "disposition": {}}
            try:
                if s.start_time is not None and tb is not None:
                    d["start_time"] = float(s.start_time * tb)
                if s.duration is not None and tb is not None:
                    d["duration"] = float(s.duration * tb)
            except Exception:
                pass
            if s.type == "video":
                d.update(width=_g(cc, "width"), height=_g(cc, "height"), pix_fmt=_g(cc, "pix_fmt"))
                ar, br = _g(s, "average_rate"), _g(s, "base_rate") or _g(s, "guessed_rate")
                d["avg_frame_rate"] = f"{ar.numerator}/{ar.denominator}" if ar is not None else None
                d["r_frame_rate"] = f"{br.numerator}/{br.denominator}" if br is not None else d["avg_frame_rate"]
            elif s.type == "audio":
                d["sample_rate"] = _g(cc, "sample_rate")
                lay = _g(cc, "layout")
                d["channels"] = _g(cc, "channels") or _g(lay, "nb_channels")
                d["channel_layout"] = _g(lay, "name")
            res["streams"].append(d)
        res["ok"] = True
    except Exception as e:
        res["warnings"].append(f"PyAV inspection incomplete: {e}")
    finally:
        try:
            c.close()
        except Exception:
            pass
    return res


def cv2_probe(path):
    """OpenCV capture properties (fallback for width/height/fps/frame count)."""
    if cv2 is None:
        return None
    try:
        cap = cv2.VideoCapture(str(path))
        if not cap.isOpened():
            return None
        d = {"width": int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0), "height": int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0),
             "fps": float(cap.get(cv2.CAP_PROP_FPS) or 0), "frames": int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)}
        cap.release()
        return d
    except Exception:
        return None


def mutagen_probe(path):
    """Mutagen tags + stream info (MP4/ASF/Ogg/Matroska-family containers it understands)."""
    if mutagen is None:
        return None
    try:
        f = mutagen.File(str(path))
        if f is None:
            return None
        tags = OrderedDict()
        for k, v in (f.tags.items() if getattr(f, "tags", None) else []):
            if hasattr(v, "text"):
                v = v.text
            if isinstance(v, bytes) and len(v) > 64:
                v = f"<{len(v)} bytes>"
            tags[str(k)] = safe_str(v, 300)
        info = {}
        for k in ("length", "bitrate", "sample_rate", "channels", "bits_per_sample", "codec", "codec_description"):
            v = _g(f.info, k)
            if v is not None:
                info[k] = v
        return {"tags": tags, "info": info, "type": type(f).__name__}
    except Exception as e:
        LOG.info("mutagen could not parse %s: %s", path, e)
        return None


# ---------------------------------------------------------------- Hashing
class VideoHashAnalyzer:
    @staticmethod
    def algos():
        a = ["md5", "sha1", "sha256", "sha512"]
        if CFG.get("hash_blake2b"):
            a.append("blake2b")
        return a

    @classmethod
    def compute(cls, path, cancel=None, progress=None):
        return HashAnalyzer.compute(path, cls.algos(), cancel=cancel, progress=progress)


# ----------------------------------------------------------- Frame analysis
class VideoFrameAnalyzer:
    THUMB_W = 480

    @staticmethod
    def sample_times(duration, n):
        if not duration or duration <= 0:
            return [0.0]
        n = max(1, int(n))
        return [round((i + 0.5) * duration / n, 3) for i in range(n)]

    @staticmethod
    def keyframe_times(path, cancel=None, max_rows=300000):
        """Keyframe positions from packet flags only (no decoding) - safe for very large files."""
        ff = find_tool("ffprobe")
        times = []
        if ff:
            rc, out, err = run_cmd([ff, "-v", "error", "-select_streams", "v:0", "-show_entries", "packet=pts_time,dts_time,flags", "-of", "csv=p=0", path], timeout=900)
            for line in out.splitlines()[:max_rows]:
                parts = [p.strip() for p in line.split(",")]
                flags = next((p for p in parts if p and p[0] in "K_" and not re.match(r"^-?\d", p)), "")
                if "K" in flags:
                    t = next((_num(p) for p in parts if re.match(r"^-?\d+(\.\d+)?$", p)), None)
                    if t is not None:
                        times.append(t)
            times = sorted(set(times))
            if times:
                return times
        if av is not None:
            try:
                c = av.open(str(path))
                vs = c.streams.video[0]
                for pkt in c.demux(vs):
                    if cancel and cancel():
                        raise Cancelled()
                    if pkt.is_keyframe and pkt.pts is not None:
                        times.append(float(pkt.pts * vs.time_base))
                c.close()
            except Cancelled:
                raise
            except Exception as e:
                LOG.info("PyAV keyframe scan failed: %s", e)
        return sorted(set(times))

    @staticmethod
    def gop_stats(times):
        if len(times) < 2:
            return {}
        d = [b - a for a, b in zip(times, times[1:])]
        return {"keyframes": len(times), "min_gop_s": round(min(d), 3), "avg_gop_s": round(sum(d) / len(d), 3), "max_gop_s": round(max(d), 3)}

    @classmethod
    def frame_table(cls, path, count=300):
        ff = find_tool("ffprobe")
        if not ff:
            raise RuntimeError("FFprobe is required for the frame table (install it from the startup prompt or set its path in Settings).")
        rc, out, err = run_cmd([ff, "-v", "error", "-select_streams", "v:0", "-read_intervals", f"%+#{int(count)}", "-show_frames", "-show_entries",
                                "frame=pts_time,best_effort_timestamp_time,pkt_dts_time,pict_type,key_frame,pkt_size,width,height,duration_time,pkt_duration_time", "-of", "json", path], timeout=300)
        rows = []
        try:
            fr = json.loads(out).get("frames", [])
        except Exception:
            fr = []
        for i, f in enumerate(fr):
            t = next((_num(f.get(k)) for k in ("best_effort_timestamp_time", "pts_time", "pkt_dts_time") if _num(f.get(k)) is not None), None)
            rows.append({"index": i, "time": t, "type": f.get("pict_type", "?"), "key": str(f.get("key_frame")) == "1", "size": int(f.get("pkt_size") or 0),
                         "width": int(f.get("width") or 0), "height": int(f.get("height") or 0)})
        rows.sort(key=lambda r: (r["time"] is None, r["time"] or 0))
        return rows

    @staticmethod
    def measured_fps(rows):
        ts = [r["time"] for r in rows if r["time"] is not None]
        if len(ts) < 3:
            return None
        d = sorted(b - a for a, b in zip(ts, ts[1:]) if b > a)
        if not d:
            return None
        med = d[len(d) // 2]
        return {"fps": round(1 / med, 3) if med else None, "min_dt": d[0], "max_dt": d[-1], "jitter": (d[-1] - d[0]) / med if med else None}

    # ---- extraction
    @classmethod
    def extract(cls, path, times, outdir, kind="sample", src_size=(0, 0), cancel=None, progress=None, width=None):
        width = width or cls.THUMB_W
        ff = find_tool("ffmpeg")
        frames = []
        for i, t in enumerate(times):
            if cancel and cancel():
                raise Cancelled()
            out = Path(outdir) / f"{kind}_{i:03d}_{t:.2f}.jpg"
            engine = None
            if ff:
                try:
                    run_cmd([ff, "-v", "error", "-y", "-ss", f"{max(0.0, t):.3f}", "-i", path, "-an", "-sn", "-frames:v", "1", "-vf", f"scale={width}:-2", "-q:v", "3", str(out)], timeout=90)
                    engine = "FFmpeg" if out.exists() and out.stat().st_size > 0 else None
                    if engine is None:      # fast input-seek can fail on some streams (e.g. short MPEG-TS) -> accurate output-seek
                        run_cmd([ff, "-v", "error", "-y", "-i", path, "-ss", f"{max(0.0, t):.3f}", "-an", "-sn", "-frames:v", "1", "-vf", f"scale={width}:-2", "-q:v", "3", str(out)], timeout=180)
                        engine = "FFmpeg (accurate seek)" if out.exists() and out.stat().st_size > 0 else None
                except Exception:
                    engine = None
            if engine is None and cv2 is not None:
                try:
                    cap = cv2.VideoCapture(str(path))
                    cap.set(cv2.CAP_PROP_POS_MSEC, t * 1000.0)
                    ok, fr = cap.read()
                    cap.release()
                    if ok:
                        h, w = fr.shape[:2]
                        fr = cv2.resize(fr, (width, max(2, int(h * width / w))))
                        okk, buf = cv2.imencode(".jpg", fr)
                        if okk:
                            buf.tofile(str(out))
                            engine = "OpenCV"
                except Exception as e:
                    LOG.info("OpenCV frame extraction failed: %s", e)
            if engine is None:
                continue
            fd = {"index": len(frames), "time": float(t), "path": str(out), "kind": kind, "engine": engine, "src_width": src_size[0], "src_height": src_size[1]}
            fd.update(cls.describe(str(out)))
            frames.append(fd)
            if progress:
                progress((i + 1) / len(times), f"Extracting {kind} frame {i + 1}/{len(times)} @ {t:.2f}s")
        prev = None
        for f in frames:
            f["delta"] = cls.hamming(prev, f.get("dhash")) if prev else None
            prev = f.get("dhash")
        return frames

    @staticmethod
    def describe(img_path):
        d = {"width": 0, "height": 0, "dhash": "", "phash": ""}
        if PIL_Image is None:
            return d
        try:
            with PIL_Image.open(img_path) as im:
                d["width"], d["height"] = im.size
                g = im.convert("L")
                px = list(g.resize((9, 8), PIL_Image.LANCZOS).getdata())
                bits = 0
                for r in range(8):
                    for c in range(8):
                        bits = (bits << 1) | (1 if px[r * 9 + c] > px[r * 9 + c + 1] else 0)
                d["dhash"] = f"{bits:016x}"
                if cv2 is not None:
                    try:
                        import numpy as np
                        a = np.asarray(g.resize((32, 32), PIL_Image.LANCZOS), dtype="float32")
                        dct = cv2.dct(a)[:8, :8]
                        med = float(np.median(dct.flatten()[1:]))
                        bits = 0
                        for v in dct.flatten():
                            bits = (bits << 1) | (1 if v > med else 0)
                        d["phash"] = f"{bits:016x}"
                    except Exception:
                        pass
        except Exception as e:
            LOG.info("frame hashing failed: %s", e)
        return d

    @staticmethod
    def hamming(a, b):
        try:
            return bin(int(a, 16) ^ int(b, 16)).count("1")
        except Exception:
            return None

    @staticmethod
    def contact_sheet(frames, out_path, cols=4, thumb_w=240):
        if PIL_Image is None or not frames:
            return None
        from PIL import ImageDraw
        ims = []
        for f in frames:
            try:
                im = PIL_Image.open(f["path"]).convert("RGB")
                im.thumbnail((thumb_w, thumb_w * 2))
                ims.append((im, f))
            except Exception:
                pass
        if not ims:
            return None
        th = max(i.size[1] for i, _ in ims)
        rows = (len(ims) + cols - 1) // cols
        pad, cap = 8, 18
        sheet = PIL_Image.new("RGB", (cols * (thumb_w + pad) + pad, rows * (th + cap + pad) + pad), (11, 15, 13))
        dr = ImageDraw.Draw(sheet)
        for n, (im, f) in enumerate(ims):
            x, y = pad + (n % cols) * (thumb_w + pad), pad + (n // cols) * (th + cap + pad)
            sheet.paste(im, (x, y))
            dr.text((x + 2, y + th + 3), f"{fmt_duration(f['time'])[:11]}  {f.get('kind', '')}", fill=(166, 255, 60))
        sheet.save(out_path, "JPEG", quality=88)
        return str(out_path)


# ------------------------------------------------------- Timeline analysis
class VideoTimelineAnalyzer:
    @staticmethod
    def build(rec):
        ex = rec["extra"]
        ns = ex.get("nstreams", [])
        dur = rec["summary"].get("Duration (s)", 0) or 0
        base = next((s["start"] for s in ns if s["type"] == "video" and s["start"] is not None), 0.0) or 0.0
        rows, segs = [], []
        if dur:
            segs.append(("Container", "container", float(rec["summary"].get("Start Time (num)", 0) or 0), float(rec["summary"].get("Start Time (num)", 0) or 0) + dur))
        for s in ns:
            st = s["start"] if s["start"] is not None else 0.0
            d = s["duration"] if s["duration"] is not None else (dur or None)
            if d is None:
                continue
            label = f"#{s['index']} {s['type']} ({s['codec']})"
            segs.append((label, s["type"], st, st + d))
            rows.append((label, s["type"], round(st, 3), round(st + d, 3), round(d, 3), round(st - base, 3)))
        return {"rows": rows, "segments": segs, "keyframes": ex.get("keyframes", []), "frames": [f["time"] for f in ex.get("frames", [])], "duration": dur}

    @staticmethod
    def spec(rec):
        tl = VideoTimelineAnalyzer.build(rec)

        def draw(ax, st):
            segs = tl["segments"]
            if not segs:
                return _empty(ax, st, NA)
            col = {"container": st["muted"], "video": st["pal"][0], "audio": st["pal"][2], "subtitle": st["pal"][3]}
            for i, (label, typ, a, b) in enumerate(segs):
                ax.barh(i, max(b - a, 0.001), left=a, color=col.get(typ, st["pal"][4]), height=0.5)
            vi = next((i for i, s in enumerate(segs) if s[1] == "video"), None)
            if vi is not None:
                if tl["keyframes"]:
                    ax.vlines(tl["keyframes"], vi - 0.38, vi + 0.38, color=st["fg"], linewidth=0.9, label="keyframes")
                if tl["frames"]:
                    ax.scatter(tl["frames"], [vi] * len(tl["frames"]), color=st["pal"][3], s=18, zorder=3, label="extracted frames")
                if tl["keyframes"] or tl["frames"]:
                    ax.legend(fontsize=7, frameon=False, labelcolor=st["fg"], loc="lower right")
            ax.set_yticks(range(len(segs)))
            ax.set_yticklabels([s[0] for s in segs], fontsize=7)
            ax.invert_yaxis()
            ax.set_xlabel("Time (s)")

        return ("Stream Timeline", draw)


# ------------------------------------------------------------ Orchestrator
class VideoAnalyzer:
    @staticmethod
    def probe(path, extra=()):
        """Raw ffprobe JSON (used by the metadata sanitizer)."""
        r = FFprobeAnalyzer.run(path, extra)
        if r is None:
            return None
        if not r["data"]:
            raise RuntimeError(r["stderr"] or "ffprobe returned no data")
        return r["data"]

    @staticmethod
    def mediainfo_tracks(path):
        r = MediaInfoAnalyzer.analyze(path)
        return [r["general"]] + r["video"] + r["audio"] + r["text"] if r["ok"] else None

    @classmethod
    def analyze(cls, path, cancel=None, progress=None, with_hash=True, sample_frames=12):
        rec = new_record("video", path)
        prog = progress or (lambda f, m: None)
        try:
            validate_path(path)
            fs, st = fs_info(path)
            rec["fs"] = fs
            ext = Path(path).suffix.lower()
            W_ = rec["warnings"]
            engines = []

            # ---------- engines ----------
            prog(0.02, "FFprobe: reading container and streams...")
            fp = FFprobeAnalyzer.analyze(path)
            if fp["ok"]:
                engines.append("FFprobe")
            W_.extend(fp["warnings"] if (fp["ok"] and fp["warnings"]) else [])
            if cancel and cancel():
                raise Cancelled()
            prog(0.12, "MediaInfo: reading supplemental properties...")
            mi = MediaInfoAnalyzer.analyze(path)
            if mi["ok"]:
                engines.append(mi["tool"])
            pv = pyav_probe(path) if av is not None else None
            if pv and pv["ok"]:
                engines.append("PyAV")
            primary, psrc = (fp, "FFprobe") if fp["ok"] else ((pv, "PyAV") if pv and pv["ok"] else (None, ""))
            if primary is None:
                W_.extend(fp["warnings"])
                if pv:
                    W_.extend(pv["warnings"])
                if not mi["ok"]:
                    W_.append("No extraction engine could parse this file. Install FFprobe/MediaInfo (startup prompt) - the file may also be corrupted or not a video.")
            need_cv = primary is None or not any(_num(s_.get("nb_frames")) for s_ in (primary["streams"] if primary else []) if s_.get("codec_type") == "video")
            cvp = cv2_probe(path) if (cv2 is not None and need_cv) else None
            mg = mutagen_probe(path) if mutagen is not None else None
            if mg:
                engines.append("Mutagen")
            if cvp and (cvp["width"] or cvp["frames"]):
                engines.append("OpenCV")
            fmt = dict(primary["format"]) if primary else {}
            streams = list(primary["streams"]) if primary else []
            chapters = list(primary["chapters"]) if primary else []
            pv_by_idx = {s["index"]: s for s in (pv["streams"] if pv and pv["ok"] else [])}
            tags = {str(k).lower(): v for k, v in (fmt.get("tags") or {}).items()}
            pvfmt = pv["format"] if pv and pv["ok"] else {}
            mg_ = mi["general"] if mi["ok"] else {}
            vids = [s for s in streams if s.get("codec_type") == "video" and not (s.get("disposition") or {}).get("attached_pic")]
            auds = [s for s in streams if s.get("codec_type") == "audio"]
            subs = [s for s in streams if s.get("codec_type") == "subtitle"]
            others = [s for s in streams if s.get("codec_type") not in ("video", "audio", "subtitle") or (s.get("disposition") or {}).get("attached_pic")]
            v0 = vids[0] if vids else {}
            mi_v, mi_a, mi_t = mi["video"], mi["audio"], mi["text"]

            # ---------- general ----------
            prog(0.25, "Building property tables...")
            dur = _num(fmt.get("duration")) or _num(pvfmt.get("duration")) or (_num(mg_.get("duration")) / 1000 if _num(mg_.get("duration")) else None) or _num(v0.get("duration")) or 0.0
            if not dur and mg and mg["info"].get("length"):
                dur = float(mg["info"]["length"])
            start = _num(fmt.get("start_time"))
            vfps = _fraction(v0.get("avg_frame_rate")) or _fraction(v0.get("r_frame_rate")) or (cvp or {}).get("fps") or _num(mi_v[0].get("frame_rate") if mi_v else None) or 0.0
            tot_frames = _num(v0.get("nb_frames")) or _num(mi_v[0].get("frame_count") if mi_v else None) or (cvp or {}).get("frames") or _num(pv_by_idx.get(v0.get("index"), {}).get("nb_frames"))
            frames_src = "FFprobe" if _num(v0.get("nb_frames")) else "MediaInfo" if (mi_v and _num(mi_v[0].get("frame_count"))) else "OpenCV" if (cvp or {}).get("frames") else "PyAV"
            est_frames = (round(dur * vfps), "estimated: duration × frame rate") if (not tot_frames and dur and vfps) else None
            fmt_name = fmt.get("format_name") or pvfmt.get("format_name")
            enc_date = mg_.get("encoded_date")
            created = tags.get("creation_time") or (v0.get("tags") or {}).get("creation_time") or tags.get("date")
            general = [
                ("Filename", fs["Filename"], "File system"), ("Full file path", fs["File Path"], "File system"),
                ("File extension", ext or NA, "File system"), ("MIME type", fs["MIME Type"], "File system"), ("File size", fs["File Size"], "File system"),
                _row("Container format", (fmt.get("format_long_name"), psrc), (mg_.get("format"), "MediaInfo"), (pvfmt.get("format_long_name"), "PyAV")),
                _row("Format name", (fmt_name, psrc), (pvfmt.get("format_name"), "PyAV")),
                _row("Format long name", (fmt.get("format_long_name"), psrc), (pvfmt.get("format_long_name"), "PyAV")),
                _row("Format profile", (mg_.get("format_profile"), "MediaInfo"), (mg_.get("commercial_name"), "MediaInfo")),
                _row("Duration", (dur, psrc if dur and _num(fmt.get("duration")) else "MediaInfo/PyAV/Mutagen"), fmt=_secs),
                _row("Overall bitrate", (fmt.get("bit_rate"), psrc), (mg_.get("overall_bit_rate"), "MediaInfo"), (pvfmt.get("bit_rate"), "PyAV"), fmt=_kbps),
                _row("Total frame count", (tot_frames and int(tot_frames), frames_src), (est_frames and f"{est_frames[0]} ({est_frames[1]})", "Derived"), fmt=lambda v: str(v)),
                _row("Start time", (start, psrc), (pvfmt.get("start_time"), "PyAV"), fmt=lambda v: f"{float(v):.6f} s"),
                _row("Encoded date", (enc_date, "MediaInfo"), (tags.get("encoded_date"), psrc)),
                _row("Tagged date", (mg_.get("tagged_date"), "MediaInfo")),
                _row("Creation timestamp (container tag)", (created, psrc)),
                ("File modification timestamp", fs["Modified"], "File system"), ("File creation timestamp (OS)", fs["Created"], "File system"),
                _row("Encoder", (tags.get("encoder"), psrc), (mg_.get("writing_library") or mg_.get("encoded_library"), "MediaInfo"), ((v0.get("tags") or {}).get("encoder"), psrc)),
                _row("Writing application", (mg_.get("writing_application") or mg_.get("encoded_application"), "MediaInfo"), (tags.get("writing_application") or tags.get("encoding_tool"), psrc)),
                ("Container metadata tags", f"{len(tags)} tag(s)" if tags else "0 tags (container exposes none)", psrc or "—"),
                ("Chapters", str(len(chapters)) if chapters else "0", psrc or "—"),
            ]

            # ---------- streams ----------
            nstreams, vrows, arows, srows = [], [], [], []
            for n, s in enumerate(vids):
                m = mi_v[n] if n < len(mi_v) else {}
                p = pv_by_idx.get(s.get("index"), {})
                stg = s.get("tags") or {}
                w, h = int(s.get("width") or 0) or int(m.get("width") or 0) or int(p.get("width") or 0) or ((cvp or {}).get("width") if n == 0 else 0) or 0, \
                       int(s.get("height") or 0) or int(m.get("height") or 0) or int(p.get("height") or 0) or ((cvp or {}).get("height") if n == 0 else 0) or 0
                avg, nom = _fraction(s.get("avg_frame_rate")), _fraction(s.get("r_frame_rate"))
                pix = s.get("pix_fmt") or p.get("pix_fmt")
                par = s.get("sample_aspect_ratio")
                dar = s.get("display_aspect_ratio") or m.get("display_aspect_ratio") or (aspect_str(w, h).split(" ")[0] if w and h else None)
                rot = stg.get("rotate")
                for sd in s.get("side_data_list") or []:
                    if "rotation" in sd:
                        rot = sd["rotation"]
                nb = _num(s.get("nb_frames")) or _num(m.get("frame_count")) or ((cvp or {}).get("frames") if n == 0 else None)
                if avg and nom and abs(avg - nom) / nom > 0.01:
                    vfr = f"Variable frame rate indicated (average {avg:.3f} vs nominal {nom:.3f} fps)"
                elif str(m.get("frame_rate_mode", "")).upper().startswith("VFR"):
                    vfr = "Variable (MediaInfo: VFR)"
                elif avg and nom:
                    vfr = "Constant (average equals nominal rate)"
                else:
                    vfr = None
                bitrate = s.get("bit_rate") or stg.get("BPS") or stg.get("BPS-eng") or m.get("bit_rate") or p.get("bit_rate")
                lvl = s.get("level")
                lvl_txt = None
                if lvl not in (None, "", -99, "-99") and _num(lvl):
                    lvl_txt = f"{int(lvl)} ({int(lvl) / 10:.1f})" if s.get("codec_name") == "h264" else f"{int(lvl)} ({int(lvl) / 30:.1f})" if s.get("codec_name") == "hevc" else str(lvl)
                title = f"Video Stream #{s.get('index', n)} – {s.get('codec_name', '?')}"
                rows = [
                    ("Stream index", str(s.get("index", n)), psrc),
                    _row("Codec name", (s.get("codec_name"), psrc), (p.get("codec_name"), "PyAV"), (m.get("format"), "MediaInfo")),
                    _row("Codec long name", (s.get("codec_long_name"), psrc), (p.get("codec_long_name"), "PyAV")),
                    _row("Codec ID / tag", (s.get("codec_tag_string"), psrc), (m.get("codec_id"), "MediaInfo")),
                    _row("Codec profile", (s.get("profile"), psrc), (p.get("profile"), "PyAV"), (m.get("format_profile"), "MediaInfo")),
                    _row("Codec level", (lvl_txt, psrc), (m.get("format_level"), "MediaInfo")),
                    _row("Width", (w, psrc if s.get("width") else "MediaInfo/PyAV/OpenCV"), fmt=lambda v: f"{int(v)} px"),
                    _row("Height", (h, psrc if s.get("height") else "MediaInfo/PyAV/OpenCV"), fmt=lambda v: f"{int(v)} px"),
                    _row("Resolution", (f"{w} x {h}" if w and h else None, psrc if s.get("width") else "MediaInfo/PyAV/OpenCV")),
                    _row("Display aspect ratio", (dar, psrc if s.get("display_aspect_ratio") else "MediaInfo/derived")),
                    _row("Pixel aspect ratio", (par, psrc), (m.get("pixel_aspect_ratio"), "MediaInfo")),
                    _row("Frame rate (nominal)", (nom, psrc), (m.get("frame_rate"), "MediaInfo"), ((cvp or {}).get("fps") if n == 0 else None, "OpenCV"), fmt=lambda v: f"{float(v):.3f} fps"),
                    _row("Average frame rate", (avg, psrc), (_fraction(p.get("avg_frame_rate")), "PyAV"), fmt=lambda v: f"{float(v):.3f} fps"),
                    _row("Real (base) frame rate", (nom, psrc), (_fraction(p.get("r_frame_rate")), "PyAV"), fmt=lambda v: f"{float(v):.3f} fps"),
                    _row("Variable frame rate indicator", (vfr, "FFprobe/MediaInfo (derived)")),
                    _row("Bitrate", (bitrate, psrc if s.get("bit_rate") else "Stream tag/MediaInfo/PyAV"), fmt=_kbps),
                    _row("Pixel format", (pix, psrc)),
                    _row("Bit depth", (s.get("bits_per_raw_sample"), psrc), (m.get("bit_depth"), "MediaInfo"), (_depth_from_pix(pix), "Derived from pixel format"), fmt=lambda v: f"{int(float(v))} bit"),
                    _row("Color space", (s.get("color_space"), psrc), (m.get("matrix_coefficients"), "MediaInfo"), (m.get("color_space"), "MediaInfo")),
                    _row("Color primaries", (s.get("color_primaries"), psrc), (m.get("colour_primaries") or m.get("color_primaries"), "MediaInfo")),
                    _row("Transfer characteristics", (s.get("color_transfer"), psrc), (m.get("transfer_characteristics"), "MediaInfo")),
                    _row("Color range", (s.get("color_range"), psrc), (m.get("colour_range") or m.get("color_range"), "MediaInfo")),
                    _row("Chroma subsampling", (m.get("chroma_subsampling"), "MediaInfo"), (_chroma(pix), "Derived from pixel format")),
                    _row("Scan type", (s.get("field_order"), psrc), (m.get("scan_type"), "MediaInfo")),
                    _row("Frame count", (nb and int(nb), psrc if _num(s.get("nb_frames")) else "MediaInfo/OpenCV"), fmt=lambda v: f"{int(float(v)):,}"),
                    _row("Rotation", (f"{rot}°" if rot is not None else None, psrc), (m.get("rotation"), "MediaInfo"), ("0° (no rotation metadata present)", "Derived")),
                    _row("Stream duration", (s.get("duration"), psrc), (p.get("duration"), "PyAV"), (_num(m.get("duration")) / 1000 if _num(m.get("duration")) else None, "MediaInfo"), fmt=_secs),
                    _row("Start time", (s.get("start_time"), psrc), (p.get("start_time"), "PyAV"), fmt=lambda v: f"{float(v):.6f} s"),
                    _row("Time base", (s.get("time_base"), psrc), (p.get("time_base"), "PyAV")),
                    _row("Language", (stg.get("language"), psrc), (m.get("language"), "MediaInfo")),
                ]
                vrows.append({"title": title, "rows": rows})
                nstreams.append({"index": s.get("index", n), "type": "video", "codec": s.get("codec_name") or "?", "start": _num(s.get("start_time")), "duration": _num(s.get("duration")),
                                 "bitrate": _num(bitrate), "fps_nom": nom or None, "fps_avg": avg or None, "width": w, "height": h, "nb_frames": nb, "pix_fmt": pix,
                                 "channels": None, "sample_rate": None, "language": stg.get("language"), "default": bool((s.get("disposition") or {}).get("default")), "forced": False})
            for n, s in enumerate(auds):
                m = mi_a[n] if n < len(mi_a) else {}
                p = pv_by_idx.get(s.get("index"), {})
                stg = s.get("tags") or {}
                mgi = mg["info"] if mg and len(auds) == 1 and not vids else {}
                ch = s.get("channels") or p.get("channels") or m.get("channel_s") or mgi.get("channels")
                sr = s.get("sample_rate") or p.get("sample_rate") or m.get("sampling_rate") or mgi.get("sample_rate")
                bitrate = s.get("bit_rate") or stg.get("BPS") or stg.get("BPS-eng") or m.get("bit_rate") or mgi.get("bitrate")
                disp = s.get("disposition") or {}
                rows = [
                    ("Stream index", str(s.get("index", n)), psrc),
                    _row("Audio codec", (s.get("codec_name"), psrc), (p.get("codec_name"), "PyAV"), (m.get("format"), "MediaInfo"), (mgi.get("codec"), "Mutagen")),
                    _row("Codec long name", (s.get("codec_long_name"), psrc), (p.get("codec_long_name"), "PyAV")),
                    _row("Codec profile", (s.get("profile"), psrc), (m.get("format_profile"), "MediaInfo"), (p.get("profile"), "PyAV")),
                    _row("Sample rate", (sr, psrc if s.get("sample_rate") else "MediaInfo/PyAV/Mutagen"), fmt=lambda v: f"{int(float(str(v).split()[0]))} Hz"),
                    _row("Bitrate", (bitrate, psrc if s.get("bit_rate") else "Stream tag/MediaInfo/Mutagen"), fmt=_kbps),
                    _row("Channel count", (ch, psrc if s.get("channels") else "PyAV/MediaInfo/Mutagen")),
                    _row("Channel layout", (s.get("channel_layout"), psrc), (p.get("channel_layout"), "PyAV"), (m.get("channel_layout"), "MediaInfo")),
                    _row("Bit depth", (s.get("bits_per_raw_sample") or s.get("bits_per_sample"), psrc), (m.get("bit_depth"), "MediaInfo"), (mgi.get("bits_per_sample"), "Mutagen"), fmt=lambda v: f"{int(float(v))} bit"),
                    _row("Language", (stg.get("language"), psrc), (m.get("language"), "MediaInfo")),
                    _row("Audio duration", (s.get("duration"), psrc), (p.get("duration"), "PyAV"), (_num(m.get("duration")) / 1000 if _num(m.get("duration")) else None, "MediaInfo"), (mgi.get("length"), "Mutagen"), fmt=_secs),
                    _row("Start time", (s.get("start_time"), psrc), fmt=lambda v: f"{float(v):.6f} s"),
                    _row("Encoder information", (stg.get("encoder"), psrc), (m.get("writing_library") or m.get("encoded_library_name"), "MediaInfo"), (stg.get("handler_name") if str(stg.get("handler_name", "")).lower() not in HANDLER_DEFAULTS else None, psrc)),
                    ("Default track", "Yes" if disp.get("default") else "No", psrc), ("Time base", s.get("time_base") or NA, psrc),
                ]
                arows.append({"title": f"Audio Stream #{s.get('index', n)} – {s.get('codec_name', '?')}", "rows": rows})
                nstreams.append({"index": s.get("index", n), "type": "audio", "codec": s.get("codec_name") or "?", "start": _num(s.get("start_time")), "duration": _num(s.get("duration")),
                                 "bitrate": _num(bitrate), "fps_nom": None, "fps_avg": None, "width": 0, "height": 0, "nb_frames": _num(s.get("nb_frames")), "pix_fmt": None,
                                 "channels": int(_num(ch, 0) or 0), "sample_rate": int(_num(sr, 0) or 0), "language": stg.get("language"), "default": bool(disp.get("default")), "forced": False})
            for n, s in enumerate(subs):
                m = mi_t[n] if n < len(mi_t) else {}
                stg = s.get("tags") or {}
                disp = s.get("disposition") or {}
                rows = [
                    ("Stream index", str(s.get("index", n)), psrc),
                    _row("Subtitle codec", (s.get("codec_name"), psrc), (m.get("format"), "MediaInfo")),
                    _row("Subtitle format", (s.get("codec_long_name"), psrc), (m.get("codec_id"), "MediaInfo")),
                    _row("Subtitle language", (stg.get("language"), psrc), (m.get("language"), "MediaInfo")),
                    _row("Title", (stg.get("title"), psrc), (m.get("title"), "MediaInfo")),
                    ("Default subtitle", "Yes" if disp.get("default") else "No", psrc),
                    ("Forced subtitle", "Yes" if disp.get("forced") else "No", psrc),
                    ("Hearing impaired", "Yes" if disp.get("hearing_impaired") else "No", psrc),
                    _row("Start time", (s.get("start_time"), psrc), fmt=lambda v: f"{float(v):.6f} s"),
                ]
                srows.append({"title": f"Subtitle Stream #{s.get('index', n)} – {s.get('codec_name', '?')}", "rows": rows})
                nstreams.append({"index": s.get("index", n), "type": "subtitle", "codec": s.get("codec_name") or "?", "start": _num(s.get("start_time")), "duration": _num(s.get("duration")),
                                 "bitrate": None, "fps_nom": None, "fps_avg": None, "width": 0, "height": 0, "nb_frames": None, "pix_fmt": None, "channels": None, "sample_rate": None,
                                 "language": stg.get("language"), "default": bool(disp.get("default")), "forced": bool(disp.get("forced"))})
            for s in others:
                nstreams.append({"index": s.get("index"), "type": "attachment" if (s.get("disposition") or {}).get("attached_pic") else s.get("codec_type", "data"), "codec": s.get("codec_name") or "?",
                                 "start": _num(s.get("start_time")), "duration": _num(s.get("duration")), "bitrate": None, "fps_nom": None, "fps_avg": None, "width": 0, "height": 0,
                                 "nb_frames": None, "pix_fmt": None, "channels": None, "sample_rate": None, "language": None, "default": False, "forced": False})

            # ---------- embedded metadata ----------
            emb = OrderedDict()
            key_rows = OrderedDict()

            def tagv(*names):
                for n_ in names:
                    for src_tags, src in ((tags, psrc), ({str(k).lower(): v for k, v in (v0.get("tags") or {}).items()}, psrc), ({k: v for k, v in (mg["tags"] if mg else {}).items()}, "Mutagen")):
                        for k, v in src_tags.items():
                            if k.lower() == n_.lower() and not _missing(v):
                                return v, src
                return None, ""
            gps = None
            for k in ("location", "com.apple.quicktime.location.iso6709", "location-eng", "gps", "©xyz", "xyz"):
                v, src = tagv(k)
                if v and parse_iso6709(v):
                    gps = (parse_iso6709(v), src, v)
                    break
            for label, names in (("Title", ("title",)), ("Author", ("author", "composer")), ("Artist", ("artist", "©art", "performer")), ("Album", ("album", "©alb")),
                                 ("Copyright", ("copyright", "©cpy")), ("Description", ("description", "synopsis", "©des", "desc")), ("Comment", ("comment", "©cmt")),
                                 ("Encoder", ("encoder", "©too", "encoding_tool")), ("Creation time", ("creation_time", "date", "©day"))):
                v, src = tagv(*names)
                key_rows[label] = (safe_str(v, 300), src) if v else (NA, "—")
            key_rows["GPS coordinates"] = (f"{gps[0][0]}, {gps[0][1]}  (raw: {gps[2]})", gps[1]) if gps else (NA, "—")
            if gps:
                rec["gps"] = gps[0]
            emb["Key Embedded Properties"] = OrderedDict((k, v) for k, (v, _) in key_rows.items())
            emb["Key Embedded Properties (source)"] = OrderedDict((k, s_) for k, (_, s_) in key_rows.items())
            if fmt.get("tags"):
                emb["Container Tags"] = OrderedDict((k, safe_str(v)) for k, v in fmt["tags"].items())
            for s in streams:
                if s.get("tags"):
                    emb[f"Stream #{s.get('index')} Tags ({s.get('codec_type')})"] = OrderedDict((k, safe_str(v)) for k, v in s["tags"].items())
            if mg and mg["tags"]:
                emb["Mutagen Tags"] = OrderedDict(mg["tags"])
            if mi["ok"]:
                extra_g = OrderedDict((k, safe_str(v)) for k, v in mg_.items() if k in ("title", "movie_name", "performer", "album", "recorded_date", "encoded_date", "tagged_date",
                                                                                      "writing_application", "writing_library", "comment", "copyright", "description", "file_creation_date",
                                                                                      "file_last_modification_date", "internet_media_type", "format_profile", "codec_id", "other_format"))
                if extra_g:
                    emb["MediaInfo General"] = extra_g
            if chapters:
                emb["Chapters"] = OrderedDict((f"Chapter {i + 1}", f"{c.get('start_time')} – {c.get('end_time')}  {(c.get('tags') or {}).get('title', '')}") for i, c in enumerate(chapters))

            # ---------- record fill ----------
            S = rec["summary"]
            vr = {r[0]: r for r in (vrows[0]["rows"] if vrows else [])}
            ar = {r[0]: r for r in (arows[0]["rows"] if arows else [])}
            tot_br = _num(fmt.get("bit_rate")) or _num(mg_.get("overall_bit_rate")) or 0.0
            S["Filename"], S["Extension"], S["MIME Type"], S["File Size"] = fs["Filename"], ext, fs["MIME Type"], fs["File Size"]
            S["Container"] = (fmt.get("format_long_name") or mg_.get("format") or pvfmt.get("format_long_name") or NA)
            S["Duration"] = fmt_duration(dur) if dur else NA
            S["Duration (s)"] = round(dur, 3)
            S["Start Time (num)"] = start or 0.0
            S["Overall Bitrate"] = f"{tot_br / 1000:,.0f} kb/s" if tot_br else NA
            S["Bitrate (num)"] = tot_br
            S["Video Codec"] = (v0.get("codec_name") or (pv_by_idx.get(v0.get("index"), {}) or {}).get("codec_name") or (mi_v[0].get("format") if mi_v else None) or NA) if (vids or mi_v) else NA
            S["Resolution"] = f"{nstreams[0]['width']} x {nstreams[0]['height']}" if vids and nstreams and nstreams[0]["width"] else NA
            S["Width"], S["Height"] = (nstreams[0]["width"], nstreams[0]["height"]) if vids and nstreams else (0, 0)
            S["Aspect Ratio"] = vr.get("Display aspect ratio", (0, NA))[1]
            S["Frame Rate"] = f"{vfps:.3f} fps" if vfps else NA
            S["Frame Rate (num)"] = round(vfps, 3)
            S["Pixel Format"] = vr.get("Pixel format", (0, NA))[1]
            S["Color Space"] = vr.get("Color space", (0, NA))[1]
            S["Audio Codec"] = (auds[0].get("codec_name") or NA) if auds else (mi_a[0].get("format") if mi_a else "None (no audio stream)")
            S["Audio Channels"] = ar.get("Channel count", (0, NA))[1] if arows else NA
            S["Sample Rate"] = ar.get("Sample rate", (0, NA))[1] if arows else NA
            S["Video Streams"], S["Audio Streams"], S["Subtitle Streams"] = len(vids), len(auds), len(subs)
            S["Total Streams"] = len(streams) or (len(mi_v) + len(mi_a) + len(mi_t))
            S["Creation Time"] = created or NA
            S["Encoder"] = general[18][1] if len(general) > 18 else NA
            S["GPS"] = f"{rec['gps'][0]}, {rec['gps'][1]}" if rec["gps"] else "None"
            md = rec["metadata"]
            md["File System"] = OrderedDict((k, v) for k, v in fs.items() if k in ("File Path", "Created", "Modified", "Accessed", "Permissions"))
            md["General Information"] = OrderedDict((r[0], r[1]) for r in general if not _is_na(r))
            for grp in (vrows, arows, srows):
                for g in grp:
                    md[g["title"]] = OrderedDict((r[0], r[1]) for r in g["rows"] if not _is_na(r))
            for k, v in emb.items():
                if not k.endswith("(source)"):
                    md[f"Tags: {k}"] = OrderedDict((a, b) for a, b in v.items() if b != NA)
            for k in [k for k, v in md.items() if not v]:
                md.pop(k)
            props_found = sum(1 for r in general if not _is_na(r)) + sum(1 for g in vrows + arows + srows for r in g["rows"] if not _is_na(r)) + sum(len(v) for k, v in emb.items() if not k.endswith("(source)") and k != "Key Embedded Properties")
            S["Metadata Properties"] = props_found
            ex = rec["extra"]
            ex.update({"general": general, "video_streams": vrows, "audio_streams": arows, "subtitle_streams": srows, "embedded": emb, "embedded_src": key_rows,
                       "nstreams": nstreams, "engines": engines, "frames": [], "keyframes": [], "frame_table": [], "chapters": len(chapters), "container_tags": dict(tags),
                       "vfps": vfps, "dur": dur})
            ex["streams"] = nstreams
            ex["timestamps"] = [("Container creation_time", created or "(absent)"), ("Encoded date (MediaInfo)", enc_date or "(absent)"), ("File modified", fs["Modified"]),
                                ("File created / changed (OS)", fs["Created"]), ("File accessed", fs["Accessed"])]
            ct = parse_dt(created)
            if ct:
                ex["timestamps"].append(("Delta (file modified − creation_time)", str(dt.datetime.fromtimestamp(st.st_mtime) - ct)))

            # ---------- completeness ----------
            checks = OrderedDict([("Container format", not _is_na(general[5])), ("Duration", not _is_na(general[9])), ("Overall bitrate", not _is_na(general[10])),
                                  ("Video codec", bool(vids and not _is_na(vr["Codec name"]))), ("Resolution", bool(vids and not _is_na(vr["Resolution"]))),
                                  ("Frame rate", bool(vids and not _is_na(vr["Frame rate (nominal)"]))), ("Pixel format", bool(vids and not _is_na(vr["Pixel format"]))),
                                  ("Color information", bool(vids and not _is_na(vr["Color space"]))), ("Audio codec", bool(arows and not _is_na(ar["Audio codec"]))),
                                  ("Creation time", not _is_na(general[15])), ("Encoder", not _is_na(general[18])), ("Writing application", not _is_na(general[19])),
                                  ("Title", key_rows["Title"][0] != NA), ("GPS", bool(rec["gps"]))])
            rec["completeness"] = sum(checks.values()) / len(checks)
            rec["missing"] = [k + " (not exposed by this video)" for k, ok in checks.items() if not ok]
            ex["checks"] = dict(checks)

            # ---------- anomalies ----------
            rec["anomalies"] = cls.anomalies(rec, fs, st, fmt_name or "", primary is not None, fp, vids, auds, subs, streams, nstreams)
            if primary is None and not mi["ok"]:
                rec["error"] = "Could not parse the file with any available engine"

            # ---------- hashes ----------
            if with_hash:
                prog(0.35, "Hashing file (chunk based)...")
                rec["hashes"] = VideoHashAnalyzer.compute(path, cancel=cancel, progress=lambda f: prog(0.35 + 0.5 * f, f"Hashing {int(f * 100)}%"))
            # ---------- sample frames (cheap: seeks, no full decode) ----------
            ex["tmpdir"] = None
            if sample_frames and (primary or cvp) and dur and (find_tool("ffmpeg") or cv2 is not None):
                try:
                    tmp = tempfile.mkdtemp(prefix="mvx_vid_")
                    ex["tmpdir"] = tmp
                    prog(0.88, "Extracting sample frames...")
                    off = start or 0.0   # e.g. MPEG-TS streams start at a non-zero timestamp
                    ex["frames"] = VideoFrameAnalyzer.extract(path, [t_ + off for t_ in VideoFrameAnalyzer.sample_times(dur, sample_frames)], tmp, "sample", (S["Width"], S["Height"]), cancel=cancel)
                    if ex["frames"]:
                        engines.append("FFmpeg/OpenCV (frames)")
                    else:
                        W_.append("No sample frames could be decoded (corrupted/truncated video data or unsupported codec).")
                except Cancelled:
                    raise
                except Exception as e:
                    W_.append(f"Sample frame extraction failed: {e}")
            elif sample_frames and not (find_tool("ffmpeg") or cv2 is not None):
                W_.append("FFmpeg and OpenCV are both unavailable - frame extraction is disabled.")
            rec["extra"]["engines"] = list(dict.fromkeys(engines))
            S["Extraction Engines"] = ", ".join(rec["extra"]["engines"]) or "none"
            if not rec["extra"]["engines"] and not (find_tool("ffprobe") or MediaInfoAnalyzer.available() or av is not None):
                W_.append("No analysis engine (FFprobe, MediaInfo or PyAV) is installed - use the dependency installer or set tool paths in Settings.")
            prog(1.0, "Done")
        except Cancelled:
            raise
        except Exception as e:
            rec["error"] = str(e)
            rec["warnings"].append(f"Extraction failure: {e}")
            LOG.error("Video analysis failed for %s: %s\n%s", path, e, traceback.format_exc())
        return rec

    # ------------------------------------------------------------------ anomalies
    @staticmethod
    def anomalies(rec, fs, st, fmt_name, parsed, fp, vids, auds, subs, streams, ns):
        A = []
        S = rec["summary"]
        ext = Path(rec["path"]).suffix.lower()
        if not parsed:
            A.append(("warning", "Container could not be parsed by the available engines - the file may be corrupted, truncated or not a video."))
            return A
        dur = S.get("Duration (s)") or 0
        if not dur:
            A.append(("warning", "Duration is missing or zero - the container header may be incomplete."))
        if not vids:
            A.append(("warning", "No decodable video stream was found in a file with a video extension." if ext in VIDEO_EXTS else "No video stream present."))
        if not auds:
            A.append(("info", "No audio stream present (the video is silent)."))
        if len(vids) > 1:
            A.append(("info", f"{len(vids)} video streams present."))
        # --- stream validity
        for s in ns:
            if s["type"] == "video":
                if not s["width"] or not s["height"]:
                    A.append(("warning", f"Video stream #{s['index']}: width/height missing or zero (incomplete stream properties)."))
                if s["codec"] in ("?", "", None):
                    A.append(("warning", f"Video stream #{s['index']}: codec could not be identified."))
                nom, avg = s["fps_nom"], s["fps_avg"]
                f = nom or avg
                if not f:
                    A.append(("warning", f"Video stream #{s['index']}: frame rate is missing or zero."))
                else:
                    if f < 1 or f > 240:
                        A.append(("warning", f"Video stream #{s['index']}: unusual frame rate {f:.3f} fps."))
                    elif not any(abs(f - x) / x < 0.005 for x in STD_FPS):
                        A.append(("info", f"Video stream #{s['index']}: non-standard frame rate {f:.3f} fps (common for screen captures, game capture or converted footage)."))
                    if nom and avg and abs(nom - avg) / nom > 0.01:
                        A.append(("info", f"Video stream #{s['index']}: average ({avg:.3f}) and nominal ({nom:.3f}) frame rates differ - variable frame rate content."))
                nb = s["nb_frames"]
                if nb and f and s["duration"] and abs(nb - s["duration"] * f) / max(1, nb) > 0.05 and not (nom and avg and abs(nom - avg) / nom > 0.01):
                    A.append(("info", f"Video stream #{s['index']}: frame count ({int(nb)}) differs from duration × frame rate ({s['duration'] * f:.0f}) by more than 5%."))
            elif s["type"] == "audio":
                if not s["sample_rate"]:
                    A.append(("warning", f"Audio stream #{s['index']}: sample rate missing or zero."))
                if not s["channels"]:
                    A.append(("warning", f"Audio stream #{s['index']}: channel count missing or zero."))
        # --- timing consistency
        sd = [x["duration"] for x in ns if x["duration"] and x["type"] in ("video", "audio")]
        if dur and sd and abs(max(sd) - dur) > max(1.0, 0.05 * dur):
            A.append(("warning", f"Container duration ({dur:.2f}s) differs from the longest stream duration ({max(sd):.2f}s) - inconsistent stream information."))
        vs = [x["start"] for x in ns if x["type"] == "video" and x["start"] is not None]
        au = [x["start"] for x in ns if x["type"] == "audio" and x["start"] is not None]
        if vs and au and abs(vs[0] - au[0]) > 0.5:
            A.append(("info", f"Audio and video streams start {abs(vs[0] - au[0]):.2f}s apart (possible A/V offset or edited timeline)."))
        # --- metadata & timestamps (informational - never labelled as manipulation)
        ct = parse_dt(S.get("Creation Time"))
        if ct:
            fm = dt.datetime.fromtimestamp(st.st_mtime)
            if ct > dt.datetime.now() + dt.timedelta(days=1):
                A.append(("warning", "Container creation_time is in the future."))
            elif fm < ct - dt.timedelta(days=1):
                A.append(("info", "File-system modified time precedes the container creation_time (can happen after copying between systems or timezone differences)."))
            elif (fm - ct).days > 30:
                A.append(("info", f"File was last modified {(fm - ct).days} days after the container creation_time (typical for copied or re-saved files)."))
        else:
            A.append(("info", "No creation_time tag is present (many cameras, editors and converters omit it)."))
        if _missing(rec["summary"].get("Encoder")) or rec["summary"].get("Encoder") == NA:
            A.append(("info", "No encoder tag is present."))
        low = str(S.get("Encoder", "")).lower()
        for hint in EDITOR_HINTS:
            if hint in low:
                A.append(("info", f"Encoder/tool string '{S.get('Encoder')}' indicates the tool that wrote this file (ordinary processing, not evidence of manipulation)."))
                break
        if rec["gps"]:
            A.append(("info", "Embedded GPS location present - privacy-sensitive."))
        if any(x["type"] == "video" and x["pix_fmt"] and x["pix_fmt"].endswith(("10le", "12le")) for x in ns):
            pass
        # --- container / codec compatibility
        fam = None
        for key in ("mov,mp4", "mp4", "matroska", "webm", "avi", "flv", "asf", "mpegts", "mpeg", "ogg"):
            if key in fmt_name.lower():
                fam = "mp4" if key.startswith("mov") else key
                break
        if "mov" in fmt_name.lower() and ext == ".mov":
            fam = "mov"
        if fam:
            if fam == "matroska" and ext == ".webm":
                fam = "webm"
            vset, aset = CONTAINER_VIDEO.get(fam), CONTAINER_AUDIO.get(fam)
            for s in ns:
                if s["type"] == "video" and vset is not None and s["codec"] not in vset and s["codec"] != "?":
                    A.append(("warning", f"Codec/container compatibility: video codec '{s['codec']}' is an uncommon match for the {fam} container (player support may vary)."))
                if s["type"] == "audio" and aset is not None and s["codec"] not in aset and s["codec"] != "?":
                    A.append(("warning", f"Codec/container compatibility: audio codec '{s['codec']}' is an uncommon match for the {fam} container (player support may vary)."))
            claimed = {".mp4": "mp4", ".m4v": "mp4", ".mov": "mov", ".avi": "avi", ".mkv": "matroska", ".webm": "webm", ".flv": "flv", ".wmv": "asf", ".mpg": "mpeg", ".mpeg": "mpeg", ".ts": "mpegts", ".3gp": "mp4"}.get(ext)
            if claimed and claimed != fam and not ({claimed, fam} <= {"mp4", "mov"}) and not ({claimed, fam} <= {"matroska", "webm"}):
                A.append(("warning", f"File extension '{ext}' suggests a {claimed} container but the file is a {fmt_name} container."))
        for s in ns:
            if s["type"] == "video" and s["width"] and (s["width"] % 2 or s["height"] % 2):
                A.append(("info", f"Video stream #{s['index']}: odd frame dimensions ({s['width']}×{s['height']}) - unusual for 4:2:0 content."))
        if fp.get("warnings") and fp.get("ok"):
            A.append(("warning", fp["warnings"][0]))
        if fs.get("File Size") and st.st_size < 2048:
            A.append(("warning", "File is extremely small for a video."))
        return A


# --------------------------------------------------------------------------
# File analysis
# --------------------------------------------------------------------------
SIGNATURES = [
    (b"%PDF-", 0, "PDF document", {".pdf"}, "application/pdf"),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG image", {".png"}, "image/png"),
    (b"\xff\xd8\xff", 0, "JPEG image", {".jpg", ".jpeg", ".jpe"}, "image/jpeg"),
    (b"GIF87a", 0, "GIF image", {".gif"}, "image/gif"),
    (b"GIF89a", 0, "GIF image", {".gif"}, "image/gif"),
    (b"BM", 0, "BMP image", {".bmp"}, "image/bmp"),
    (b"II*\x00", 0, "TIFF image (LE)", {".tif", ".tiff", ".cr2", ".nef", ".arw", ".dng"}, "image/tiff"),
    (b"MM\x00*", 0, "TIFF image (BE)", {".tif", ".tiff"}, "image/tiff"),
    (b"PK\x03\x04", 0, "ZIP container (ZIP/OOXML/JAR/APK/ODF)", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".odt", ".ods", ".odp", ".epub", ".xpi", ".whl", ".docm", ".xlsm", ".pptm", ".dotx", ".xltx", ".potx"}, "application/zip"),
    (b"PK\x05\x06", 0, "ZIP archive (empty)", {".zip"}, "application/zip"),
    (b"\x1f\x8b\x08", 0, "GZIP compressed", {".gz", ".tgz"}, "application/gzip"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive", {".7z"}, "application/x-7z-compressed"),
    (b"Rar!\x1a\x07", 0, "RAR archive", {".rar"}, "application/vnd.rar"),
    (b"BZh", 0, "BZIP2 compressed", {".bz2"}, "application/x-bzip2"),
    (b"\xfd7zXZ\x00", 0, "XZ compressed", {".xz"}, "application/x-xz"),
    (b"MZ", 0, "Windows PE executable (EXE/DLL/SYS)", {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl"}, "application/vnd.microsoft.portable-executable"),
    (b"\x7fELF", 0, "ELF executable", {".so", ".elf", ".bin", ".o", ""}, "application/x-executable"),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O executable", {".dylib", ""}, "application/x-mach-binary"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "OLE2 compound file (DOC/XLS/PPT/MSI)", {".doc", ".xls", ".ppt", ".msi", ".msg", ".dot"}, "application/x-ole-storage"),
    (b"{\\rtf", 0, "Rich Text Format", {".rtf"}, "application/rtf"),
    (b"SQLite format 3\x00", 0, "SQLite database", {".db", ".sqlite", ".sqlite3"}, "application/vnd.sqlite3"),
    (b"ID3", 0, "MP3 audio (ID3v2)", {".mp3"}, "audio/mpeg"),
    (b"OggS", 0, "Ogg container", {".ogg", ".oga", ".ogv", ".opus"}, "audio/ogg"),
    (b"fLaC", 0, "FLAC audio", {".flac"}, "audio/flac"),
    (b"\x1aE\xdf\xa3", 0, "Matroska/WebM", {".mkv", ".webm", ".mka"}, "video/x-matroska"),
    (b"ftyp", 4, "ISO Base Media (MP4/MOV/M4A/HEIC/3GP)", {".mp4", ".mov", ".m4v", ".m4a", ".3gp", ".heic", ".heif", ".avif"}, "video/mp4"),
    (b"ustar", 257, "TAR archive", {".tar"}, "application/x-tar"),
    (b"\x00\x00\x01\xba", 0, "MPEG program stream", {".mpg", ".mpeg"}, "video/mpeg"),
    (b"FLV\x01", 0, "Flash Video", {".flv"}, "video/x-flv"),
    (b"0&\xb2u\x8ef\xcf\x11", 0, "ASF/WMV/WMA", {".wmv", ".wma", ".asf"}, "video/x-ms-wmv"),
    (b"<?xml", 0, "XML document", {".xml", ".svg", ".xhtml", ".rss", ".plist", ".xsd", ".html"}, "application/xml"),
    (b"<!DOCTYPE html", 0, "HTML document", {".html", ".htm"}, "text/html"),
    (b"<html", 0, "HTML document", {".html", ".htm"}, "text/html"),
    (b"#!", 0, "Script (shebang)", {".sh", ".py", ".pl", ".rb", ""}, "text/x-script"),
]
TEXT_EXTS = {".txt", ".py", ".c", ".h", ".cpp", ".hpp", ".java", ".html", ".htm", ".xml", ".json", ".csv", ".log",
             ".md", ".js", ".css", ".ini", ".cfg", ".yml", ".yaml", ".sh", ".bat", ".ps1", ".rtf", ".tsv"}
OOXML_EXTS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotx", ".xltx", ".potx"}
FILE_EXTS = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".txt", ".rtf", ".zip", ".tar", ".gz", ".tgz", ".exe",
             ".dll", ".py", ".c", ".cpp", ".java", ".html", ".htm", ".xml", ".json", ".csv", ".log"}


def detect_signature(head: bytes):
    """Return (label, expected_exts, mime, matched_hex) for a file header."""
    if head[4:12] == b"ftypheic" or head[4:12] in (b"ftypmif1", b"ftypheix"):
        return "HEIF/HEIC image", {".heic", ".heif"}, "image/heic", head[:12].hex(" ")
    if head[:4] == b"RIFF" and len(head) >= 12:
        sub = head[8:12]
        lab = {b"WEBP": ("WebP image", {".webp"}, "image/webp"), b"WAVE": ("WAV audio", {".wav"}, "audio/wav"),
               b"AVI ": ("AVI video", {".avi"}, "video/x-msvideo")}.get(sub, ("RIFF container", set(), "application/octet-stream"))
        return lab[0], lab[1], lab[2], head[:12].hex(" ")
    for sig, off, label, exts, mime in SIGNATURES:
        if head[off:off + len(sig)] == sig:
            return label, exts, mime, head[off:off + len(sig)].hex(" ")
    return "Unknown / plain text (no signature)", set(), "", ""


def hexdump(data: bytes, offset=0, width=16):
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset + i:08x}  {hx:<{width * 3}} |{asc}|")
    return "\n".join(lines)


def _xml_props(xml_bytes):
    out = OrderedDict()
    try:
        root = ET.fromstring(xml_bytes)
        for ch in root.iter():
            tag = ch.tag.split("}")[-1]
            if ch is root or list(ch):
                continue
            if (ch.text or "").strip():
                out[tag] = ch.text.strip()
    except Exception:
        pass
    return out


def read_ooxml_props(path):
    """Return OrderedDict(core, app, custom) property dicts from an OOXML package."""
    res = OrderedDict()
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        if "docProps/core.xml" in names:
            res["core"] = _xml_props(z.read("docProps/core.xml"))
        if "docProps/app.xml" in names:
            res["app"] = _xml_props(z.read("docProps/app.xml"))
        if "docProps/custom.xml" in names:
            try:
                root = ET.fromstring(z.read("docProps/custom.xml"))
                c = OrderedDict()
                for p in root:
                    vals = [x.text for x in p if x.text]
                    c[p.attrib.get("name", "?")] = vals[0] if vals else ""
                res["custom"] = c
            except Exception:
                pass
    return res


def pe_info(data: bytes):
    """Minimal PE header parser (no execution)."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    pe = struct.unpack("<I", data[0x3C:0x40])[0]
    if data[pe:pe + 4] != b"PE\x00\x00":
        return None
    machine, nsec, ts, _, _, osz, chars = struct.unpack("<HHIIIHH", data[pe + 4:pe + 24])
    opt = pe + 24
    magic = struct.unpack("<H", data[opt:opt + 2])[0]
    plus = magic == 0x20B
    entry = struct.unpack("<I", data[opt + 16:opt + 20])[0]
    subsys = struct.unpack("<H", data[opt + 68:opt + 70])[0]
    dd_off = opt + (112 if plus else 96)
    sec_size = struct.unpack("<I", data[dd_off + 4 * 8 + 4:dd_off + 4 * 8 + 8])[0] if len(data) > dd_off + 40 else 0
    secs = []
    so = opt + osz
    for i in range(min(nsec, 96)):
        e = data[so + i * 40:so + i * 40 + 40]
        if len(e) < 40:
            break
        name = e[:8].rstrip(b"\x00").decode("latin-1")
        vsize, vaddr, rsize, rptr = struct.unpack("<IIII", e[8:24])
        ent = HashAnalyzer.entropy(data[rptr:rptr + min(rsize, 1_000_000)]) if rsize else 0.0
        secs.append((name, vsize, rsize, ent))
    machines = {0x14c: "x86 (i386)", 0x8664: "x64 (AMD64)", 0x1c0: "ARM", 0xaa64: "ARM64", 0x200: "IA-64"}
    subs = {1: "Native", 2: "Windows GUI", 3: "Windows Console", 9: "Windows CE GUI", 10: "EFI Application"}
    return {"machine": machines.get(machine, hex(machine)), "sections": nsec, "timestamp": ts, "is_dll": bool(chars & 0x2000),
            "format": "PE32+" if plus else "PE32", "entry": entry, "subsystem": subs.get(subsys, str(subsys)),
            "signed": sec_size > 0, "section_list": secs}


class FileAnalyzer:
    @classmethod
    def analyze(cls, path, cancel=None, progress=None, with_hash=True):
        rec = new_record("file", path)
        try:
            validate_path(path)
            p = Path(path)
            if p.is_dir():
                raise ValueError("Path is a directory - use the Folder module.")
            fs, st = fs_info(path)
            rec["fs"] = fs
            ext = p.suffix.lower()
            md = rec["metadata"]
            with open(path, "rb") as f:
                head = f.read(4096)
            label, expected, smime, magic = detect_signature(head)
            S = rec["summary"]
            S.update(fs)
            S["Detected Type"] = label
            S["Signature (magic bytes)"] = magic or "(none)"
            S["Magic bytes (first 16)"] = head[:16].hex(" ")
            if smime:
                S["MIME (by signature)"] = smime
            md["File System"] = OrderedDict((k, v) for k, v in fs.items() if k in ("File Path", "Created", "Modified", "Accessed", "Permissions"))
            md["Signature"] = OrderedDict([("Detected Type", label), ("Magic Bytes", magic or "(none)"), ("Expected Extensions", ", ".join(sorted(expected)) or "n/a"), ("Actual Extension", ext or "(none)")])
            A = rec["anomalies"]
            is_text = False
            if label.startswith("Unknown"):
                sample = head
                is_text = b"\x00" not in sample and (ext in TEXT_EXTS or cls._looks_text(sample))
                if ext in TEXT_EXTS and not is_text and st.st_size > 0:
                    A.append(("warning", f"File has text extension '{ext}' but content looks binary."))
            elif expected and ext not in expected:
                sev = "critical" if ext in (".txt", ".jpg", ".png", ".pdf", ".doc", ".docx", ".xlsx", ".csv", ".log") or label.startswith("Windows PE") else "warning"
                A.append((sev, f"Extension '{ext}' does not match detected signature ({label})."))
            if label.startswith("Windows PE") and ext not in (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl"):
                A.append(("critical", "Executable content disguised under a non-executable extension."))
            if st.st_size == 0:
                A.append(("warning", "File is empty (0 bytes)."))
            structure = []
            # ---- format specific ----
            try:
                if label.startswith("PDF") or ext == ".pdf":
                    cls._pdf(path, rec, structure)
                elif ext in OOXML_EXTS and label.startswith("ZIP"):
                    cls._ooxml(path, rec, structure)
                elif label.startswith("ZIP"):
                    cls._zip(path, rec, structure)
                elif label.startswith("OLE2"):
                    cls._ole(path, rec, structure)
                elif ext == ".rtf" or label == "Rich Text Format":
                    cls._rtf(path, rec, structure)
                elif ext == ".tar" or label.startswith("TAR") or (label.startswith("GZIP")):
                    cls._tar_gz(path, rec, structure, head)
                elif label.startswith("Windows PE"):
                    cls._pe(path, rec, structure)
                elif is_text or ext in TEXT_EXTS:
                    cls._text(path, rec, structure, ext)
            except Cancelled:
                raise
            except Exception as e:
                rec["warnings"].append(f"Format-specific parsing failed: {e}")
                LOG.warning("Format parse failed for %s: %s", path, e)
            rec["extra"]["structure"] = structure
            # ---- entropy ----
            prof = HashAnalyzer.entropy_profile(path)
            rec["extra"]["entropy_profile"] = prof
            if prof:
                avg = sum(e for _, e in prof) / len(prof)
                S["Entropy (avg, bits/byte)"] = f"{avg:.3f}"
                rec["extra"]["entropy"] = avg
                if avg > 7.5 and not label.startswith(("ZIP", "GZIP", "7-Zip", "RAR", "JPEG", "PNG", "MP3", "BZIP2", "XZ", "Matroska", "ISO", "Ogg", "FLAC", "WebP", "ASF", "HEIF")) and ext not in OOXML_EXTS | {".zip", ".gz", ".jpg", ".jpeg", ".png", ".mp4", ".webp"}:
                    A.append(("warning", f"Very high entropy ({avg:.2f}) - content may be encrypted, packed or compressed."))
            # ---- metadata completeness ----
            keys = ("Author", "Title", "Creator", "Producer", "Created", "Modified")
            found = {k: any(k.lower() in kk.lower() and vv for cn, cat in md.items() if cn != "File System" for kk, vv in cat.items()) for k in keys}
            doc_like = ext in OOXML_EXTS | {".pdf", ".doc", ".xls", ".ppt", ".rtf"}
            rec["completeness"] = sum(found.values()) / len(keys) if doc_like else (1.0 if len(md) > 3 else 0.2)
            rec["missing"] = [k for k, ok in found.items() if not ok] if doc_like else []
            if with_hash:
                rec["hashes"] = HashAnalyzer.compute(path, cancel=cancel)
            S["Size (bytes)"] = st.st_size
        except Cancelled:
            raise
        except Exception as e:
            rec["error"] = str(e)
            rec["warnings"].append(f"Extraction failure: {e}")
            LOG.error("File analysis failed for %s: %s\n%s", path, e, traceback.format_exc())
        return rec

    @staticmethod
    def _looks_text(b):
        if not b:
            return True
        printable = sum(1 for x in b if x in (9, 10, 13) or 32 <= x < 127 or x >= 128)
        return printable / len(b) > 0.95

    @staticmethod
    def _pdf(path, rec, structure):
        md, S, A = rec["metadata"], rec["summary"], rec["anomalies"]
        raw = Path(path).read_bytes() if os.path.getsize(path) < 128 * 1024 * 1024 else b""
        info = OrderedDict()
        if pypdf is not None:
            try:
                r = pypdf.PdfReader(path)
                if r.is_encrypted:
                    info["Encrypted"] = "Yes"
                    A.append(("info", "PDF is encrypted - metadata may be incomplete."))
                    try:
                        r.decrypt("")
                    except Exception:
                        pass
                meta = r.metadata or {}
                for k, v in dict(meta).items():
                    info[str(k).lstrip("/")] = safe_str(v)
                info["Pages"] = len(r.pages)
                S["Pages"] = len(r.pages)
                try:
                    x = r.xmp_metadata
                    if x is not None:
                        md["XMP"] = OrderedDict(filter(lambda kv: kv[1], [("Creator Tool", safe_str(x.xmp_creator_tool)), ("Producer", safe_str(x.pdf_producer)),
                                                                        ("Create Date", safe_str(x.xmp_create_date)), ("Modify Date", safe_str(x.xmp_modify_date)),
                                                                        ("Document ID", safe_str(x.xmpmm_document_id))]))
                except Exception:
                    pass
            except Exception as e:
                rec["warnings"].append(f"pypdf could not parse PDF: {e}")
        else:
            rec["warnings"].append("pypdf not installed - using raw PDF scan.")
            for k in ("Title", "Author", "Subject", "Creator", "Producer", "CreationDate", "ModDate"):
                m = re.search(rb"/" + k.encode() + rb"\s*\(([^)]*)\)", raw)
                if m:
                    info[k] = m.group(1).decode("latin-1")
        if info:
            md["Document Properties"] = info
            for k in ("Author", "Title", "Subject", "Creator", "Producer", "CreationDate", "ModDate"):
                if info.get(k):
                    S[k] = info[k]
        m = re.match(rb"%PDF-(\d\.\d)", raw[:16])
        st = [("PDF version", m.group(1).decode() if m else "?"), ("Approx. objects", len(re.findall(rb"\d+ \d+ obj", raw))),
              ("Cross-reference sections", raw.count(b"startxref")), ("Embedded files", raw.count(b"/EmbeddedFile"))]
        structure.extend(st)
        S["Cross-ref sections"] = raw.count(b"startxref")
        if raw.count(b"%%EOF") > 1:
            A.append(("info", f"PDF contains {raw.count(b'%%EOF')} %%EOF markers - incremental updates present (document revised after creation)."))
        for tok, msg in ((b"/JavaScript", "JavaScript"), (b"/JS ", "JavaScript"), (b"/OpenAction", "automatic OpenAction"), (b"/Launch", "Launch action"), (b"/EmbeddedFile", "embedded file")):
            if tok in raw:
                A.append(("warning", f"PDF contains {msg} (active/embedded content)."))
        if b"/Encrypt" in raw[-4096:] or b"/Encrypt" in raw[:4096]:
            pass

    @staticmethod
    def _ooxml(path, rec, structure):
        md, S, A = rec["metadata"], rec["summary"], rec["anomalies"]
        props = read_ooxml_props(path)
        names = {"creator": "Author", "lastModifiedBy": "Last Modified By", "title": "Title", "subject": "Subject", "keywords": "Keywords",
                 "description": "Description/Comments", "created": "Document Created", "modified": "Document Modified", "revision": "Revision",
                 "category": "Category", "lastPrinted": "Last Printed"}
        if props.get("core"):
            md["Document Properties (core)"] = OrderedDict((names.get(k, k), v) for k, v in props["core"].items())
            for k in ("creator", "lastModifiedBy", "title", "subject", "created", "modified"):
                if props["core"].get(k):
                    S[names[k]] = props["core"][k]
        if props.get("app"):
            md["Application Properties"] = OrderedDict(props["app"])
            if props["app"].get("Application"):
                S["Application"] = props["app"]["Application"] + (f" {props['app'].get('AppVersion', '')}" if props["app"].get("AppVersion") else "")
            for k in ("Company", "Manager"):
                if props["app"].get(k):
                    S[k] = props["app"][k]
        if props.get("custom"):
            md["Custom Properties"] = OrderedDict(props["custom"])
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            structure.extend((i.filename, f"{i.file_size:,} bytes") for i in infos[:300])
            names_ = [i.filename.lower() for i in infos]
            if any("vbaproject" in n for n in names_):
                A.append(("critical", "Document contains VBA macros (vbaProject.bin)."))
            ext_links = 0
            for i in infos:
                if i.filename.endswith(".rels") and i.file_size < 2_000_000:
                    ext_links += z.read(i).count(b'TargetMode="External"')
            if ext_links:
                A.append(("warning", f"Document references {ext_links} external resource(s) (links/remote templates)."))
            if any(n.startswith(("word/embeddings", "xl/embeddings", "ppt/embeddings")) for n in names_):
                A.append(("warning", "Document contains embedded objects."))
            if "word/comments.xml" in names_:
                A.append(("info", "Document contains reviewer comments."))
            if "docProps/thumbnail.jpeg" in [i.filename for i in infos]:
                A.append(("info", "Document stores a preview thumbnail image."))
            S["Package Parts"] = len(infos)
        ext = Path(path).suffix.lower()
        try:
            if ext == ".docx" and docx is not None:
                d = docx.Document(path)
                S["Paragraphs"] = len(d.paragraphs)
                S["Tables"] = len(d.tables)
            elif ext == ".xlsx" and openpyxl is not None:
                wb = openpyxl.load_workbook(path, read_only=True)
                S["Worksheets"] = len(wb.sheetnames)
                structure.append(("Worksheets", ", ".join(wb.sheetnames)))
                wb.close()
        except Exception as e:
            rec["warnings"].append(f"Library parse note: {e}")

    @staticmethod
    def _zip(path, rec, structure):
        md, S, A = rec["metadata"], rec["summary"], rec["anomalies"]
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            total = sum(i.file_size for i in infos)
            comp = sum(i.compress_size for i in infos)
            arch = OrderedDict([("Entries", len(infos)), ("Uncompressed Size", human_size(total)), ("Compressed Size", human_size(comp)),
                                ("Ratio", f"{(total / comp):.1f}x" if comp else "n/a"), ("Archive Comment", safe_str(z.comment))])
            md["Archive Properties"] = arch
            S["Archive Entries"] = len(infos)
            enc = sum(1 for i in infos if i.flag_bits & 1)
            if enc:
                A.append(("info", f"{enc} entr(y/ies) are password-protected."))
            if comp and total / comp > 200 and total > 1e9:
                A.append(("critical", "Extremely high compression ratio - possible decompression bomb."))
            for i in infos:
                n = i.filename
                if ".." in n.split("/") or n.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", n):
                    A.append(("critical", f"Suspicious path in archive (traversal/absolute): {n}"))
                    break
            exe = [i.filename for i in infos if i.filename.lower().endswith((".exe", ".dll", ".bat", ".ps1", ".vbs", ".js", ".scr"))]
            if exe:
                A.append(("warning", f"Archive contains {len(exe)} executable/script file(s), e.g. {exe[0]}."))
            for i in infos[:1000]:
                d = dt.datetime(*i.date_time) if i.date_time[0] >= 1980 else None
                structure.append((i.filename, f"{i.file_size:,} B (zip {i.compress_size:,} B) {d or ''}"))

    @staticmethod
    def _tar_gz(path, rec, structure, head):
        md, S, A = rec["metadata"], rec["summary"], rec["anomalies"]
        if head[:2] == b"\x1f\x8b":
            flg = head[3]
            mtime = struct.unpack("<I", head[4:8])[0]
            g = OrderedDict([("Compression", "gzip (deflate)" if head[2] == 8 else str(head[2])), ("Stored Timestamp", fmt_ts(mtime) if mtime else "(none)"),
                             ("Origin OS", {0: "FAT", 3: "Unix", 7: "Macintosh", 11: "NTFS"}.get(head[9], str(head[9])))])
            if flg & 8:
                end = head.find(b"\x00", 10)
                g["Original Filename"] = head[10:end].decode("latin-1") if end > 0 else ""
            md["GZIP Header"] = g
        try:
            with tarfile.open(path, "r:*") as t:
                members = t.getmembers()
                md["Archive Properties"] = OrderedDict([("Format", "tar"), ("Entries", len(members)),
                                                         ("Total Size", human_size(sum(m.size for m in members)))])
                S["Archive Entries"] = len(members)
                for m in members[:1000]:
                    structure.append((m.name, f"{m.size:,} B  mode={oct(m.mode)} uid={m.uid} mtime={fmt_ts(m.mtime)} owner={m.uname}"))
                    if ".." in m.name.split("/") or m.name.startswith("/"):
                        A.append(("critical", f"Suspicious path in archive: {m.name}"))
                        break
        except Exception:
            if head[:2] != b"\x1f\x8b":
                raise

    @staticmethod
    def _ole(path, rec, structure):
        md, S = rec["metadata"], rec["summary"]
        if olefile is None:
            rec["warnings"].append("Legacy Office (DOC/XLS/PPT) metadata needs 'olefile' (pip install olefile).")
            return
        o = olefile.OleFileIO(path)
        m = o.get_metadata()
        d = OrderedDict()
        for k in ("title", "subject", "author", "keywords", "comments", "last_saved_by", "create_time", "last_saved_time", "creating_application", "company", "manager", "revision_number", "num_pages", "num_words"):
            v = getattr(m, k, None)
            if v:
                d[k.replace("_", " ").title()] = safe_str(v)
        md["Document Properties (OLE)"] = d
        for k, v in d.items():
            if k in ("Title", "Author", "Last Saved By", "Creating Application"):
                S[k] = v
        structure.extend(("/".join(s), "stream") for s in o.listdir()[:300])
        o.close()

    @staticmethod
    def _rtf(path, rec, structure):
        raw = Path(path).read_bytes()[:200000].decode("latin-1")
        d = OrderedDict()
        for k in ("title", "subject", "author", "manager", "company", "operator", "keywords", "doccomm"):
            m = re.search(r"\{\\" + k + r"\s+([^}]*)\}", raw)
            if m:
                d[k.title()] = m.group(1).strip()
        for k in ("creatim", "revtim"):
            m = re.search(r"\{\\" + k + r"\\yr(\d+)\\mo(\d+)\\dy(\d+)(?:\\hr(\d+))?(?:\\min(\d+))?", raw)
            if m:
                g = [int(x or 0) for x in m.groups()]
                d["Created" if k == "creatim" else "Revised"] = f"{g[0]:04d}-{g[1]:02d}-{g[2]:02d} {g[3]:02d}:{g[4]:02d}"
        if d:
            rec["metadata"]["Document Properties (RTF)"] = d
            rec["summary"].update({k: v for k, v in d.items() if k in ("Author", "Title", "Company")})
        if "\\objdata" in raw:
            rec["anomalies"].append(("warning", "RTF contains embedded OLE object data."))

    @staticmethod
    def _pe(path, rec, structure):
        data = Path(path).read_bytes()[:64 * 1024 * 1024]
        info = pe_info(data)
        if not info:
            rec["warnings"].append("MZ header present but PE structure invalid.")
            return
        ts = info["timestamp"]
        d = OrderedDict([("Format", info["format"]), ("Machine", info["machine"]), ("Type", "DLL" if info["is_dll"] else "EXE"),
                         ("Subsystem", info["subsystem"]), ("Sections", info["sections"]),
                         ("Compile Timestamp", fmt_ts(ts) if ts else "0 (stripped/reproducible build)"),
                         ("Entry Point RVA", hex(info["entry"])), ("Authenticode Signature", "Present" if info["signed"] else "None")])
        rec["metadata"]["PE Header"] = d
        rec["summary"].update({"PE Type": d["Type"], "Architecture": info["machine"], "Compile Timestamp": d["Compile Timestamp"]})
        A = rec["anomalies"]
        if ts and dt.datetime.fromtimestamp(ts) > dt.datetime.now():
            A.append(("critical", "PE compile timestamp is in the future (timestamp forged)."))
        if not info["signed"]:
            A.append(("info", "Executable is not digitally signed."))
        for name, vs, rs, ent in info["section_list"]:
            structure.append((f"Section {name}", f"virtual {vs:,} B, raw {rs:,} B, entropy {ent:.2f}"))
            if ent > 7.2 and rs > 2048:
                A.append(("warning", f"Section '{name}' has very high entropy ({ent:.2f}) - possible packing/encryption."))

    @staticmethod
    def _text(path, rec, structure, ext):
        raw = Path(path).read_bytes()[:20 * 1024 * 1024]
        enc = "UTF-8 BOM" if raw.startswith(b"\xef\xbb\xbf") else "UTF-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else None
        txt = None
        if enc is None:
            try:
                txt = raw.decode("utf-8")
                enc = "UTF-8" if any(b > 127 for b in raw) else "ASCII"
            except UnicodeDecodeError:
                txt = raw.decode("latin-1")
                enc = "Legacy 8-bit (Latin-1/CP1252 assumed)"
        else:
            txt = raw.decode("utf-16" if "16" in enc else "utf-8-sig", "replace")
        lines = txt.splitlines()
        eol = "CRLF (Windows)" if b"\r\n" in raw else "LF (Unix)" if b"\n" in raw else "CR (old Mac)" if b"\r" in raw else "none"
        d = OrderedDict([("Encoding", enc), ("Line Count", len(lines)), ("Blank Lines", sum(1 for l in lines if not l.strip())),
                         ("Line Endings", eol), ("Longest Line", max((len(l) for l in lines), default=0)), ("Characters", len(txt))])
        if raw[:2] == b"#!":
            d["Shebang"] = lines[0]
        if ext in (".html", ".htm"):
            m = re.search(r"<title[^>]*>(.*?)</title>", txt, re.I | re.S)
            if m:
                d["HTML Title"] = m.group(1).strip()
            for mm in re.finditer(r'<meta\s+name=["\']([^"\']+)["\']\s+content=["\']([^"\']*)', txt, re.I):
                d[f"meta:{mm.group(1)}"] = mm.group(2)
            if re.search(r"<script[^>]*src=[\"']https?://", txt, re.I):
                rec["anomalies"].append(("info", "HTML references remote scripts."))
        elif ext == ".xml":
            try:
                d["Root Element"] = ET.fromstring(raw).tag
            except Exception as e:
                d["XML Well-formed"] = f"No ({str(e)[:80]})"
        elif ext == ".json":
            try:
                j = json.loads(txt)
                d["JSON Valid"] = "Yes"
                d["Top-level Type"] = type(j).__name__
                d["Items"] = len(j) if hasattr(j, "__len__") else 1
            except Exception as e:
                d["JSON Valid"] = f"No ({str(e)[:80]})"
        elif ext in (".csv", ".tsv"):
            try:
                dialect = csv.Sniffer().sniff("\n".join(lines[:50]))
                rows = list(csv.reader(lines[:2000], dialect))
                d["Delimiter"] = repr(dialect.delimiter)
                d["Columns"] = max((len(r) for r in rows), default=0)
                d["Header Row (guess)"] = rows[0] if rows else ""
            except Exception:
                d["CSV Sniffing"] = "Failed"
        elif ext in (".py", ".c", ".cpp", ".h", ".java"):
            d["Imports/Includes"] = sum(1 for l in lines if re.match(r"\s*(import |from \w+ import|#include|import )", l))
            d["Comment Lines (approx)"] = sum(1 for l in lines if l.strip().startswith(("#", "//", "/*", "*")))
        rec["metadata"]["Text Properties"] = d
        rec["summary"]["Encoding"] = enc
        rec["summary"]["Lines"] = len(lines)
        structure.append(("Encoding", enc))
        structure.append(("Lines", len(lines)))


# --------------------------------------------------------------------------
# Folder analysis
# --------------------------------------------------------------------------
CATEGORY_MAP = {
    "Images": IMAGE_EXTS | {".svg", ".ico", ".psd"},
    "Videos": VIDEO_EXTS | {".ts", ".vob"},
    "Audio": AUDIO_EXTS,
    "Documents": {".pdf", ".doc", ".docx", ".rtf", ".odt", ".txt", ".md", ".epub"},
    "Spreadsheets": {".xls", ".xlsx", ".csv", ".ods", ".tsv"},
    "Presentations": {".ppt", ".pptx", ".odp"},
    "Archives": {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".bz2", ".xz"},
    "Code": {".py", ".c", ".cpp", ".h", ".hpp", ".java", ".js", ".ts", ".html", ".htm", ".css", ".xml", ".json", ".sh", ".bat", ".ps1", ".cs", ".go", ".rs", ".yml", ".yaml"},
    "Executables": {".exe", ".dll", ".sys", ".msi", ".so", ".dylib", ".apk", ".app"},
    "Logs & Data": {".log", ".db", ".sqlite", ".dat", ".bin", ".ini", ".cfg"},
}


def categorize(ext):
    for cat, exts in CATEGORY_MAP.items():
        if ext in exts:
            return cat
    return "Other"


def quick_meta_flag(path, ext):
    """Return (flag, has_gps). flag in {'embedded','none','not inspected'}."""
    try:
        if ext in (".jpg", ".jpeg", ".tif", ".tiff", ".png", ".webp") and PIL_Image:
            with PIL_Image.open(path) as im:
                ex = im.getexif()
                gps = False
                try:
                    gps = bool(ex.get_ifd(0x8825))
                except Exception:
                    pass
                has = bool(len(ex)) or bool(im.info.get("icc_profile")) or any(k in im.info for k in ("xmp", "XML:com.adobe.xmp", "comment"))
                return ("embedded" if has else "none"), gps
        if ext in OOXML_EXTS:
            p = read_ooxml_props(path)
            c = p.get("core", {})
            return ("embedded" if any(c.get(k) for k in ("creator", "lastModifiedBy", "title")) else "none"), False
        if ext == ".pdf":
            if pypdf is not None:
                m = pypdf.PdfReader(path).metadata
                return ("embedded" if m and any(v for v in dict(m).values()) else "none"), False
            return "not inspected", False
    except Exception:
        return "not inspected", False
    return "not inspected", False


class FolderAnalyzer:
    @classmethod
    def analyze(cls, root, progress=None, cancel=None, hash_all=True, scan_meta=True):
        rec = new_record("folder", root)
        root = Path(validate_path(root))
        if not root.is_dir():
            raise ValueError("Selected path is not a directory.")
        files, empty_dirs, dir_count, skipped = [], [], 0, 0
        rep = progress or (lambda p, m: None)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=lambda e: LOG.warning("walk error: %s", e)):
            if cancel and cancel():
                raise Cancelled()
            dir_count += len(dirnames)
            if not dirnames and not filenames and Path(dirpath) != root:
                empty_dirs.append(dirpath)
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(fp)
                    if statmod.S_ISLNK(st.st_mode):
                        skipped += 1
                        continue
                    ext = os.path.splitext(fn)[1].lower()
                    files.append({"path": fp, "rel": os.path.relpath(fp, root), "name": fn, "ext": ext or "(none)", "size": st.st_size,
                                  "mtime": st.st_mtime, "ctime": getattr(st, "st_birthtime", None) or st.st_ctime, "atime": st.st_atime,
                                  "category": categorize(ext), "hash": "", "gps": False, "meta": "not inspected",
                                  "top": os.path.relpath(fp, root).split(os.sep)[0] if os.sep in os.path.relpath(fp, root) else "(root)"})
                except Exception as e:
                    LOG.warning("stat failed %s: %s", fp, e)
                    skipped += 1
            if len(files) % 200 == 0:
                rep(-1, f"Scanning... {len(files):,} files")
        # --- hashing ---
        by_size = {}
        for f in files:
            by_size.setdefault(f["size"], []).append(f)
        todo = [f for f in files if f["size"] > 0 and (hash_all or len(by_size[f["size"]]) > 1)]
        limit = int(CFG.get("max_hash_mb")) * 1024 * 1024
        total_bytes = sum(f["size"] for f in todo) or 1
        done_b = 0
        for i, f in enumerate(todo):
            if cancel and cancel():
                raise Cancelled()
            if f["size"] <= limit:
                try:
                    f["hash"] = HashAnalyzer.compute(f["path"], ["sha256"], cancel=cancel)["sha256"]
                except Cancelled:
                    raise
                except Exception as e:
                    LOG.warning("hash failed %s: %s", f["path"], e)
            done_b += f["size"]
            if i % 5 == 0:
                rep(int(done_b * 70 / total_bytes) + 10, f"Hashing {i + 1}/{len(todo)}: {f['name']}")
        # --- metadata / gps ---
        if scan_meta:
            cand = [f for f in files if f["ext"] in IMAGE_EXTS | OOXML_EXTS | {".pdf"} and f["size"] < 200 * 1024 * 1024][:int(CFG.get("folder_meta_scan_limit"))]
            for i, f in enumerate(cand):
                if cancel and cancel():
                    raise Cancelled()
                f["meta"], f["gps"] = quick_meta_flag(f["path"], f["ext"])
                if i % 20 == 0:
                    rep(80 + int(i * 18 / max(1, len(cand))), f"Inspecting metadata {i + 1}/{len(cand)}")
        # --- duplicates ---
        groups = {}
        for f in files:
            if f["hash"] and f["size"] > 0:
                groups.setdefault(f["hash"], []).append(f)
        dups = [g for g in groups.values() if len(g) > 1]
        wasted = sum(g[0]["size"] * (len(g) - 1) for g in dups)
        total = sum(f["size"] for f in files)
        empties = [f for f in files if f["size"] == 0]
        gps_files = [f for f in files if f["gps"]]
        S = rec["summary"]
        S["Root Folder"] = str(root)
        S["Total Files"] = len(files)
        S["Subfolders"] = dir_count
        S["Total Size"] = f"{human_size(total)} ({total:,} bytes)"
        S["Empty Files"] = len(empties)
        S["Empty Folders"] = len(empty_dirs)
        S["Duplicate Groups"] = len(dups)
        S["Duplicate Files (extra copies)"] = sum(len(g) - 1 for g in dups)
        S["Wasted Space (duplicates)"] = human_size(wasted)
        S["GPS-tagged Files"] = len(gps_files)
        S["Files With Embedded Metadata"] = sum(1 for f in files if f["meta"] == "embedded")
        if files:
            S["Oldest Modification"] = fmt_ts(min(f["mtime"] for f in files))
            S["Newest Modification"] = fmt_ts(max(f["mtime"] for f in files))
        S["Symlinks/Unreadable Skipped"] = skipped
        ex = rec["extra"]
        ex.update({"files": files, "dups": dups, "empty_dirs": empty_dirs, "root": str(root), "total_size": total, "dir_count": dir_count,
                   "wasted": wasted, "gps_files": gps_files, "empties": empties})
        md = rec["metadata"]
        md["Extension Counts"] = OrderedDict((k, str(v)) for k, v in Counter(f["ext"] for f in files).most_common(60))
        md["Category Counts"] = OrderedDict((k, str(v)) for k, v in Counter(f["category"] for f in files).most_common())
        md["Largest Files"] = OrderedDict((f["rel"], human_size(f["size"])) for f in sorted(files, key=lambda x: -x["size"])[:15])
        md["Duplicate Groups"] = OrderedDict((f"Group {i + 1} ({g[0]['hash'][:12]}..., {human_size(g[0]['size'])} x {len(g)})", " | ".join(x["rel"] for x in g[:6])) for i, g in enumerate(dups[:60]))
        md["GPS-tagged Files"] = OrderedDict((f["rel"], "GPS data present") for f in gps_files[:100])
        md["Empty Files"] = OrderedDict((f["rel"], "0 bytes") for f in empties[:100])
        md["Empty Folders"] = OrderedDict((os.path.relpath(d, root), "empty") for d in empty_dirs[:100])
        md["Metadata Availability"] = OrderedDict(Counter(f["meta"] for f in files).most_common())
        for k in [k for k, v in md.items() if not v]:
            md.pop(k)
        A = rec["anomalies"]
        if gps_files:
            A.append(("warning", f"{len(gps_files)} file(s) contain embedded GPS coordinates."))
        if dups:
            A.append(("info", f"{len(dups)} duplicate group(s) wasting {human_size(wasted)}."))
        if empties:
            A.append(("info", f"{len(empties)} empty (0-byte) file(s)."))
        hidden = [f for f in files if f["name"].startswith(".")]
        if hidden:
            A.append(("info", f"{len(hidden)} hidden (dot-prefixed) file(s)."))
        exes = [f for f in files if f["category"] == "Executables"]
        if exes:
            A.append(("warning", f"{len(exes)} executable/library file(s) present."))
        if skipped:
            rec["warnings"].append(f"{skipped} item(s) skipped (symlinks or unreadable).")
        if len(files) > int(CFG.get("folder_meta_scan_limit")):
            rec["warnings"].append(f"Embedded-metadata/GPS inspection limited to the first {CFG.get('folder_meta_scan_limit')} eligible files.")
        rec["completeness"] = (S["Files With Embedded Metadata"] / len(files)) if files else 0.0
        rep(100, "Done")
        return rec


# --------------------------------------------------------------------------
# Metadata sanitisation (never touches the source file)
# --------------------------------------------------------------------------
class Unsupported(Exception):
    pass


CAT_EXIF, CAT_GPS, CAT_XMP, CAT_IPTC, CAT_ICC, CAT_TEXT = "EXIF", "GPS", "XMP", "IPTC", "ICC Profile", "Comments / Text"
CAT_PDF_INFO, CAT_PDF_XMP = "PDF Document Info", "PDF XMP Metadata"
CAT_AUTHOR, CAT_TITLE, CAT_APP, CAT_CUSTOM, CAT_TIME = "Author / Contributors", "Title / Subject / Keywords", "Application Info", "Custom Properties", "Timestamps"
CAT_GLOBAL, CAT_CHAP, CAT_STREAM, CAT_ENC, CAT_ID3 = "Global Tags", "Chapters", "Stream Tags", "Encoder Tag", "ID3 / Audio Tags"
ALL_CATEGORIES = [CAT_EXIF, CAT_GPS, CAT_XMP, CAT_IPTC, CAT_ICC, CAT_TEXT, CAT_PDF_INFO, CAT_PDF_XMP, CAT_AUTHOR, CAT_TITLE, CAT_APP,
                  CAT_CUSTOM, CAT_TIME, CAT_GLOBAL, CAT_CHAP, CAT_STREAM, CAT_ENC, CAT_ID3]


class MetadataSanitizer:
    # ------------------------------------------------------------------ kind
    @staticmethod
    def kind_of(path):
        ext = Path(path).suffix.lower()
        with open(path, "rb") as f:
            head = f.read(64)
        if head[:3] == b"\xff\xd8\xff":
            return "jpeg"
        if head[:8] == b"\x89PNG\r\n\x1a\n":
            return "png"
        if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            return "webp"
        if head[:4] == b"%PDF":
            return "pdf"
        if head[:4] == b"PK\x03\x04" and ext in OOXML_EXTS:
            return "ooxml"
        if head[:3] == b"ID3" or ext == ".mp3":
            return "mp3"
        if ext in VIDEO_EXTS:
            return "video"
        if ext in AUDIO_EXTS:
            return "audio"
        if ext in IMAGE_EXTS:
            return "image_other"
        return "other"

    @staticmethod
    def applicable_categories(kind):
        return {"jpeg": [CAT_EXIF, CAT_GPS, CAT_XMP, CAT_IPTC, CAT_ICC, CAT_TEXT],
                "png": [CAT_EXIF, CAT_GPS, CAT_XMP, CAT_ICC, CAT_TEXT],
                "webp": [CAT_EXIF, CAT_GPS, CAT_XMP, CAT_ICC],
                "image_other": [CAT_EXIF, CAT_GPS, CAT_XMP, CAT_IPTC, CAT_ICC, CAT_TEXT],
                "pdf": [CAT_PDF_INFO, CAT_PDF_XMP],
                "ooxml": [CAT_AUTHOR, CAT_TITLE, CAT_APP, CAT_CUSTOM, CAT_TIME],
                "video": [CAT_GLOBAL, CAT_CHAP, CAT_STREAM, CAT_ENC, CAT_GPS],
                "audio": [CAT_GLOBAL, CAT_CHAP, CAT_STREAM, CAT_ENC, CAT_ID3],
                "mp3": [CAT_ID3],
                "other": []}.get(kind, [])

    # ---------------------------------------------------------------- detect
    @classmethod
    def detect(cls, path):
        """Inspect a file -> OrderedDict[category] = OrderedDict[key] = value (removable metadata present)."""
        kind = cls.kind_of(path)
        res = OrderedDict()

        def add(cat, k, v):
            res.setdefault(cat, OrderedDict())[k] = safe_str(v, 200)

        if kind in ("jpeg", "png", "webp", "image_other"):
            r = ImageAnalyzer.analyze(path, with_hash=False)
            for cname, items in r["metadata"].items():
                tgt = None
                if cname.startswith("EXIF") or cname in ("Camera & Exposure", "Embedded Thumbnail"):
                    tgt = CAT_EXIF
                elif cname == "GPS":
                    tgt = CAT_GPS
                elif cname == "XMP":
                    tgt = CAT_XMP
                elif cname == "IPTC":
                    tgt = CAT_IPTC
                elif cname == "ICC Profile":
                    tgt = CAT_ICC
                elif cname in ("PNG Text Chunks", "JPEG Comment"):
                    tgt = CAT_TEXT
                elif cname.startswith("ExifTool"):
                    continue
                if tgt:
                    for k, v in items.items():
                        if cname == "Camera & Exposure":
                            continue
                        add(tgt, f"{cname}: {k}" if cname.startswith("EXIF") else k, v)
            if r["gps"]:
                add(CAT_GPS, "Decimal Coordinates", f"{r['gps'][0]}, {r['gps'][1]}")
        elif kind == "pdf" and pypdf is not None:
            rd = pypdf.PdfReader(path)
            if rd.is_encrypted:
                raise Unsupported("Encrypted PDF - decrypt first (metadata cannot be safely rewritten).")
            for k, v in dict(rd.metadata or {}).items():
                if v not in (None, ""):
                    add(CAT_PDF_INFO, str(k).lstrip("/"), v)
            if rd.trailer["/Root"].get("/Metadata") is not None:
                add(CAT_PDF_XMP, "XMP Packet", "present")
        elif kind == "ooxml":
            p = read_ooxml_props(path)
            for k, v in p.get("core", {}).items():
                cat = {"creator": CAT_AUTHOR, "lastModifiedBy": CAT_AUTHOR, "title": CAT_TITLE, "subject": CAT_TITLE, "keywords": CAT_TITLE,
                       "description": CAT_TITLE, "category": CAT_TITLE, "contentStatus": CAT_TITLE, "created": CAT_TIME, "modified": CAT_TIME,
                       "lastPrinted": CAT_TIME}.get(k)
                if cat:
                    add(cat, k, v)
            for k, v in p.get("app", {}).items():
                cat = {"Company": CAT_AUTHOR, "Manager": CAT_AUTHOR, "Application": CAT_APP, "AppVersion": CAT_APP, "Template": CAT_APP, "TotalTime": CAT_APP}.get(k)
                if cat:
                    add(cat, k, v)
            for k, v in p.get("custom", {}).items():
                add(CAT_CUSTOM, k, v)
        elif kind in ("video", "audio", "mp3"):
            with open(path, "rb") as f:
                head = f.read(10)
                f.seek(-128, 2) if os.path.getsize(path) > 128 else None
                tail = f.read(128)
            if head[:3] == b"ID3":
                add(CAT_ID3, "ID3v2 tag", "present")
            if tail[:3] == b"TAG":
                add(CAT_ID3, "ID3v1 tag", "present")
            if find_tool("ffprobe"):
                try:
                    pr = VideoAnalyzer.probe(path)
                    for k, v in (pr.get("format", {}).get("tags") or {}).items():
                        kl = k.lower()
                        if kl in ("major_brand", "minor_version", "compatible_brands"):
                            continue
                        if kl == "encoder":
                            add(CAT_ENC, k, v)
                        elif kind != "video" and kind != "mp3" and False:
                            add(CAT_ID3, k, v)
                        else:
                            if kl in ("location", "com.apple.quicktime.location.iso6709", "location-eng"):
                                add(CAT_GPS, k, v)
                            elif kind in ("audio", "mp3"):
                                add(CAT_ID3 if kind == "mp3" else CAT_GLOBAL, k, v)
                            else:
                                add(CAT_GLOBAL, k, v)
                    for s in pr.get("streams", []):
                        for k, v in (s.get("tags") or {}).items():
                            if k.lower() == "handler_name" and str(v).lower() in HANDLER_DEFAULTS:
                                continue
                            if k.lower() == "encoder":
                                add(CAT_ENC, f"stream#{s.get('index')}:{k}", v)
                            elif k.lower() == "language" and str(v) in ("und", ""):
                                continue
                            elif k.lower() == "vendor_id" and str(v) in ("[0][0][0][0]", ""):
                                continue
                            else:
                                add(CAT_STREAM, f"stream#{s.get('index')}:{k}", v)
                    for i, c in enumerate(pr.get("chapters", [])):
                        add(CAT_CHAP, f"chapter {i + 1}", (c.get("tags") or {}).get("title", "(untitled)"))
                except Exception as e:
                    LOG.warning("detect ffprobe failed: %s", e)
        else:
            et = find_tool("exiftool")
            if et:
                rc, out, _ = run_cmd([et, "-json", "-G1", "-a", path], timeout=60)
                try:
                    for k, v in json.loads(out)[0].items():
                        g, _, n = k.partition(":")
                        if g in ("ExifTool", "System", "File", "SourceFile"):
                            continue
                        add(g, n, v)
                except Exception:
                    pass
        return res

    # -------------------------------------------------------------- sanitise
    @classmethod
    def sanitize(cls, src, out_path, cats, engine="auto", cancel=None):
        """Create a sanitised COPY at out_path.  Returns result dict.  Source is never written."""
        src, out_path = Path(src).resolve(), Path(out_path).resolve()
        if src == out_path:
            raise ValueError("Output path equals source path - refusing to overwrite evidence.")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        kind = cls.kind_of(src)
        cats = set(cats)
        notes, reencoded, used = [], False, "built-in"
        et = find_tool("exiftool")
        try:
            if engine == "exiftool" and et:
                used = "ExifTool"
                cls._exiftool(src, out_path, cats, et)
            elif kind == "jpeg":
                cls._jpeg(src, out_path, cats, notes)
            elif kind == "png":
                cls._png(src, out_path, cats, notes)
            elif kind == "webp":
                cls._webp(src, out_path, cats, notes)
            elif kind == "pdf":
                cls._pdf(src, out_path, cats, notes)
            elif kind == "ooxml":
                cls._ooxml(src, out_path, cats, notes)
            elif kind == "mp3":
                cls._mp3(src, out_path, cats, notes)
            elif kind in ("video", "audio"):
                cls._ffmpeg(src, out_path, cats, notes, kind)
                used = "FFmpeg (stream copy)"
            elif kind == "image_other":
                if et:
                    used = "ExifTool"
                    cls._exiftool(src, out_path, cats, et)
                else:
                    reencoded = cls._pillow_reencode(src, out_path, notes)
                    used = "Pillow (pixel re-encode)"
            else:
                if et:
                    used = "ExifTool"
                    cls._exiftool(src, out_path, cats, et)
                else:
                    raise Unsupported("No supported embedded-metadata handler for this file type (install ExifTool for broader coverage).")
        except Exception:
            if out_path.exists():
                try:
                    out_path.unlink()
                except Exception:
                    pass
            raise
        return {"output": str(out_path), "engine": used, "reencoded": reencoded, "notes": notes, "kind": kind}

    @staticmethod
    def _exiftool(src, out, cats, et):
        if out.exists():
            raise FileExistsError(str(out))
        args = [et]
        if len(cats) >= 5 or not cats:
            args.append("-all=")
        else:
            m = {CAT_EXIF: "-EXIF:all=", CAT_GPS: "-GPS:all=", CAT_XMP: "-XMP:all=", CAT_IPTC: "-IPTC:all=", CAT_ICC: "-ICC_Profile:all=", CAT_TEXT: "-Comment="}
            args += [m[c] for c in cats if c in m] or ["-all="]
        args += ["-o", str(out), str(src)]
        rc, o, e = run_cmd(args, timeout=300)
        if not out.exists():
            raise RuntimeError(f"ExifTool failed: {(e or o).strip()[:300]}")

    @staticmethod
    def _jpeg(src, out, cats, notes):
        data = Path(src).read_bytes()
        drop_exif = CAT_EXIF in cats
        gps_only = CAT_GPS in cats and not drop_exif
        if gps_only and piexif is None:
            drop_exif = True
            notes.append("GPS-only removal needs 'piexif'; the whole EXIF block was removed instead (GPS lives inside EXIF).")
        o = bytearray(data[:2])
        i = 2
        while i + 4 <= len(data):
            if data[i] != 0xFF:
                o += data[i:]
                break
            m = data[i + 1]
            if m == 0xFF:
                i += 1
                continue
            if m in (0xDA, 0xD9):
                o += data[i:]
                break
            if m == 0x01 or 0xD0 <= m <= 0xD8:
                o += data[i:i + 2]
                i += 2
                continue
            ln = struct.unpack(">H", data[i + 2:i + 4])[0]
            seg, pl = data[i:i + 2 + ln], data[i + 4:i + 2 + ln]
            drop = False
            if m == 0xE1:
                if pl.startswith(b"Exif\x00\x00"):
                    drop = drop_exif
                elif pl.startswith(b"http://ns.adobe.com/xap/1.0/") or pl.startswith(b"http://ns.adobe.com/xmp/extension/"):
                    drop = CAT_XMP in cats
            elif m == 0xE2 and pl.startswith(b"ICC_PROFILE"):
                drop = CAT_ICC in cats
            elif m == 0xED and pl.startswith(b"Photoshop 3.0"):
                drop = CAT_IPTC in cats
                if drop:
                    notes.append("Photoshop APP13 block removed entirely (contains IPTC and other Photoshop resources).")
            elif m == 0xFE:
                drop = CAT_TEXT in cats
            if not drop:
                o += seg
            i += 2 + ln
        Path(out).write_bytes(bytes(o))
        if gps_only and piexif is not None:
            d = piexif.load(str(out))
            d["GPS"] = {}
            piexif.insert(piexif.dump(d), str(out))
            notes.append("Only the GPS IFD was removed; other EXIF fields remain. GPS data may also exist in XMP/MakerNote - select XMP to remove XMP copies.")
        if CAT_EXIF in cats:
            notes.append("EXIF removal drops the Orientation tag - some viewers may display the image rotated.")
        notes.append("JPEG pixel data copied byte-for-byte (no re-encoding).")

    @staticmethod
    def _png(src, out, cats, notes):
        data = Path(src).read_bytes()
        o = bytearray(data[:8])
        for typ, off, ln, pl in png_chunks(data):
            chunk = data[off:off + 12 + ln]
            drop = False
            if typ == "eXIf":
                drop = CAT_EXIF in cats or CAT_GPS in cats
                if CAT_GPS in cats and CAT_EXIF not in cats:
                    notes.append("PNG stores GPS inside the eXIf chunk - the whole eXIf chunk was removed.")
            elif typ == "iCCP":
                drop = CAT_ICC in cats
            elif typ in ("tEXt", "zTXt", "tIME"):
                drop = CAT_TEXT in cats
            elif typ == "iTXt":
                drop = (CAT_XMP in cats) if pl.startswith(b"XML:com.adobe.xmp") else (CAT_TEXT in cats)
            if not drop:
                o += chunk
        Path(out).write_bytes(bytes(o))
        notes.append("PNG chunks removed losslessly (no pixel re-encoding).")

    @staticmethod
    def _webp(src, out, cats, notes):
        data = Path(src).read_bytes()
        de, dx, di = CAT_EXIF in cats or CAT_GPS in cats, CAT_XMP in cats, CAT_ICC in cats
        if CAT_GPS in cats and CAT_EXIF not in cats:
            notes.append("WebP stores GPS inside the EXIF chunk - the whole EXIF chunk was removed.")
        chunks, i = [], 12
        while i + 8 <= len(data):
            fc = data[i:i + 4]
            ln = struct.unpack("<I", data[i + 4:i + 8])[0]
            chunks.append((fc, data[i + 8:i + 8 + ln]))
            i += 8 + ln + (ln & 1)
        body = b"WEBP"
        for fc, pl in chunks:
            if (fc == b"EXIF" and de) or (fc == b"XMP " and dx) or (fc == b"ICCP" and di):
                continue
            if fc == b"VP8X" and len(pl) >= 10:
                b = bytearray(pl)
                if di:
                    b[0] &= 0xFF ^ 0x20
                if de:
                    b[0] &= 0xFF ^ 0x08
                if dx:
                    b[0] &= 0xFF ^ 0x04
                pl = bytes(b)
            body += fc + struct.pack("<I", len(pl)) + pl + (b"\x00" if len(pl) & 1 else b"")
        Path(out).write_bytes(b"RIFF" + struct.pack("<I", len(body)) + body)
        notes.append("WebP chunks removed losslessly (no re-encoding).")

    @staticmethod
    def _pillow_reencode(src, out, notes):
        if not PIL_Image:
            raise Unsupported("Pillow is required for this image format.")
        im = PIL_Image.open(src)
        if getattr(im, "n_frames", 1) > 1:
            raise Unsupported("Multi-frame image - install ExifTool for safe sanitisation.")
        clean = PIL_Image.new(im.mode, im.size)
        clean.putdata(list(im.getdata()))
        if im.mode == "P" and im.getpalette():
            clean.putpalette(im.getpalette())
        clean.save(out, format=im.format)
        notes.append("RE-ENCODED: pixels were re-written with Pillow (not a lossless metadata strip). Appearance should be identical for lossless formats.")
        return True

    @staticmethod
    def _pdf(src, out, cats, notes):
        if pypdf is None:
            raise Unsupported("pypdf is required for PDF sanitisation (pip install pypdf).")
        rd = pypdf.PdfReader(str(src))
        if rd.is_encrypted:
            raise Unsupported("Encrypted PDF - decrypt first.")
        try:
            w = pypdf.PdfWriter(clone_from=rd)
        except TypeError:
            w = pypdf.PdfWriter()
            w.clone_document_from_reader(rd)
        if CAT_PDF_INFO in cats:
            try:
                info = w._info
                info = info.get_object() if hasattr(info, "get_object") else info
                for k in list(info.keys()):
                    del info[k]
            except Exception as e:
                notes.append(f"Could not clear Info dictionary: {e}")
        if CAT_PDF_XMP in cats:
            try:
                root = w._root_object
                if "/Metadata" in root:
                    del root["/Metadata"]
            except Exception as e:
                notes.append(f"Could not remove XMP: {e}")
        with open(out, "wb") as f:
            w.write(f)
        notes.append("PDF was rewritten (a fresh file without incremental-update history); page content is unchanged.")
        notes.append("Annotations, embedded files, page-level XMP, and document structure are NOT removed.")

    @staticmethod
    def _ooxml(src, out, cats, notes):
        def strip(xml, tags):
            for t in tags:
                xml = re.sub(r"<(?:\w+:)?" + t + r"\b[^>]*?/>", "", xml)
                xml = re.sub(r"<((?:\w+:)?)" + t + r"\b[^>]*>.*?</\1" + t + ">", "", xml, flags=re.S)
            return xml

        core_tags = []
        if CAT_AUTHOR in cats:
            core_tags += ["creator", "lastModifiedBy"]
        if CAT_TITLE in cats:
            core_tags += ["title", "subject", "keywords", "description", "category", "contentStatus"]
        if CAT_TIME in cats:
            core_tags += ["created", "modified", "lastPrinted"]
        app_tags = []
        if CAT_AUTHOR in cats:
            app_tags += ["Company", "Manager"]
        if CAT_APP in cats:
            app_tags += ["Application", "AppVersion", "Template", "TotalTime"]
        with zipfile.ZipFile(src) as zi, zipfile.ZipFile(out, "w") as zo:
            for item in zi.infolist():
                data = zi.read(item.filename)
                if item.filename == "docProps/core.xml" and core_tags:
                    data = strip(data.decode("utf-8"), core_tags).encode("utf-8")
                elif item.filename == "docProps/app.xml" and app_tags:
                    data = strip(data.decode("utf-8"), app_tags).encode("utf-8")
                elif item.filename == "docProps/custom.xml" and CAT_CUSTOM in cats:
                    data = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
                            b'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>')
                zo.writestr(item, data, compress_type=item.compress_type)
        notes.append("Package rewritten with document properties removed; document content untouched.")
        notes.append("Tracked changes, comments, revision IDs (rsid), embedded objects, hidden text and preview thumbnails are NOT removed.")

    @staticmethod
    def _mp3(src, out, cats, notes):
        data = Path(src).read_bytes()
        if CAT_ID3 not in cats:
            raise Unsupported("Select 'ID3 / Audio Tags' to strip MP3 tags.")
        start, end = 0, len(data)
        if data[:3] == b"ID3" and len(data) >= 10:
            sz = (data[6] << 21) | (data[7] << 14) | (data[8] << 7) | data[9]
            start = 10 + sz + (10 if data[5] & 0x10 else 0)
        if end - start >= 128 and data[end - 128:end - 125] == b"TAG":
            end -= 128
        Path(out).write_bytes(data[start:end])
        notes.append("ID3v2/ID3v1 tags stripped; audio frames copied byte-for-byte. APEv2 tags (if any) are not handled.")

    @staticmethod
    def _ffmpeg(src, out, cats, notes, kind):
        ff = find_tool("ffmpeg")
        if not ff:
            raise Unsupported("FFmpeg is required for audio/video metadata removal (see README).")
        cmd = [ff, "-hide_banner", "-loglevel", "error", "-y", "-i", str(src), "-map", "0:v?", "-map", "0:a?", "-map", "0:s?", "-c", "copy"]
        gl = CAT_GLOBAL in cats or CAT_GPS in cats or CAT_ID3 in cats
        cmd += ["-map_metadata", "-1" if gl else "0"]
        cmd += ["-map_chapters", "-1" if CAT_CHAP in cats else "0"]
        if CAT_STREAM in cats:
            cmd += ["-map_metadata:s:v", "-1", "-map_metadata:s:a", "-1", "-map_metadata:s:s", "-1"]
        if CAT_ENC in cats:
            cmd += ["-fflags", "+bitexact", "-flags:v", "+bitexact", "-flags:a", "+bitexact"]
        cmd += [str(out)]
        rc, o, e = run_cmd(cmd, timeout=3600)
        if rc != 0 or not Path(out).exists():
            raise RuntimeError(f"FFmpeg failed: {e.strip()[:400]}")
        notes.append("Streams were copied without re-encoding (-c copy); only container/stream metadata changed.")
        notes.append("Data/telemetry streams (e.g. GoPro GPMF, timed-GPS tracks) and attachments are not mapped into the output.")
        if kind == "audio":
            notes.append("Embedded cover art is retained and may carry its own metadata.")

    # ---------------------------------------------------------------- verify
    @classmethod
    def compare(cls, before, after):
        """Rows (category, key, before, after, status)."""
        rows = []
        for cat in sorted(set(before) | set(after)):
            b, a = before.get(cat, {}), after.get(cat, {})
            for k in list(b.keys()) + [k for k in a.keys() if k not in b]:
                bv, av = b.get(k), a.get(k)
                if bv is not None and av is None:
                    st = "Removed"
                elif bv is not None and av is not None:
                    st = "Remains" if bv == av else "Changed"
                else:
                    st = "New in output"
                rows.append((cat, k, bv or "", av or "", st))
        return rows


# --------------------------------------------------------------------------
# Charts (matplotlib Figure objects only - GUI-independent, usable in reports)
# --------------------------------------------------------------------------
def chart_style(dark=True):
    acc = CFG.get("accent")
    if dark:
        return {"bg": "#121815", "fg": "#d8dedb", "grid": "#2a3a31", "muted": "#8a9a91",
                "pal": [acc, "#2e8b57", "#8b7cf6", "#f2a900", "#7f8f87", "#4f9d69", "#e5484d", "#b7c9bd"]}
    return {"bg": "#ffffff", "fg": "#1b2420", "grid": "#d8e0db", "muted": "#5d6b63",
            "pal": ["#2b7a3d", "#1f5f3a", "#6d5bd0", "#d98e00", "#6b7a72", "#4f9d69", "#c9363b", "#8fa598"]}


def _style_ax(ax, st, title):
    ax.set_facecolor(st["bg"])
    ax.set_title(title, color=st["fg"], fontsize=10, fontweight="bold", loc="left")
    ax.tick_params(colors=st["muted"], labelsize=8)
    for s in ax.spines.values():
        s.set_color(st["grid"])
    ax.grid(True, color=st["grid"], alpha=0.5, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.xaxis.label.set_color(st["muted"])
    ax.yaxis.label.set_color(st["muted"])


def _empty(ax, st, msg="No data available"):
    ax.text(0.5, 0.5, msg, ha="center", va="center", color=st["muted"], transform=ax.transAxes, fontsize=10)
    ax.set_xticks([])
    ax.set_yticks([])
    ax.grid(False)


def make_figure(draw, title, dark=True, size=(6.4, 3.4)):
    from matplotlib.figure import Figure
    st = chart_style(dark)
    fig = Figure(figsize=size, dpi=100, facecolor=st["bg"])
    ax = fig.add_subplot(111)
    _style_ax(ax, st, title)
    try:
        draw(ax, st)
    except Exception as e:
        LOG.warning("chart '%s' failed: %s", title, e)
        _empty(ax, st, f"Chart unavailable: {e}")
    try:
        fig.tight_layout()
    except Exception:
        pass
    return fig


def fig_png(draw, title, dark=False):
    fig = make_figure(draw, title, dark=dark, size=(7.2, 3.6))
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=130, facecolor=fig.get_facecolor())
    return buf.getvalue()


def _bars(ax, st, items, horiz=True, xlabel=""):
    if not items:
        return _empty(ax, st)
    labels = [str(k)[:30] for k, _ in items]
    vals = [v for _, v in items]
    cols = [st["pal"][i % len(st["pal"])] for i in range(len(vals))]
    if horiz:
        ax.barh(labels[::-1], vals[::-1], color=cols[::-1])
        ax.set_xlabel(xlabel)
        for i, v in enumerate(vals[::-1]):
            ax.text(v, i, f" {v:g}", va="center", color=st["fg"], fontsize=7)
    else:
        ax.bar(labels, vals, color=cols)
        ax.tick_params(axis="x", rotation=30)
        for lab in ax.get_xticklabels():
            lab.set_ha("right")
        ax.set_ylabel(xlabel)


def _pie(ax, st, items):
    items = [(k, v) for k, v in items if v]
    if not items:
        return _empty(ax, st)
    ax.grid(False)
    vals = [v for _, v in items]
    cols = [st["pal"][i % len(st["pal"])] for i in range(len(vals))]
    ax.pie(vals, colors=cols, startangle=90, wedgeprops={"edgecolor": st["bg"], "linewidth": 1.5},
           autopct=lambda p: f"{p:.0f}%" if p > 5 else "", textprops={"color": st["bg"], "fontsize": 8})
    ax.legend([f"{str(k)[:22]} ({v})" for k, v in items], loc="center left", bbox_to_anchor=(1, 0.5), fontsize=7,
              frameon=False, labelcolor=st["fg"])
    ax.set_aspect("equal")


def _ok(recs):
    return [r for r in recs if not r.get("error")]


class ChartSpecs:
    """Each method returns [(title, draw(ax, st))].  Used by the GUI and the report generators alike."""

    @staticmethod
    def image(recs):
        R = _ok(recs)

        def dims(ax, st):
            pts = [(r["extra"]["dims"][0], r["extra"]["dims"][1]) for r in R if r["extra"].get("dims", (0, 0))[0]]
            if not pts:
                return _empty(ax, st)
            ax.scatter([p[0] for p in pts], [p[1] for p in pts], color=st["pal"][0], s=46, alpha=0.85, edgecolor=st["bg"])
            ax.set_xlabel("Width (px)")
            ax.set_ylabel("Height (px)")

        def timeline(ax, st):
            pts = []
            for r in R:
                d = r["extra"].get("capture_date") or parse_dt(r.get("fs", {}).get("Modified"))
                if d:
                    pts.append((d, r["name"][:18], bool(r["extra"].get("capture_date"))))
            if not pts:
                return _empty(ax, st)
            pts.sort()
            ax.scatter([p[0] for p in pts], range(len(pts)), c=[st["pal"][0] if p[2] else st["pal"][3] for p in pts], s=40)
            ax.set_yticks(range(len(pts)))
            ax.set_yticklabels([p[1] for p in pts], fontsize=7)
            ax.set_xlabel("EXIF capture date (green) / file modified (amber)")
            ax.tick_params(axis="x", rotation=20)

        def gps(ax, st):
            pts = [(r["gps"][1], r["gps"][0]) for r in R if r["gps"]]
            if not pts:
                return _empty(ax, st, "No GPS-tagged images")
            ax.scatter(*zip(*pts), color=st["pal"][3], s=60, marker="o", edgecolor=st["fg"])
            ax.set_xlabel("Longitude")
            ax.set_ylabel("Latitude")

        def comp(ax, st):
            _bars(ax, st, [(r["name"], round(r["completeness"] * 100)) for r in R][:20], xlabel="Completeness (%)")
            ax.set_xlim(0, 105)

        return [("Image Dimension Distribution", dims),
                ("Image Format Distribution", lambda ax, st: _bars(ax, st, Counter(r["summary"].get("Format", "?") for r in R).most_common(), horiz=False, xlabel="Images")),
                ("Camera Model Distribution", lambda ax, st: _bars(ax, st, Counter(r["summary"].get("Camera") or "Unknown" for r in R).most_common(10), xlabel="Images")),
                ("Metadata Completeness", comp),
                ("GPS Distribution", gps),
                ("Image Analysis Timeline", timeline),
                ("Editing Software Distribution", lambda ax, st: _bars(ax, st, Counter(r["summary"].get("Software") or "None recorded" for r in R).most_common(10), xlabel="Images"))]

    @staticmethod
    def video(recs):
        """Charts built only from extracted properties.  One video -> its own properties; several -> comparative analytics."""
        R = _ok(recs)
        single = len(R) == 1
        NOAUD, NOSUB = "Not Available – This video has no audio streams.", "Not Available – This video has no subtitle streams."

        def streams(typ):
            return [(r, s) for r in R for s in r["extra"].get("nstreams", []) if s["type"] == typ]

        def resolution(ax, st):
            pts = [(r["name"], r["summary"].get("Width", 0), r["summary"].get("Height", 0)) for r in R if r["summary"].get("Width")]
            if not pts:
                return _empty(ax, st, NA)
            if single:
                from matplotlib.patches import Rectangle
                n, w, h = pts[0]
                for rw, rh, lab in ((640, 360, "360p"), (1280, 720, "720p"), (1920, 1080, "1080p"), (3840, 2160, "4K")):
                    ax.add_patch(Rectangle((0, 0), rw, rh, fill=False, edgecolor=st["grid"], linestyle="--", linewidth=1))
                    ax.text(rw, rh, lab, color=st["muted"], fontsize=7, ha="right", va="bottom")
                ax.add_patch(Rectangle((0, 0), w, h, facecolor=st["pal"][0], alpha=0.35, edgecolor=st["pal"][0], linewidth=2))
                ax.text(w / 2, h / 2, f"{w} x {h}", ha="center", va="center", color=st["fg"], fontsize=11, fontweight="bold")
                ax.set_xlim(0, max(w, 3840) * 1.04)
                ax.set_ylim(0, max(h, 2160) * 1.04)
                ax.set_aspect("equal")
            else:
                ax.scatter([p[1] for p in pts], [p[2] for p in pts], color=st["pal"][0], s=55, edgecolor=st["bg"])
                for n, w, h in pts[:15]:
                    ax.annotate(n[:14], (w, h), fontsize=6, color=st["muted"], xytext=(3, 3), textcoords="offset points")
            ax.set_xlabel("Width (px)")
            ax.set_ylabel("Height (px)")

        def codecs(ax, st):
            c = Counter(f"{s['type']}: {s['codec']}" for _, s in [(r, s) for r in R for s in r["extra"].get("nstreams", [])])
            _bars(ax, st, c.most_common(12), xlabel="Streams") if c else _empty(ax, st, NA)

        def fps(ax, st):
            if single:
                r = R[0]
                items = []
                v = next((s for s in r["extra"].get("nstreams", []) if s["type"] == "video"), None)
                if v:
                    items = [("Nominal (r_frame_rate)", v["fps_nom"]), ("Average", v["fps_avg"]), ("Measured (frame table)", (r["extra"].get("measured_fps") or {}).get("fps"))]
                items = [(k, x) for k, x in items if x]
                return _bars(ax, st, items, xlabel="Frames per second") if items else _empty(ax, st, NA)
            items = [(r["name"], r["summary"].get("Frame Rate (num)", 0)) for r in R if r["summary"].get("Frame Rate (num)")]
            _bars(ax, st, items[:20], xlabel="Frames per second") if items else _empty(ax, st, NA)

        def bitrate(ax, st):
            if single:
                r = R[0]
                items = [("Overall", r["summary"].get("Bitrate (num)", 0) / 1000)] + [(f"#{s['index']} {s['type']} ({s['codec']})", s["bitrate"] / 1000) for s in r["extra"].get("nstreams", []) if s["bitrate"]]
            else:
                items = [(r["name"], r["summary"].get("Bitrate (num)", 0) / 1000) for r in R]
            items = [(k, round(v, 1)) for k, v in items if v]
            _bars(ax, st, items[:20], xlabel="kb/s") if items else _empty(ax, st, NA)

        def duration(ax, st):
            if single:
                r = R[0]
                items = [("Container", r["summary"].get("Duration (s)", 0))] + [(f"#{s['index']} {s['type']}", s["duration"]) for s in r["extra"].get("nstreams", []) if s["duration"]]
            else:
                items = [(r["name"], r["summary"].get("Duration (s)", 0)) for r in R]
            items = [(k, round(v, 3)) for k, v in items if v]
            _bars(ax, st, items[:20], xlabel="Seconds") if items else _empty(ax, st, NA)

        def audio(ax, st):
            a = streams("audio")
            if not a:
                return _empty(ax, st, NOAUD)
            if single:
                _bars(ax, st, [(f"#{s['index']} {s['codec']} {s['sample_rate']}Hz ({s['language'] or 'und'})", s["channels"] or 0) for _, s in a], xlabel="Channels")
            else:
                _bars(ax, st, Counter(f"{s['codec']} {s['channels']}ch" for _, s in a).most_common(10), xlabel="Audio streams")

        def subs(ax, st):
            sb = streams("subtitle")
            if not sb:
                return _empty(ax, st, NOSUB)
            _bars(ax, st, Counter(f"{s['language'] or 'und'} / {s['codec']}" for _, s in sb).most_common(10), xlabel="Subtitle streams")

        def completeness(ax, st):
            if single and R[0]["extra"].get("checks"):
                ck = R[0]["extra"]["checks"]
                names = list(ck)[::-1]
                ax.barh(names, [1 if ck[n] else 0.12 for n in names], color=[st["pal"][0] if ck[n] else st["pal"][6] for n in names])
                ax.set_xticks([])
                ax.set_xlim(0, 1.1)
                ax.set_xlabel("Green = exposed by this video   Red = not exposed")
            else:
                items = [(r["name"], round(r["completeness"] * 100)) for r in R]
                _bars(ax, st, items[:20], xlabel="Completeness (%)") if items else _empty(ax, st, NA)

        def frame_timeline(ax, st):
            rows = [r for r in R if r["extra"].get("frames") or r["extra"].get("keyframes")][:8]
            if not rows:
                return _empty(ax, st, "Not Available – no frames have been extracted yet (use the Frame Analysis tab).")
            for i, r in enumerate(rows):
                dur = r["summary"].get("Duration (s)", 0)
                ax.hlines(i, 0, dur, color=st["grid"], linewidth=5)
                kf = r["extra"].get("keyframes", [])
                if kf:
                    ax.vlines(kf, i - 0.28, i + 0.28, color=st["pal"][3], linewidth=1, label="keyframes" if i == 0 else None)
                fr = [f["time"] for f in r["extra"].get("frames", [])]
                if fr:
                    ax.scatter(fr, [i] * len(fr), color=st["pal"][0], s=22, zorder=3, label="extracted frames" if i == 0 else None)
            ax.set_yticks(range(len(rows)))
            ax.set_yticklabels([r["name"][:20] for r in rows], fontsize=7)
            ax.set_xlabel("Time (s)")
            ax.legend(fontsize=7, frameon=False, labelcolor=st["fg"], loc="upper right")

        def composition(ax, st):
            c = Counter(s["type"] for r in R for s in r["extra"].get("nstreams", []))
            _pie(ax, st, c.most_common()) if c else _empty(ax, st, NA)

        return [("Video Resolution", resolution), ("Codec Distribution", codecs), ("Frame Rate Analysis", fps), ("Bitrate Visualization", bitrate),
                ("Video Duration", duration), ("Audio Stream Distribution", audio), ("Subtitle Stream Statistics", subs),
                ("Video Metadata Completeness", completeness), ("Frame Extraction Timeline", frame_timeline), ("Stream Composition", composition)]

    @staticmethod
    def file(recs):
        R = _ok(recs)

        def entropy(ax, st):
            any_ = False
            for i, r in enumerate(R[:6]):
                prof = r["extra"].get("entropy_profile")
                if prof:
                    any_ = True
                    ax.plot([i_ * 100 / len(prof) for i_ in range(len(prof))], [e for _, e in prof], color=st["pal"][i % len(st["pal"])], label=r["name"][:20], linewidth=1.4)
            if not any_:
                return _empty(ax, st)
            ax.set_ylim(0, 8.2)
            ax.axhline(7.5, color=st["pal"][6], linestyle="--", linewidth=0.8)
            ax.set_xlabel("Position in file (%)")
            ax.set_ylabel("Shannon entropy (bits/byte)")
            ax.legend(fontsize=7, frameon=False, labelcolor=st["fg"])

        def timeline(ax, st):
            pts = sorted((parse_dt(r["fs"].get("Modified")), r["name"][:18]) for r in R if r.get("fs") and parse_dt(r["fs"].get("Modified")))
            if not pts:
                return _empty(ax, st)
            ax.scatter([p[0] for p in pts], range(len(pts)), color=st["pal"][0], s=40)
            ax.set_yticks(range(len(pts)))
            ax.set_yticklabels([p[1] for p in pts], fontsize=7)
            ax.tick_params(axis="x", rotation=20)
            ax.set_xlabel("File modification time")

        def sig(ax, st):
            c = Counter()
            for r in R:
                bad = any("does not match" in t or "disguised" in t for _, t in r["anomalies"])
                nosig = str(r["summary"].get("Detected Type", "")).startswith("Unknown")
                c["Mismatch" if bad else "No signature (text)" if nosig else "Match"] += 1
            _pie(ax, st, c.most_common())

        def sev(ax, st):
            c = Counter(l.title() for r in R for l, _ in r["anomalies"])
            _bars(ax, st, c.most_common(), horiz=False, xlabel="Findings")

        return [("File Type Distribution", lambda ax, st: _bars(ax, st, Counter(r["summary"].get("Detected Type", "?") for r in R).most_common(10), xlabel="Files")),
                ("File Size Comparison", lambda ax, st: _bars(ax, st, [(r["name"], round(r["summary"].get("Size (bytes)", 0) / 1024, 1)) for r in R][:20], xlabel="KB")),
                ("Entropy Profile", entropy),
                ("Signature vs Extension", sig),
                ("Modification Timeline", timeline),
                ("Metadata Completeness", lambda ax, st: _bars(ax, st, [(r["name"], round(r["completeness"] * 100)) for r in R][:20], xlabel="Completeness (%)")),
                ("Findings by Severity", sev)]

    @staticmethod
    def folder(rec):
        ex = rec["extra"]
        files = ex.get("files", [])

        def size_dist(ax, st):
            c = Counter()
            for f in files:
                c[f["top"]] += f["size"]
            _bars(ax, st, [(k, round(v / 1048576, 2)) for k, v in c.most_common(12)], xlabel="MB")

        def timeline(ax, st):
            c = Counter(dt.datetime.fromtimestamp(f["mtime"]).strftime("%Y-%m") for f in files)
            if not c:
                return _empty(ax, st)
            ks = sorted(c)
            ax.bar(range(len(ks)), [c[k] for k in ks], color=st["pal"][0])
            step = max(1, len(ks) // 12)
            ax.set_xticks(range(0, len(ks), step))
            ax.set_xticklabels([ks[i] for i in range(0, len(ks), step)], rotation=45, ha="right")
            ax.set_ylabel("Files modified")

        def dupes(ax, st):
            uniq = len(files) - sum(len(g) for g in ex["dups"])
            _bars(ax, st, [("Unique files", uniq), ("Files in duplicate groups", sum(len(g) for g in ex["dups"])), ("Extra copies (removable)", sum(len(g) - 1 for g in ex["dups"])), ("Duplicate groups", len(ex["dups"]))], xlabel="Count")

        return [("File Extension Distribution", lambda ax, st: _bars(ax, st, Counter(f["ext"] for f in files).most_common(12), xlabel="Files")),
                ("Folder Size Distribution", size_dist),
                ("Largest Files", lambda ax, st: _bars(ax, st, [(f["name"], round(f["size"] / 1048576, 2)) for f in sorted(files, key=lambda x: -x["size"])[:10]], xlabel="MB")),
                ("File Modification Timeline", timeline),
                ("Duplicate File Statistics", dupes),
                ("Metadata Availability", lambda ax, st: _pie(ax, st, Counter(f["meta"] for f in files).most_common())),
                ("File Category Distribution", lambda ax, st: _pie(ax, st, Counter(f["category"] for f in files).most_common()))]

    @staticmethod
    def sanitize(results):
        def status(ax, st):
            _bars(ax, st, Counter(r["status_short"] for r in results).most_common(), horiz=False, xlabel="Files")

        def before_after(ax, st):
            if not results:
                return _empty(ax, st)
            import numpy as np
            x = np.arange(len(results[:12]))
            ax.bar(x - 0.2, [r["before_count"] for r in results[:12]], 0.4, label="Before", color=st["pal"][3])
            ax.bar(x + 0.2, [r["after_count"] for r in results[:12]], 0.4, label="After", color=st["pal"][0])
            ax.set_xticks(x)
            ax.set_xticklabels([r["name"][:14] for r in results[:12]], rotation=30, ha="right")
            ax.set_ylabel("Removable metadata properties")
            ax.legend(fontsize=7, frameon=False, labelcolor=st["fg"])

        return [("Sanitization Status", status), ("Metadata Properties Before vs After", before_after)]

    @staticmethod
    def overview(db):
        st_ = db.stats()

        def cat(ax, st):
            _pie(ax, st, [("Images", st_["images"]), ("Videos", st_["videos"]), ("Files", st_["files"]), ("Folders", st_["folders"]), ("Sanitized", st_["sanitized"])])

        def activity(ax, st):
            rows = db.query("SELECT substr(ts,1,10), COUNT(*) FROM sessions GROUP BY 1 ORDER BY 1 DESC LIMIT 14")[::-1]
            if not rows:
                return _empty(ax, st, "No activity yet")
            ax.bar([r[0][5:] for r in rows], [r[1] for r in rows], color=st["pal"][0])
            ax.tick_params(axis="x", rotation=45)
            ax.set_ylabel("Sessions")

        def props(ax, st):
            rows = db.query("SELECT module, SUM(props) FROM sessions WHERE module!='sanitize' GROUP BY module")
            _bars(ax, st, [(m.title(), p or 0) for m, p in rows], horiz=False, xlabel="Properties extracted")

        return [("File Category Distribution", cat), ("Analysis Activity (last 14 days)", activity), ("Metadata Extraction Statistics", props)]




# --------------------------------------------------------------------------
# Report generator (PDF / HTML / JSON / CSV) - light and METAVEXIS dark themes
# --------------------------------------------------------------------------
HIDDEN_SUMMARY_KEYS = {"Width", "Height", "Duration (s)", "Frame Rate (num)", "Size (bytes)", "File Path", "Start Time (num)", "Bitrate (num)"}
STANDARD_LIMITATIONS = [
    "Results reflect only metadata that is present and readable at analysis time; absence of metadata is not evidence that a file was never modified.",
    "Embedded metadata can be edited, forged or stripped; it should be corroborated with other evidence.",
    "Parsing relies on third-party libraries/tools; unsupported, proprietary or corrupted structures may be partially or wholly unreadable.",
    "File-system timestamps depend on the operating system and on how the file was copied; they are not an authoritative record of creation.",
    "Cryptographic hashes identify file content exactly; any change - including metadata removal - produces a different hash.",
    "Automated anomaly indicators are heuristics, not conclusions, and may produce false positives.",
]
THEME_LIGHT = dict(bg="#f5f8f6", page="#ffffff", ink="#17201b", mut="#5d6b63", line="#d8e0db", head="#1f5f3a", headtxt="#ffffff", row="#ffffff", row2="#f2f6f3",
                   h="#1f5f3a", lime="#7bc10f", key="#24382c", card="#ffffff")
THEME_DARK = dict(bg="#0b0f0d", page="#0f1512", ink="#e6ede8", mut="#9aa9a0", line="#25352b", head="#1f5f3a", headtxt="#ffffff", row="#121a15", row2="#0e1410",
                  h="#a6ff3c", lime="#a6ff3c", key="#c8e6a0", card="#101712")


class ReportGenerator:
    ORDER = ["summary", "hashes", "metadata", "tables", "thumbs", "anomalies", "warnings", "missing"]

    @staticmethod
    def new_id(prefix):
        return f"MVX-{prefix.upper()}-{dt.datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6].upper()}"

    @staticmethod
    def item_from_record(rec):
        return {"name": rec["name"], "path": rec["path"], "kind": rec["kind"],
                "summary": OrderedDict((k, safe_str(v)) for k, v in rec["summary"].items() if k not in HIDDEN_SUMMARY_KEYS),
                "metadata": rec["metadata"], "hashes": rec.get("hashes", {}), "anomalies": rec["anomalies"],
                "warnings": rec["warnings"] + ([f"ERROR: {rec['error']}"] if rec.get("error") else []),
                "missing": rec["missing"], "completeness": round(rec.get("completeness", 0) * 100), "tables": rec.get("tables", {})}

    @classmethod
    def build_model(cls, kind, title, records, observations=None, conclusion=None, extra_limits=None, items=None):
        items = items if items is not None else [cls.item_from_record(r) for r in records]
        sev = Counter(l for it in items for l, _ in it["anomalies"])
        obs = [f"{len(items)} item(s) were analysed in this session."]
        obs += observations or []
        if sev:
            obs.append("Anomaly indicators: " + ", ".join(f"{v} {k}" for k, v in sev.most_common()) + ".")
        else:
            obs.append("No anomaly indicators were raised by the automated checks.")
        fails = [it["name"] for it in items if any(w.startswith("ERROR") for w in it["warnings"])]
        if fails:
            obs.append(f"Extraction failed or was incomplete for: {', '.join(fails[:10])}.")
        concl = conclusion or (f"{len(items)} item(s) were examined by {APP_NAME} {APP_VERSION}. Observations and anomaly indicators above should be reviewed by a qualified "
                               f"examiner and corroborated with independent evidence before being relied upon.")
        return {"id": cls.new_id(kind[:3]), "kind": kind, "title": title, "timestamp": now_iso(), "tool": APP_NAME, "version": APP_VERSION,
                "organization": CFG.get("report_org"), "investigator": CFG.get("report_investigator"), "theme": "light",
                "host": platform_summary(), "items": items, "observations": obs,
                "limitations": STANDARD_LIMITATIONS + (extra_limits or []), "conclusion": concl}

    @staticmethod
    def _prepare(model):
        m = json.loads(json.dumps(model, default=str))
        if CFG.get("report_mask_gps"):
            pat = re.compile(r"gps|location|©xyz", re.I)
            for it in m["items"]:
                for c in list(it["metadata"]):
                    if pat.search(c):
                        it["metadata"][c] = {k: "[masked]" for k in it["metadata"][c]}
                    else:
                        for k in it["metadata"][c]:
                            if pat.search(k):
                                it["metadata"][c][k] = "[masked]"
                for k in list(it["summary"]):
                    if pat.search(k):
                        it["summary"][k] = "[masked]"
                for title, (hdr, rows) in it.get("tables", {}).items():
                    for row in rows:
                        if len(row) > 1 and pat.search(str(row[0])):
                            row[1] = "[masked]"
        return m

    # ------------------------------------------------------------------ JSON / CSV
    @classmethod
    def to_json(cls, model, path):
        Path(path).write_text(json.dumps(cls._prepare(model), indent=2, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def to_csv(cls, model, path):
        m = cls._prepare(model)
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["report_id", "item", "section", "category", "key", "value"])
            for it in m["items"]:
                n = it["name"]
                w.writerow([m["id"], n, "path", "", "path", it["path"], ])
                for k, v in it["summary"].items():
                    w.writerow([m["id"], n, "summary", "", k, v, ])
                for k, v in it["hashes"].items():
                    w.writerow([m["id"], n, "hash", "", k, v, ])
                for c, d in it["metadata"].items():
                    for k, v in d.items():
                        w.writerow([m["id"], n, "metadata", c, k, v, ])
                for title, (hdr, rows) in it.get("tables", {}).items():
                    for r in rows:
                        if hdr and hdr[0] == "Property":
                            w.writerow([m["id"], n, "table", title, r[0], r[1]])
                        else:
                            w.writerow([m["id"], n, "table", title, "", " | ".join(f"{h}={v}" for h, v in zip(hdr, r)), ])
                for l, t in it["anomalies"]:
                    w.writerow([m["id"], n, "anomaly", l, "", t, ])
                for t in it["warnings"]:
                    w.writerow([m["id"], n, "warning", "", "", t, ])
                for t in it["missing"]:
                    w.writerow([m["id"], n, "missing", "", t, "", ])
                for cap, p_ in it.get("thumbs", []):
                    w.writerow([m["id"], n, "thumbnail", "", cap, "", ])
            for t in m["observations"]:
                w.writerow([m["id"], "", "observation", "", "", t, ])
            for t in m["limitations"]:
                w.writerow([m["id"], "", "limitation", "", "", t, ])
            w.writerow([m["id"], "", "conclusion", "", "", m["conclusion"], ])

    # ------------------------------------------------------------------ HTML
    @staticmethod
    def _logo_b64():
        try:
            import base64
            return base64.b64encode(logo_bytes(200)).decode()
        except Exception:
            pass
        return ""

    @classmethod
    def to_html(cls, model, path, charts=None):
        import base64
        m = cls._prepare(model)
        T = THEME_DARK if m.get("theme") == "dark" else THEME_LIGHT
        e = htmlmod.escape

        def table(rows, hdr=None):
            h = "<div class='tw'><table>" + (("<thead><tr>" + "".join(f"<th>{e(str(x))}</th>" for x in hdr) + "</tr></thead>") if hdr else "") + "<tbody>"
            for r in rows:
                cells = []
                for j, c in enumerate(r):
                    s = safe_str(c, 1500)
                    cells.append(f"<td class='{'na' if s.startswith('Not Available') else ''}'>{e(s)}</td>")
                h += "<tr>" + "".join(cells) + "</tr>"
            return h + "</tbody></table></div>"

        css = f"""
:root{{color-scheme:{'dark' if T is THEME_DARK else 'light'};--bg:{T['bg']};--page:{T['page']};--ink:{T['ink']};--mut:{T['mut']};--line:{T['line']};--head:{T['head']};--headtxt:{T['headtxt']};--row:{T['row']};--row2:{T['row2']};--h:{T['h']};--lime:{T['lime']};--key:{T['key']};--card:{T['card']}}}
*{{box-sizing:border-box}}
html,body{{background:var(--bg);color:var(--ink);-webkit-print-color-adjust:exact;print-color-adjust:exact}}
body{{font-family:'Segoe UI',Roboto,Arial,sans-serif;margin:0;line-height:1.5}}
.wrap{{max-width:1080px;margin:0 auto;padding:28px}}
.cover{{background:linear-gradient(135deg,#070a08,#14221a);color:#e8efea;border-radius:10px;padding:40px 44px;border-left:8px solid var(--lime);display:flex;gap:30px;align-items:center}}
.cover .eyebrow{{color:#a6ff3c;letter-spacing:3px;font-size:12px;text-transform:uppercase}}
.cover h1{{margin:6px 0 14px;font-size:30px;letter-spacing:1px;color:#ffffff}}
.cover table{{background:transparent;border:0;margin:0;width:auto;border-collapse:collapse}}
.cover td{{background:transparent !important;border:0;color:#cfd9d3;padding:2px 18px 2px 0;font-size:14px;width:auto}}
.cover td:first-child{{color:#a6ff3c;font-weight:600;width:auto}}
.cover .mono{{font-family:Consolas,'Courier New',monospace;color:#ffffff}}
h2{{border-bottom:2px solid var(--head);padding-bottom:4px;margin-top:38px;color:var(--h)}}
h3{{color:var(--h);margin:22px 0 6px;font-size:15px}}
.tw{{overflow-x:auto;margin:8px 0 14px;border:1px solid var(--line);border-radius:6px}}
table{{border-collapse:collapse;width:100%;font-size:13px;background:var(--row);color:var(--ink)}}
th{{background:var(--head);color:var(--headtxt);text-align:left;padding:7px 10px;font-weight:600}}
td{{border-top:1px solid var(--line);padding:6px 10px;vertical-align:top;word-break:break-word;color:var(--ink);background:var(--row)}}
tr:nth-child(even) td{{background:var(--row2)}}
td:first-child{{font-weight:600;color:var(--key);width:26%}}
td.na{{color:var(--mut);font-style:italic}}
.item{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:6px 20px 16px;margin:18px 0}}
.badge{{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:700;color:#fff}}
.critical{{background:#c9363b}}.warning{{background:#c98300}}.info{{background:#6d5bd0}}
.charts{{display:grid;grid-template-columns:repeat(auto-fit,minmax(440px,1fr));gap:12px}}
.charts img{{width:100%;border:1px solid var(--line);border-radius:6px;background:var(--page)}}
.thumbs{{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px}}
.thumbs img{{width:100%;border:1px solid var(--line);border-radius:4px;display:block}}
figcaption{{font-size:11px;color:var(--mut);word-break:break-all}}
figure{{margin:0}}
ul{{margin:4px 0 4px 20px}}li{{margin:2px 0}}
footer{{margin-top:40px;color:var(--mut);font-size:12px;text-align:center}}
@media print{{.item{{break-inside:auto}}h2,h3{{break-after:avoid}}.tw{{overflow:visible}}}}
"""
        logo = cls._logo_b64()
        parts = [f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(m['title'])} - {e(m['id'])}</title><style>{css}</style></head><body><div class="wrap">
<div class="cover">{('<img src="data:image/png;base64,' + logo + '" width="120" alt="logo">') if logo else ''}
<div><div class="eyebrow">{APP_NAME} – Digital Forensics Report</div><h1>{e(m['title'])}</h1>
<table><tr><td>Report ID</td><td class="mono">{e(m['id'])}</td></tr><tr><td>Generated</td><td>{e(m['timestamp'])}</td></tr>
<tr><td>Tool</td><td>{e(m['tool'])}</td></tr><tr><td>Version</td><td>{e(m.get('version', ''))}</td></tr><tr><td>Host</td><td>{e(m['host'])}</td></tr>
{('<tr><td>Organization</td><td>' + e(m['organization']) + '</td></tr>') if m['organization'] else ''}
{('<tr><td>Examiner</td><td>' + e(m['investigator']) + '</td></tr>') if m['investigator'] else ''}</table></div></div>
<h2>1. Input Information</h2>""" + table([(it["name"], it["path"], it["kind"], f"{it['completeness']}%") for it in m["items"]], ["Item", "Path", "Type", "Metadata completeness"]),
                 "<h2>2. Analysis Observations</h2><ul>" + "".join(f"<li>{e(o)}</li>" for o in m["observations"]) + "</ul>"]
        sec = 3
        if charts:
            parts.append(f"<h2>{sec}. Graphs &amp; Visualizations</h2><div class='charts'>" + "".join(
                f"<figure><img alt='{e(t)}' src='data:image/png;base64,{base64.b64encode(png).decode()}'><figcaption>{e(t)}</figcaption></figure>" for t, png in charts) + "</div>")
            sec += 1
        parts.append(f"<h2>{sec}. Detailed Results</h2>")
        sec += 1
        for i, it in enumerate(m["items"], 1):
            s = f"<div class='item'><h3 style='font-size:18px'>{sec - 1}.{i} {e(it['name'])}</h3>"
            blocks = {
                "summary": lambda: ("<h3>Overview</h3>" + table(it["summary"].items())) if it["summary"] else "",
                "hashes": lambda: ("<h3>Cryptographic Hashes</h3>" + table([(k.upper(), v) for k, v in it["hashes"].items()])) if it["hashes"] else "",
                "metadata": lambda: "".join(f"<h3>{e(c)}</h3>" + table(d.items()) for c, d in it["metadata"].items() if d),
                "tables": lambda: "".join(f"<h3>{e(t)}</h3>" + table(rows, hdr) for t, (hdr, rows) in it.get("tables", {}).items()),
                "thumbs": lambda: ("<h3>Frame / Keyframe Thumbnails</h3><div class='thumbs'>" + "".join(
                    f"<figure><img alt='{e(cap)}' src='data:image/jpeg;base64,{base64.b64encode(Path(p_).read_bytes()).decode()}'><figcaption>{e(cap)}</figcaption></figure>"
                    for cap, p_ in it.get("thumbs", []) if Path(p_).exists()) + "</div>") if it.get("thumbs") else "",
                "anomalies": lambda: ("<h3>Anomaly Indicators</h3><ul>" + "".join(f"<li><span class='badge {l}'>{l.upper()}</span> {e(t)}</li>" for l, t in it["anomalies"]) + "</ul>") if it["anomalies"] else "<h3>Anomaly Indicators</h3><p>No anomaly indicators were raised.</p>",
                "warnings": lambda: ("<h3>Extraction Warnings</h3><ul>" + "".join(f"<li>{e(t)}</li>" for t in it["warnings"]) + "</ul>") if it["warnings"] else "",
                "missing": lambda: ("<h3>Missing / Unavailable Properties</h3><p>" + e("; ".join(it["missing"])) + "</p>") if it["missing"] else "",
            }
            for key in (it.get("order") or cls.ORDER):
                s += blocks[key]()
            parts.append(s + "</div>")
        parts.append(f"<h2>{sec}. Limitations</h2><ul>" + "".join(f"<li>{e(t)}</li>" for t in m["limitations"]) + "</ul>")
        parts.append(f"<h2>{sec + 1}. Conclusion</h2><p>{e(m['conclusion'])}</p><footer>Generated locally by {e(m['tool'])} {e(m.get('version', ''))} &middot; {e(m['id'])} &middot; No data was uploaded.</footer></div></body></html>")
        Path(path).write_text("".join(parts), encoding="utf-8")

    # ------------------------------------------------------------------ PDF
    @classmethod
    def to_pdf(cls, model, path, charts=None):
        if reportlab is None:
            raise RuntimeError("ReportLab is not installed (pip install reportlab) - PDF output unavailable.")
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        from xml.sax.saxutils import escape as xe

        m = cls._prepare(model)
        T = THEME_DARK if m.get("theme") == "dark" else THEME_LIGHT
        C = lambda k: colors.HexColor(T[k])
        ss = getSampleStyleSheet()
        LIME = colors.HexColor("#a6ff3c" if T is THEME_DARK else "#7bc10f")
        H1 = ParagraphStyle("H1", parent=ss["Heading1"], textColor=C("h"), fontSize=16, spaceBefore=14, spaceAfter=6)
        H2 = ParagraphStyle("H2", parent=ss["Heading2"], textColor=C("h") if T is THEME_DARK else C("ink"), fontSize=11.5, spaceBefore=10, spaceAfter=4)
        BD = ParagraphStyle("BD", parent=ss["BodyText"], fontSize=9, leading=12.5, textColor=C("ink"))
        CELL = ParagraphStyle("CELL", parent=ss["BodyText"], fontSize=7.6, leading=9.8, splitLongWords=1, textColor=C("ink"))
        CELLK = ParagraphStyle("CELLK", parent=CELL, fontName="Helvetica-Bold", textColor=C("key"))
        CELLNA = ParagraphStyle("CELLNA", parent=CELL, textColor=C("mut"), fontName="Helvetica-Oblique")
        HDR = ParagraphStyle("HDR", parent=CELL, textColor=colors.white, fontName="Helvetica-Bold")
        CAP = ParagraphStyle("CAP", parent=CELL, fontSize=6.5, leading=8, textColor=C("mut"))
        W = A4[0] - 36 * mm

        def tbl(rows, hdr=None, widths=None):
            data = []
            if hdr:
                data.append([Paragraph(xe(str(h)), HDR) for h in hdr])
            for r in rows:
                data.append([Paragraph(xe(safe_str(c, 900)), CELLNA if safe_str(c).startswith("Not Available") else (CELLK if j == 0 and not hdr else CELL)) for j, c in enumerate(r)])
            if not data:
                return Spacer(1, 1)
            cols = len(data[0])
            if widths is None:
                widths = [W * .28, W * .72] if cols == 2 else [W * .26, W * .54, W * .20] if cols == 3 and hdr and hdr[0] == "Property" else [W / cols] * cols
            t = Table(data, colWidths=widths, repeatRows=1 if hdr else 0)
            style = [("GRID", (0, 0), (-1, -1), 0.3, C("line")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                     ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                     ("ROWBACKGROUNDS", (0, 1 if hdr else 0), (-1, -1), [C("row"), C("row2")])]
            if hdr:
                style.append(("BACKGROUND", (0, 0), (-1, 0), C("head")))
            t.setStyle(TableStyle(style))
            return t

        def paint_bg(canvas):
            canvas.setFillColor(C("bg") if T is THEME_DARK else colors.white)
            canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)

        def footer(canvas, doc):
            canvas.saveState()
            paint_bg(canvas)
            canvas.setFillColor(C("mut"))
            canvas.setFont("Helvetica", 7.5)
            canvas.drawString(18 * mm, 10 * mm, f"{m['tool']} {m.get('version', '')}  |  {m['id']}  |  Generated locally")
            canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
            canvas.setStrokeColor(LIME)
            canvas.line(18 * mm, 14 * mm, A4[0] - 18 * mm, 14 * mm)
            canvas.setFont("Helvetica-Bold", 7.5)
            canvas.setFillColor(LIME if T is THEME_DARK else C("h"))
            canvas.drawString(18 * mm, A4[1] - 10 * mm, f"{APP_NAME} – DIGITAL FORENSICS REPORT")
            canvas.setFillColor(C("mut"))
            canvas.setFont("Helvetica", 7.5)
            canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 10 * mm, m["title"])
            canvas.restoreState()

        def cover(canvas, doc):
            canvas.saveState()
            canvas.setFillColor(colors.HexColor("#070a08"))
            canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
            canvas.setFillColor(colors.HexColor("#a6ff3c"))
            canvas.rect(0, 0, 10 * mm, A4[1], fill=1, stroke=0)
            canvas.restoreState()

        story = [Spacer(1, 28 * mm)]
        try:
            story.append(Image(io.BytesIO(logo_bytes(420)), width=55 * mm, height=55 * mm, hAlign="LEFT"))
        except Exception:
            pass
        wt = ParagraphStyle("wt", parent=ss["Title"], textColor=colors.white, fontSize=26, alignment=0, leading=31)
        ws = ParagraphStyle("ws", parent=ss["BodyText"], textColor=colors.HexColor("#a6ff3c"), fontSize=10, leading=14)
        wb = ParagraphStyle("wb", parent=ss["BodyText"], textColor=colors.HexColor("#dfe8e2"), fontSize=10.5, leading=16)
        story += [Spacer(1, 8 * mm), Paragraph(f"{APP_NAME} – DIGITAL FORENSICS REPORT", ws), Spacer(1, 3 * mm), Paragraph(xe(m["title"]), wt), Spacer(1, 12 * mm)]
        for k, v in (("Report ID", m["id"]), ("Generated", m["timestamp"]), ("Tool", m["tool"]), ("Version", m.get("version", "")), ("Host", m["host"]),
                     ("Organization", m["organization"]), ("Examiner", m["investigator"]), ("Items analysed", len(m["items"]))):
            if v not in ("", None):
                story.append(Paragraph(f"<font color='#a6ff3c'><b>{k}:</b></font> {xe(str(v))}", wb))
        story.append(PageBreak())
        story += [Paragraph("1. Input Information", H1), tbl([(it["name"], it["path"], it["kind"], f"{it['completeness']}%") for it in m["items"]], ["Item", "Path", "Type", "Completeness"], [W * .22, W * .5, W * .13, W * .15])]
        story += [Paragraph("2. Analysis Observations", H1)] + [Paragraph("• " + xe(o), BD) for o in m["observations"]]
        n = 3
        if charts:
            story.append(Paragraph(f"{n}. Graphs & Visualizations", H1))
            n += 1
            for t, png in charts:
                try:
                    w_, h_ = struct.unpack(">II", png[16:24])
                    iw = min(W, 165 * mm)
                    story += [Image(io.BytesIO(png), width=iw, height=iw * h_ / w_), Spacer(1, 3 * mm)]
                except Exception:
                    pass
        story.append(Paragraph(f"{n}. Detailed Results", H1))
        n += 1

        def thumbs_flow(th):
            cells, row = [], []
            tw = (W - 8 * mm) / 3
            for cap, p_ in th:
                try:
                    if not Path(p_).exists():
                        continue
                    wi, hi = PIL_Image.open(p_).size
                    row.append([Image(p_, width=tw - 4 * mm, height=(tw - 4 * mm) * hi / wi), Paragraph(xe(cap), CAP)])
                    if len(row) == 3:
                        cells.append(row)
                        row = []
                except Exception:
                    pass
            if row:
                cells.append(row + [""] * (3 - len(row)))
            if not cells:
                return []
            t = Table(cells, colWidths=[tw] * 3)
            t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOX", (0, 0), (-1, -1), 0.3, C("line")), ("INNERGRID", (0, 0), (-1, -1), 0.3, C("line")),
                                   ("BACKGROUND", (0, 0), (-1, -1), C("row"))]))
            return [Paragraph("Frame / Keyframe Thumbnails", H2), t]

        for i, it in enumerate(m["items"], 1):
            story.append(Paragraph(f"{n - 1}.{i}  {xe(it['name'])}", H1 if T is THEME_DARK else H2))
            blocks = {
                "summary": lambda: [Paragraph("Overview", H2), tbl(list(it["summary"].items()))] if it["summary"] else [],
                "hashes": lambda: [Paragraph("Cryptographic Hashes", H2), tbl([(k.upper(), v) for k, v in it["hashes"].items()])] if it["hashes"] else [],
                "metadata": lambda: sum(([Paragraph(xe(c), H2), tbl(list(d.items())[:400])] for c, d in it["metadata"].items() if d), []),
                "tables": lambda: sum(([Paragraph(xe(t), H2), tbl(rows[:700], hdr)] for t, (hdr, rows) in it.get("tables", {}).items()), []),
                "thumbs": lambda: thumbs_flow(it.get("thumbs", [])),
                "anomalies": lambda: [Paragraph("Anomaly Indicators", H2)] + ([Paragraph(f"<font color='{ {'critical': '#e5484d', 'warning': '#f2a900'}.get(l, '#8b7cf6') }'><b>[{l.upper()}]</b></font> {xe(t)}", BD) for l, t in it["anomalies"]]
                                                                                if it["anomalies"] else [Paragraph("No anomaly indicators were raised.", BD)]),
                "warnings": lambda: ([Paragraph("Extraction Warnings", H2)] + [Paragraph("• " + xe(t), BD) for t in it["warnings"]]) if it["warnings"] else [],
                "missing": lambda: [Paragraph("Missing / Unavailable Properties", H2), Paragraph(xe("; ".join(it["missing"])), BD)] if it["missing"] else [],
            }
            for key in (it.get("order") or cls.ORDER):
                story += blocks[key]()
        story.append(Paragraph(f"{n}. Limitations", H1))
        story += [Paragraph("• " + xe(t), BD) for t in m["limitations"]]
        story += [Paragraph(f"{n + 1}. Conclusion", H1), Paragraph(xe(m["conclusion"]), BD)]
        doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=20 * mm, title=m["title"], author=APP_NAME)
        doc.build(story, onFirstPage=cover, onLaterPages=footer)

    # ------------------------------------------------------------------ orchestration
    @classmethod
    def generate(cls, model, formats, outdir, chart_specs=None, progress=None):
        """Write the report in the requested formats. Returns (paths, errors)."""
        outdir = Path(outdir)
        outdir.mkdir(parents=True, exist_ok=True)
        dark = model.get("theme") == "dark"
        charts = []
        if chart_specs and matplotlib is not None:
            for i, (t, fn) in enumerate(chart_specs):
                try:
                    charts.append((t, fig_png(fn, t, dark=dark)))
                except Exception as e:
                    LOG.warning("report chart failed %s: %s", t, e)
                if progress:
                    progress(int(40 * (i + 1) / len(chart_specs)), f"Rendering chart {i + 1}/{len(chart_specs)}")
        paths, errs = [], []
        for j, f in enumerate(formats):
            p = outdir / f"{model['id']}.{f}"
            try:
                {"json": lambda: cls.to_json(model, p), "csv": lambda: cls.to_csv(model, p),
                 "html": lambda: cls.to_html(model, p, charts), "pdf": lambda: cls.to_pdf(model, p, charts)}[f]()
                paths.append(str(p))
            except Exception as e:
                errs.append(f"{f.upper()}: {e}")
                LOG.error("Report %s failed: %s\n%s", f, e, traceback.format_exc())
            if progress:
                progress(40 + int(60 * (j + 1) / len(formats)), f"Wrote {f.upper()}")
        return paths, errs


class VideoReportGenerator:
    """Builds the Video Forensic Report model (dark METAVEXIS theme) from real extraction results."""
    ORDER = ["summary", "tables", "thumbs", "hashes", "anomalies", "warnings", "missing"]
    HDR = ["Property", "Value"]

    @classmethod
    def item(cls, rec):
        ex, S = rec["extra"], rec["summary"]
        tables = OrderedDict()
        F = ex.get("general", [])
        tables["Video File Information"] = (cls.HDR, [r[:2] for r in F[:5]] + [("Extraction engines", S.get("Extraction Engines", "none"))])
        tables["General Metadata"] = (cls.HDR, [list(r[:2]) for r in F[5:]] or [("General metadata", NA)])
        for key, label, none_msg in (("video_streams", "Video Stream Details", "This video has no video stream."), ("audio_streams", "Audio Stream Details", "This video has no audio streams."),
                                     ("subtitle_streams", "Subtitle Stream Details", "This video has no subtitle streams.")):
            lst = ex.get(key, [])
            if lst:
                for g in lst:
                    tables[g["title"]] = (cls.HDR, [list(r[:2]) for r in g["rows"]])
            else:
                tables[label] = (cls.HDR, [(label, f"Not Available – {none_msg}")])
        emb_rows = []
        for cat, d in ex.get("embedded", {}).items():
            if cat.endswith("(source)"):
                continue
            for k, v in d.items():
                emb_rows.append((f"{cat}: {k}" if cat != "Key Embedded Properties" else k, v))
        tables["Embedded Metadata"] = (cls.HDR, emb_rows or [("Embedded metadata", NA)])
        fr = ex.get("frames", [])
        kt = ex.get("keyframes", [])
        if fr:
            tables["Frame Analysis – Extracted Frames"] = (["#", "Kind", "Time (s)", "Thumbnail", "Original frame", "dHash", "pHash", "Δ vs previous", "Engine"],
                                                           [(f["index"], f["kind"], f"{f['time']:.3f}", f"{f['width']}x{f['height']}", f"{f['src_width']}x{f['src_height']}", f["dhash"], f.get("phash") or NA, "" if f.get("delta") is None else f["delta"], f["engine"]) for f in fr])
        else:
            tables["Frame Analysis"] = (cls.HDR, [("Extracted frames", "Not Available – no frames were extracted for this analysis (frame extraction needs FFmpeg or OpenCV and a decodable video stream).")])
        ft = ex.get("frame_table", [])
        gop = VideoFrameAnalyzer.gop_stats(kt)
        rows = []
        if kt:
            rows += [("Keyframes found (packet scan)", len(kt))] + [(k.replace("_", " ").title(), v) for k, v in gop.items() if k != "keyframes"]
        if ft:
            c = Counter(r["type"] for r in ft)
            rows += [(f"Frames inspected (first {len(ft)})", ", ".join(f"{k}={v}" for k, v in c.items()))]
            mf = ex.get("measured_fps") or {}
            if mf.get("fps"):
                rows.append(("Measured frame rate", f"{mf['fps']} fps (timestamp jitter ratio {mf['jitter']:.2f})"))
        tables["Keyframe / Frame-type Analysis"] = (cls.HDR, rows or [("Keyframe / frame-type scan", "Not Available – not performed in this session (run it from the Frame Analysis tab).")])
        tl = VideoTimelineAnalyzer.build(rec)
        tables["Timeline Information"] = (["Stream", "Type", "Start (s)", "End (s)", "Duration (s)", "Offset vs video start (s)"], tl["rows"] or [("Timeline", "", "", "", "", NA)])
        tables["Timestamps"] = (["Timestamp", "Value"], ex.get("timestamps", []))
        thumbs = [(f"{f['kind']} · {fmt_duration(f['time'])} · dHash {f['dhash']}", f["path"]) for f in (fr + [])][:30]
        return {"name": rec["name"], "path": rec["path"], "kind": "video",
                "summary": OrderedDict((k, safe_str(S.get(k))) for k in ("Filename", "File Size", "Duration", "Resolution", "Frame Rate", "Video Codec", "Audio Codec", "Overall Bitrate",
                                                                      "Total Streams", "Video Streams", "Audio Streams", "Subtitle Streams", "Metadata Properties", "Extraction Engines")),
                "metadata": OrderedDict(), "hashes": rec.get("hashes", {}), "anomalies": rec["anomalies"],
                "warnings": rec["warnings"] + ([f"ERROR: {rec['error']}"] if rec.get("error") else []), "missing": rec["missing"],
                "completeness": round(rec.get("completeness", 0) * 100), "tables": tables, "thumbs": thumbs, "order": cls.ORDER}

    @classmethod
    def build_model(cls, recs, observations=None):
        items = [cls.item(r) for r in recs]
        m = ReportGenerator.build_model("video", "VIDEO FORENSIC REPORT", recs, observations=observations, items=items,
                                        conclusion=(f"{len(items)} video file(s) were examined with the engines listed in each overview. All values above are taken directly from the extraction results; "
                                                    f"properties a video does not expose are reported as unavailable. Anomaly indicators describe technical inconsistencies or missing metadata - ordinary "
                                                    f"metadata differences are not evidence of manipulation - and should be interpreted by a qualified examiner."),
                                        extra_limits=["Container tags, encoder strings and timestamps are written by software and can be changed without affecting video content.",
                                                      "Frame thumbnails are scaled previews of seeked frames and are not forensic image exports.",
                                                      "Values come from several engines (FFprobe, MediaInfo, PyAV, OpenCV, Mutagen); where engines disagree the most reliable value is shown."])
        m["theme"] = "dark"
        return m

    @classmethod
    def generate(cls, model, formats, outdir, chart_specs=None, progress=None):
        return ReportGenerator.generate(model, formats, outdir, chart_specs, progress)


def platform_summary():
    import platform
    return f"{platform.system()} {platform.release()} / Python {platform.python_version()}"


# --------------------------------------------------------------------------
# Embedded application logo (256 px PNG) - keeps the logo available even when the
# exe is built with a plain `pyinstaller --onefile` command and no --add-data.
# --------------------------------------------------------------------------
_EMBEDDED_ICON_B64 = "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"


def logo_bytes(max_side=None):
    """PNG bytes of the METAVEXIS logo: assets/icon.png if present, otherwise the embedded copy."""
    import base64
    data = None
    try:
        p = resource_path("assets/icon.png")
        if p.exists():
            data = p.read_bytes()
    except Exception:
        data = None
    if data is None:
        data = base64.b64decode(_EMBEDDED_ICON_B64)
    if max_side and PIL_Image:
        try:
            im = PIL_Image.open(io.BytesIO(data)).convert("RGBA")
            im.thumbnail((max_side, max_side))
            b = io.BytesIO()
            im.save(b, "PNG")
            return b.getvalue()
        except Exception:
            pass
    return data


# ==========================================================================
# ============================  GRAPHICAL INTERFACE  =======================
# ==========================================================================
try:
    from PySide6 import QtCore, QtGui
    from PySide6 import QtWidgets as W
    from PySide6.QtCore import Qt, Signal, QThread, QSize, QTimer, QUrl, QPropertyAnimation, QEasingCurve
    from PySide6.QtGui import QColor, QDesktopServices, QFont, QIcon, QPainter, QPen, QPixmap, QPolygonF, QBrush
except ImportError:  # pragma: no cover
    sys.stderr.write("METAVEXIS needs PySide6.  Install it with:  pip install PySide6\n")
    sys.exit(1)

MPL_QT = None
if matplotlib is not None:
    try:
        from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as MPL_QT
    except Exception:
        MPL_QT = None

try:
    from PySide6.QtMultimedia import QAudioOutput, QMediaPlayer
    from PySide6.QtMultimediaWidgets import QVideoWidget
    HAS_MULTIMEDIA = True
except Exception:
    HAS_MULTIMEDIA = False

THEMES = {
    "Forest Dark": dict(bg="#0b0f0d", panel="#0f1512", card="#141c17", card2="#1a241e", border="#25352b"),
    "Charcoal": dict(bg="#0f1011", panel="#141617", card="#1a1c1d", card2="#212425", border="#2f3436"),
}
SEV_COLOR = {"critical": "#e5484d", "warning": "#f2a900", "info": "#8b7cf6"}


def theme_colors():
    t = dict(THEMES.get(CFG.get("theme"), THEMES["Forest Dark"]))
    t.update(text="#d8dedb", muted="#8a9a91", accent=CFG.get("accent"), forest="#1f5f3a", amber="#f2a900", red="#e5484d", violet="#8b7cf6")
    return t


QSS = Template(r"""
* { outline: 0; }
QWidget { background: $bg; color: $text; font-family: "Segoe UI","Inter","Roboto","Helvetica Neue",Arial,sans-serif; font-size: 13px; }
QLabel { background: transparent; }
QLabel#Title { font-size: 22px; font-weight: 700; }
QLabel#Subtitle { color: $muted; }
QLabel#Section { font-size: 14px; font-weight: 600; color: $accent; }
QLabel#StatValue { font-size: 26px; font-weight: 700; color: $accent; }
QLabel#StatCaption { color: $muted; font-size: 11px; }
QLabel#Banner { background: #2a2208; border: 1px solid $amber; border-radius: 6px; padding: 8px 12px; color: #ffe29a; }
QLabel#Good { color: $accent; font-weight: 600; }
QLabel#Brand { font-size: 17px; font-weight: 800; letter-spacing: 3px; color: $text; }
QLabel#Ver { color: $muted; font-size: 11px; }
QFrame#Nav { background: $panel; border-right: 1px solid $border; }
QFrame#Card { background: $card; border: 1px solid $border; border-radius: 8px; }
QFrame#Card QLabel, QFrame#Card QCheckBox { background: transparent; }
QFrame#DropZone { background: $panel; border: 2px dashed $forest; border-radius: 8px; }
QFrame#DropZone[hover="true"] { border-color: $accent; background: $card2; }
QFrame#DropZone QLabel { color: $muted; }
QPushButton { background: $card2; border: 1px solid $border; border-radius: 6px; padding: 7px 14px; }
QPushButton:hover { border-color: $accent; }
QPushButton:pressed { background: $forest; }
QPushButton:disabled { color: #56645c; border-color: $border; }
QPushButton#Primary { background: $forest; border: 1px solid $accent; color: #ffffff; font-weight: 600; }
QPushButton#Primary:hover { background: #26784a; }
QPushButton#Danger { border: 1px solid $red; color: #ff9a9d; }
QPushButton#Nav { text-align: left; padding: 11px 18px; border: none; border-left: 3px solid transparent; border-radius: 0; background: transparent; color: $muted; font-size: 13px; }
QPushButton#Nav:hover { background: $card; color: $text; }
QPushButton#Nav:checked { background: $card2; color: $accent; border-left: 3px solid $accent; font-weight: 600; }
QPushButton#Quick { padding: 14px; text-align: left; font-weight: 600; background: $card; }
QLineEdit, QSpinBox, QComboBox, QPlainTextEdit, QTextEdit { background: $panel; border: 1px solid $border; border-radius: 5px; padding: 5px 8px; selection-background-color: $forest; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: $accent; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView { background: $card; border: 1px solid $border; selection-background-color: $forest; }
QPlainTextEdit#Hex { font-family: Consolas,"Cascadia Mono","DejaVu Sans Mono",monospace; font-size: 12px; }
QTabWidget::pane { border: 1px solid $border; border-radius: 6px; top: -1px; background: $card; }
QTabBar::tab { background: $panel; padding: 8px 14px; border: 1px solid $border; border-bottom: none; margin-right: 2px; border-top-left-radius: 6px; border-top-right-radius: 6px; color: $muted; }
QTabBar::tab:hover { color: $text; }
QTabBar::tab:selected { background: $card; color: $accent; border-bottom: 2px solid $accent; }
QHeaderView::section { background: $card2; color: $text; padding: 6px 8px; border: none; border-right: 1px solid $border; border-bottom: 1px solid $border; font-weight: 600; }
QTableWidget, QTreeWidget, QListWidget { background: $card; alternate-background-color: $panel; border: 1px solid $border; gridline-color: $border; selection-background-color: $forest; selection-color: #ffffff; }
QListWidget::item { padding: 6px 8px; }
QTreeWidget::item { padding: 3px 2px; }
QScrollArea, QStackedWidget { border: none; background: transparent; }
QScrollBar:vertical { background: $panel; width: 11px; margin: 0; }
QScrollBar::handle:vertical { background: $border; border-radius: 5px; min-height: 28px; }
QScrollBar::handle:vertical:hover { background: $forest; }
QScrollBar:horizontal { background: $panel; height: 11px; }
QScrollBar::handle:horizontal { background: $border; border-radius: 5px; min-width: 28px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QProgressBar { border: 1px solid $border; border-radius: 4px; background: $panel; text-align: center; height: 16px; }
QProgressBar::chunk { background: $accent; border-radius: 3px; }
QCheckBox { spacing: 8px; }
QCheckBox::indicator { width: 15px; height: 15px; border: 1px solid $border; border-radius: 3px; background: $panel; }
QCheckBox::indicator:checked { background: $accent; border-color: $accent; }
QSlider::groove:horizontal { height: 4px; background: $border; border-radius: 2px; }
QSlider::handle:horizontal { background: $accent; width: 12px; margin: -5px 0; border-radius: 6px; }
QSplitter::handle { background: $border; }
QToolTip { background: $card2; color: $text; border: 1px solid $accent; padding: 4px; }
QMenu { background: $card; border: 1px solid $border; }
QMenu::item:selected { background: $forest; }
QMessageBox, QDialog { background: $bg; }
""")


def build_qss():
    return QSS.safe_substitute(theme_colors())


# --------------------------------------------------------------------------
# Custom vector icons (no external assets needed)
# --------------------------------------------------------------------------
def make_icon(name, on="#a6ff3c", off="#8a9a91", size=22):
    icon = QIcon()
    for color, state in ((off, QIcon.Off), (on, QIcon.On)):
        pm = QPixmap(size * 2, size * 2)
        pm.fill(Qt.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.Antialiasing)
        p.scale(size * 2 / 24.0, size * 2 / 24.0)
        pen = QPen(QColor(color), 1.7)
        pen.setCapStyle(Qt.RoundCap)
        pen.setJoinStyle(Qt.RoundJoin)
        p.setPen(pen)
        p.setBrush(Qt.NoBrush)
        pts = lambda *xy: QPolygonF([QtCore.QPointF(xy[i], xy[i + 1]) for i in range(0, len(xy), 2)])
        if name == "overview":
            for x, y in ((3, 3), (13.5, 3), (3, 13.5), (13.5, 13.5)):
                p.drawRoundedRect(x, y, 7.5, 7.5, 1.6, 1.6)
        elif name == "image":
            p.drawRoundedRect(3, 4, 18, 16, 2, 2)
            p.drawEllipse(QtCore.QPointF(8.5, 9.5), 1.8, 1.8)
            p.drawPolyline(pts(3.5, 18, 9, 13, 13, 17, 16, 14, 20.5, 18.5))
        elif name == "folder":
            p.drawPolygon(pts(3, 6, 9, 6, 11, 8.5, 21, 8.5, 21, 19, 3, 19))
        elif name == "video":
            p.drawRoundedRect(3, 6, 13, 12, 2, 2)
            p.drawPolygon(pts(16, 10.5, 21, 7.5, 21, 16.5, 16, 13.5))
        elif name == "file":
            p.drawPolygon(pts(6, 3, 14, 3, 19, 8, 19, 21, 6, 21))
            p.drawPolyline(pts(14, 3, 14, 8, 19, 8))
            p.drawLine(9, 13, 16, 13)
            p.drawLine(9, 16.5, 16, 16.5)
        elif name == "shield":
            p.drawPolygon(pts(12, 3, 20, 6, 20, 12, 17, 17, 12, 21, 7, 17, 4, 12, 4, 6))
            p.drawLine(9.3, 9.3, 14.7, 14.7)
            p.drawLine(14.7, 9.3, 9.3, 14.7)
        elif name == "gear":
            p.drawEllipse(QtCore.QPointF(12, 12), 3, 3)
            p.drawEllipse(QtCore.QPointF(12, 12), 6.3, 6.3)
            import math as _m
            for k in range(8):
                a = k * _m.pi / 4
                p.drawLine(QtCore.QPointF(12 + 6.3 * _m.cos(a), 12 + 6.3 * _m.sin(a)), QtCore.QPointF(12 + 9 * _m.cos(a), 12 + 9 * _m.sin(a)))
        elif name == "info":
            p.drawEllipse(QtCore.QPointF(12, 12), 9, 9)
            p.drawLine(12, 11, 12, 17)
            p.drawPoint(QtCore.QPointF(12, 7.6))
        p.end()
        icon.addPixmap(pm, QIcon.Normal, state)
    return icon


def logo_pixmap(max_side=96):
    pm = QPixmap()
    try:
        pm.loadFromData(logo_bytes(max_side * 2))
        if not pm.isNull():
            pm = pm.scaled(max_side, max_side, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    except Exception:
        pass
    return pm


def app_icon():
    pm0 = logo_pixmap(256)
    if not pm0.isNull():
        return QIcon(pm0)
    pm = QPixmap(128, 128)
    pm.fill(Qt.transparent)
    q = QPainter(pm)
    q.setRenderHint(QPainter.Antialiasing)
    q.setBrush(QColor("#1f5f3a"))
    q.setPen(QPen(QColor("#a6ff3c"), 5))
    q.drawPolygon(QPolygonF([QtCore.QPointF(*xy) for xy in ((64, 8), (112, 28), (112, 66), (64, 120), (16, 66), (16, 28))]))
    q.end()
    return QIcon(pm)


# --------------------------------------------------------------------------
# Background worker architecture
# --------------------------------------------------------------------------
class Worker(QThread):
    progress = Signal(int, str)
    finished_ok = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self.fn = fn
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def is_cancelled(self):
        return self._cancel

    def report(self, pct, msg=""):
        self.progress.emit(int(pct), str(msg))

    def run(self):
        try:
            res = self.fn(self)
        except Cancelled:
            self.cancelled.emit()
            return
        except Exception as e:
            LOG.error("Worker failure: %s\n%s", e, traceback.format_exc())
            self.failed.emit(f"{type(e).__name__}: {e}")
            return
        self.finished_ok.emit(res)


class TaskBar(W.QWidget):
    started = Signal()
    ended = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self._done = None
        self._err = None
        lay = W.QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.lbl = W.QLabel("")
        self.lbl.setObjectName("Subtitle")
        self.bar = W.QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setFixedWidth(260)
        self.btn = W.QPushButton("Cancel")
        self.btn.setObjectName("Danger")
        self.btn.clicked.connect(self.cancel)
        lay.addWidget(self.lbl, 1)
        lay.addWidget(self.bar)
        lay.addWidget(self.btn)
        self.setVisible(False)

    def busy(self):
        return self.worker is not None and self.worker.isRunning()

    def run(self, fn, on_done, on_error=None):
        if self.busy():
            W.QMessageBox.information(self, APP_NAME, "An operation is already running. Please wait or cancel it first.")
            return False
        self._done, self._err = on_done, on_error
        self.worker = Worker(fn, self)
        self.worker.progress.connect(self._prog)
        self.worker.finished_ok.connect(self._ok)
        self.worker.failed.connect(self._fail)
        self.worker.cancelled.connect(self._cancelled)
        self.bar.setRange(0, 0)
        self.lbl.setText("Starting...")
        self.setVisible(True)
        self.started.emit()
        self.worker.start()
        return True

    def _prog(self, pct, msg):
        if pct < 0:
            self.bar.setRange(0, 0)
        else:
            self.bar.setRange(0, 100)
            self.bar.setValue(min(100, pct))
        self.lbl.setText(msg)

    def _end(self):
        self.setVisible(False)
        self.ended.emit()

    def _ok(self, res):
        self._end()
        if self._done:
            try:
                self._done(res)
            except Exception as e:
                LOG.error("UI update failed: %s\n%s", e, traceback.format_exc())
                W.QMessageBox.warning(self, APP_NAME, f"Result display failed: {e}")

    def _fail(self, msg):
        self._end()
        if self._err:
            self._err(msg)
        else:
            W.QMessageBox.warning(self, APP_NAME, f"Operation failed:\n{msg}")

    def _cancelled(self):
        self._end()
        self.lbl.setText("Cancelled")

    def cancel(self):
        if self.worker:
            self.worker.cancel()
            self.lbl.setText("Cancelling...")

    def shutdown(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(4000)


# --------------------------------------------------------------------------
# Reusable widgets
# --------------------------------------------------------------------------
class Card(W.QFrame):
    def __init__(self, title="", parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.v = W.QVBoxLayout(self)
        self.v.setContentsMargins(14, 12, 14, 12)
        self.v.setSpacing(8)
        if title:
            lab = W.QLabel(title)
            lab.setObjectName("Section")
            self.v.addWidget(lab)

    def add(self, w):
        self.v.addWidget(w)
        return w


class StatCard(Card):
    def __init__(self, caption, value="0", parent=None):
        super().__init__("", parent)
        self.val = W.QLabel(str(value))
        self.val.setObjectName("StatValue")
        cap = W.QLabel(caption)
        cap.setObjectName("StatCaption")
        self.v.setSpacing(2)
        self.v.addWidget(self.val)
        self.v.addWidget(cap)
        eff = W.QGraphicsDropShadowEffect(self)
        c = QColor(CFG.get("accent"))
        c.setAlpha(55)
        eff.setColor(c)
        eff.setBlurRadius(16)
        eff.setOffset(0, 0)
        self.setGraphicsEffect(eff)

    def set(self, v):
        self.val.setText(str(v))


class DropZone(W.QFrame):
    dropped = Signal(list)
    clicked = Signal()

    def __init__(self, text, parent=None):
        super().__init__(parent)
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setCursor(Qt.PointingHandCursor)
        lay = W.QVBoxLayout(self)
        self.lbl = W.QLabel(text)
        self.lbl.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.lbl)

    def _hover(self, on):
        self.setProperty("hover", on)
        self.style().unpolish(self)
        self.style().polish(self)

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
            self._hover(True)

    def dragLeaveEvent(self, e):
        self._hover(False)

    def dropEvent(self, e):
        self._hover(False)
        paths = [u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()]
        if paths:
            self.dropped.emit(paths)

    def mousePressEvent(self, e):
        self.clicked.emit()


def make_table(headers=None, stretch_last=True):
    t = W.QTableWidget()
    t.setAlternatingRowColors(True)
    t.setSelectionBehavior(W.QAbstractItemView.SelectRows)
    t.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
    t.verticalHeader().setVisible(False)
    t.horizontalHeader().setStretchLastSection(stretch_last)
    t.setWordWrap(False)
    if headers:
        t.setColumnCount(len(headers))
        t.setHorizontalHeaderLabels(headers)
    return t


def fill_table(tbl, headers, rows, colors=None, max_col=460):
    """colors: optional {(row, col): '#hex'}"""
    tbl.setSortingEnabled(False)
    tbl.clear()
    tbl.setColumnCount(len(headers))
    tbl.setHorizontalHeaderLabels(headers)
    tbl.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            it = W.QTableWidgetItem()
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                it.setData(Qt.DisplayRole, val)
            else:
                it.setText(str(val))
            it.setToolTip(str(val)[:600])
            if colors and (r, c) in colors:
                it.setForeground(QColor(colors[(r, c)]))
            tbl.setItem(r, c, it)
    tbl.resizeColumnsToContents()
    for c in range(len(headers)):
        if tbl.columnWidth(c) > max_col:
            tbl.setColumnWidth(c, max_col)
    tbl.setSortingEnabled(True)


def kv_table(items):
    t = make_table(["Property", "Value"])
    fill_table(t, ["Property", "Value"], list(items))
    return t


def load_pixmap(path, max_side=720):
    pm = QPixmap(str(path))
    if pm.isNull() and PIL_Image:
        try:
            im = PIL_Image.open(path)
            im.thumbnail((max_side, max_side))
            b = io.BytesIO()
            im.convert("RGB").save(b, "PNG")
            pm = QPixmap()
            pm.loadFromData(b.getvalue())
        except Exception:
            pm = QPixmap()
    if not pm.isNull() and max(pm.width(), pm.height()) > max_side:
        pm = pm.scaled(max_side, max_side, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    return pm


def pick_dir(parent, title="Select folder"):
    return W.QFileDialog.getExistingDirectory(parent, title, CFG.get("last_dir", str(Path.home())))


def expand_paths(paths, exts=None, limit=5000):
    out = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            for dp, _, fns in os.walk(pp):
                for fn in fns:
                    if exts is None or Path(fn).suffix.lower() in exts:
                        out.append(os.path.join(dp, fn))
                        if len(out) >= limit:
                            return out
        elif pp.is_file() and (exts is None or pp.suffix.lower() in exts):
            out.append(str(pp))
    return out


class MetaTree(W.QWidget):
    """Searchable, filterable metadata explorer."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.md = {}
        lay = W.QVBoxLayout(self)
        row = W.QHBoxLayout()
        self.search = W.QLineEdit()
        self.search.setPlaceholderText("Search metadata (property name or value)...")
        self.search.setClearButtonEnabled(True)
        self.cat = W.QComboBox()
        self.cat.setMinimumWidth(190)
        self.count = W.QLabel("")
        self.count.setObjectName("Subtitle")
        row.addWidget(self.search, 1)
        row.addWidget(self.cat)
        row.addWidget(self.count)
        lay.addLayout(row)
        self.tree = W.QTreeWidget()
        self.tree.setHeaderLabels(["Category / Property", "Value"])
        self.tree.setAlternatingRowColors(True)
        self.tree.setColumnWidth(0, 300)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        lay.addWidget(self.tree)
        self.search.textChanged.connect(self._render)
        self.cat.currentIndexChanged.connect(self._render)

    def load(self, metadata):
        self.md = metadata or {}
        self.cat.blockSignals(True)
        self.cat.clear()
        self.cat.addItem("All categories")
        self.cat.addItems(list(self.md.keys()))
        self.cat.blockSignals(False)
        self._render()

    def _render(self, *_):
        self.tree.clear()
        q = self.search.text().strip().lower()
        sel = self.cat.currentText()
        total = 0
        for c, d in self.md.items():
            if sel not in ("All categories", "") and c != sel:
                continue
            rows = [(k, v) for k, v in d.items() if not q or q in str(k).lower() or q in str(v).lower() or q in c.lower()][:3000]
            if not rows and q:
                continue
            top = W.QTreeWidgetItem([f"{c}  ({len(rows)})", ""])
            f = top.font(0)
            f.setBold(True)
            top.setFont(0, f)
            top.setForeground(0, QColor(CFG.get("accent")))
            self.tree.addTopLevelItem(top)
            for k, v in rows:
                it = W.QTreeWidgetItem([str(k), str(v)])
                it.setToolTip(1, str(v)[:800])
                top.addChild(it)
            top.setExpanded(True)
            total += len(rows)
        self.count.setText(f"{total} properties")

    def _menu(self, pos):
        it = self.tree.itemAt(pos)
        if not it or not it.parent():
            return
        m = W.QMenu(self)
        a1 = m.addAction("Copy value")
        a2 = m.addAction("Copy property: value")
        act = m.exec(self.tree.viewport().mapToGlobal(pos))
        if act == a1:
            W.QApplication.clipboard().setText(it.text(1))
        elif act == a2:
            W.QApplication.clipboard().setText(f"{it.text(0)}: {it.text(1)}")


class PropTree(W.QWidget):
    """Searchable, expandable property viewer: groups -> (Property, Value, Source).  'Not Available' rows are shown muted."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.groups, self.empty = [], NA
        lay = W.QVBoxLayout(self)
        row = W.QHBoxLayout()
        self.search = W.QLineEdit()
        self.search.setPlaceholderText("Search properties or values...")
        self.search.setClearButtonEnabled(True)
        self.count = W.QLabel("")
        self.count.setObjectName("Subtitle")
        be, bc = W.QPushButton("Expand all"), W.QPushButton("Collapse all")
        row.addWidget(self.search, 1)
        row.addWidget(self.count)
        row.addWidget(be)
        row.addWidget(bc)
        lay.addLayout(row)
        self.tree = W.QTreeWidget()
        self.tree.setHeaderLabels(["Property", "Value"])
        self.tree.setAlternatingRowColors(True)
        self.tree.setColumnWidth(0, 280)
        lay.addWidget(self.tree)
        be.clicked.connect(self.tree.expandAll)
        bc.clicked.connect(self.tree.collapseAll)
        self.search.textChanged.connect(self._render)

    def load(self, groups, empty_msg=None):
        self.groups, self.empty = groups or [], empty_msg or NA
        self._render()

    def _render(self, *_):
        self.tree.clear()
        q = self.search.text().strip().lower()
        if not self.groups:
            it = W.QTreeWidgetItem([self.empty, ""])
            it.setForeground(0, QColor("#8a9a91"))
            self.tree.addTopLevelItem(it)
            self.count.setText("")
            return
        total = avail = 0
        for title, rows in self.groups:
            sel = [(r[0], r[1]) for r in rows if not q or q in str(r[0]).lower() or q in str(r[1]).lower()]
            if q and not sel:
                continue
            top = W.QTreeWidgetItem([title, f"{len(sel)} properties"])
            f = top.font(0)
            f.setBold(True)
            top.setFont(0, f)
            top.setForeground(0, QColor(CFG.get("accent")))
            self.tree.addTopLevelItem(top)
            for prop, val in sel:
                it = W.QTreeWidgetItem([str(prop), str(val)])
                it.setToolTip(1, str(val)[:800])
                if str(val).startswith("Not Available"):
                    it.setForeground(1, QColor("#8a9a91"))
                    ff = it.font(1)
                    ff.setItalic(True)
                    it.setFont(1, ff)
                else:
                    avail += 1
                total += 1
                top.addChild(it)
            top.setExpanded(True)
        self.count.setText(f"{avail} available / {total} listed")


class ChartBox(W.QWidget):
    """One interactive chart: scroll-wheel zoom, drag to pan, double-click reset, PNG export."""

    def __init__(self, draw, title, parent=None):
        super().__init__(parent)
        self.title = title
        self.fig = make_figure(draw, title, dark=True)
        lay = W.QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(2)
        row = W.QHBoxLayout()
        row.addStretch(1)
        b = W.QPushButton("Save PNG")
        b.setStyleSheet("padding:2px 10px;font-size:11px;")
        b.clicked.connect(self.save)
        row.addWidget(b)
        lay.addLayout(row)
        self.canvas = MPL_QT(self.fig)
        self.canvas.setMinimumSize(430, 300)
        lay.addWidget(self.canvas)
        self._pan = None
        self._home = {}
        for ax in self.fig.axes:
            self._home[ax] = (ax.get_xlim(), ax.get_ylim())
        self.canvas.mpl_connect("scroll_event", self._scroll)
        self.canvas.mpl_connect("button_press_event", self._press)
        self.canvas.mpl_connect("motion_notify_event", self._move)
        self.canvas.mpl_connect("button_release_event", lambda e: setattr(self, "_pan", None))

    def _zoomable(self, ax):
        return ax is not None and ax.get_aspect() != "equal" and ax.get_xlim() != (0.0, 1.0)

    def _scroll(self, e):
        ax = e.inaxes
        if not self._zoomable(ax):
            return
        f = 0.8 if e.button == "up" else 1.25
        x0, x1 = ax.get_xlim()
        y0, y1 = ax.get_ylim()
        ax.set_xlim(e.xdata - (e.xdata - x0) * f, e.xdata + (x1 - e.xdata) * f)
        ax.set_ylim(e.ydata - (e.ydata - y0) * f, e.ydata + (y1 - e.ydata) * f)
        self.canvas.draw_idle()

    def _press(self, e):
        if e.inaxes is None:
            return
        if e.dblclick and e.inaxes in self._home:
            e.inaxes.set_xlim(self._home[e.inaxes][0])
            e.inaxes.set_ylim(self._home[e.inaxes][1])
            self.canvas.draw_idle()
        elif self._zoomable(e.inaxes):
            self._pan = (e.inaxes, e.xdata, e.ydata)

    def _move(self, e):
        if not self._pan or e.inaxes is not self._pan[0] or e.xdata is None:
            return
        ax, x, y = self._pan
        dx, dy = x - e.xdata, y - e.ydata
        ax.set_xlim(ax.get_xlim()[0] + dx, ax.get_xlim()[1] + dx)
        ax.set_ylim(ax.get_ylim()[0] + dy, ax.get_ylim()[1] + dy)
        self.canvas.draw_idle()

    def save(self):
        fn, _ = W.QFileDialog.getSaveFileName(self, "Save chart", str(Path(CFG.get("export_dir")) / (re.sub(r"\W+", "_", self.title) + ".png")), "PNG image (*.png)")
        if fn:
            self.fig.savefig(fn, dpi=160, facecolor=self.fig.get_facecolor())


class ChartsView(W.QScrollArea):
    def __init__(self, columns=2, parent=None):
        super().__init__(parent)
        self.columns = columns
        self.setWidgetResizable(True)
        self.host = W.QWidget()
        self.grid = W.QGridLayout(self.host)
        self.grid.setSpacing(12)
        self.setWidget(self.host)
        self.boxes = []

    def set_specs(self, specs):
        for b in self.boxes:
            b.setParent(None)
            b.deleteLater()
        self.boxes = []
        if MPL_QT is None:
            lab = W.QLabel("Charts need Matplotlib (pip install matplotlib).")
            self.grid.addWidget(lab, 0, 0)
            self.boxes.append(lab)
            return
        if not specs:
            lab = W.QLabel("Run an analysis to see visualizations.")
            lab.setObjectName("Subtitle")
            self.grid.addWidget(lab, 0, 0)
            self.boxes.append(lab)
            return
        for i, (title, fn) in enumerate(specs):
            box = ChartBox(fn, title)
            self.grid.addWidget(box, i // self.columns, i % self.columns)
            self.boxes.append(box)


class ReportPanel(Card):
    """Per-module report generator interface."""

    def __init__(self, title, provider, parent=None):
        super().__init__(title, parent)
        self.provider = provider
        self.last_dir = None
        info = W.QLabel("Reports are built from the actual results currently loaded in this module and include the cover page, report ID, "
                        "metadata tables, hashes, charts, anomaly indicators, warnings, limitations and conclusion.")
        info.setWordWrap(True)
        info.setObjectName("Subtitle")
        self.add(info)
        row = W.QHBoxLayout()
        self.cb = {}
        for f, on in (("pdf", True), ("html", True), ("json", False), ("csv", False)):
            c = W.QCheckBox(f.upper())
            c.setChecked(on)
            self.cb[f] = c
            row.addWidget(c)
        self.charts = W.QCheckBox("Include graphs")
        self.charts.setChecked(bool(CFG.get("report_charts")))
        row.addWidget(self.charts)
        row.addStretch(1)
        self.v.addLayout(row)
        row2 = W.QHBoxLayout()
        self.out = W.QLineEdit(str(Path(CFG.get("export_dir")) / "Reports"))
        b = W.QPushButton("Browse...")
        b.clicked.connect(self._browse)
        row2.addWidget(W.QLabel("Output folder:"))
        row2.addWidget(self.out, 1)
        row2.addWidget(b)
        self.v.addLayout(row2)
        self.go = W.QPushButton("Generate Report")
        self.go.setObjectName("Primary")
        self.go.clicked.connect(self.generate)
        self.add(self.go)
        self.task = TaskBar()
        self.add(self.task)
        self.result = W.QLabel("")
        self.result.setWordWrap(True)
        self.result.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.add(self.result)
        self.openb = W.QPushButton("Open report folder")
        self.openb.setVisible(False)
        self.openb.clicked.connect(lambda: self.last_dir and QDesktopServices.openUrl(QUrl.fromLocalFile(self.last_dir)))
        self.add(self.openb)
        self.v.addStretch(1)

    def _browse(self):
        d = pick_dir(self, "Report output folder")
        if d:
            self.out.setText(d)

    def generate(self):
        fmts = [f for f, c in self.cb.items() if c.isChecked()]
        if not fmts:
            W.QMessageBox.information(self, APP_NAME, "Select at least one output format.")
            return
        r = self.provider()
        if r is None:
            W.QMessageBox.information(self, APP_NAME, "Nothing to report yet - run an analysis first.")
            return
        model, specs = r
        outdir = self.out.text().strip() or str(Path(CFG.get("export_dir")) / "Reports")
        use = self.charts.isChecked()

        def job(w):
            return ReportGenerator.generate(model, fmts, outdir, specs if use else None, progress=lambda p, m: w.report(p, m))

        self.result.setText("")
        self.task.run(job, lambda res: self._done(res, outdir))

    def _done(self, res, outdir):
        paths, errs = res
        self.last_dir = outdir
        txt = f"<b style='color:{CFG.get('accent')}'>Report generated</b><br>" + "<br>".join(htmlmod.escape(p) for p in paths)
        if errs:
            txt += "<br><span style='color:#e5484d'>" + "<br>".join(htmlmod.escape(e) for e in errs) + "</span>"
        self.result.setText(txt)
        self.openb.setVisible(bool(paths))


class ModuleBase(W.QWidget):
    changed = Signal()

    def __init__(self, title, subtitle, parent=None):
        super().__init__(parent)
        self.outer = W.QVBoxLayout(self)
        self.outer.setContentsMargins(22, 18, 22, 14)
        self.outer.setSpacing(10)
        t = W.QLabel(title)
        t.setObjectName("Title")
        s = W.QLabel(subtitle)
        s.setObjectName("Subtitle")
        s.setWordWrap(True)
        self.outer.addWidget(t)
        self.outer.addWidget(s)
        self.task = TaskBar()
        self.outer.addWidget(self.task)
        self._tmp = []

    def cleanup(self):
        self.task.shutdown()
        for d in self._tmp:
            shutil.rmtree(d, ignore_errors=True)

    def warn(self, msg):
        W.QMessageBox.warning(self, APP_NAME, msg)

    def remember_dir(self, p):
        CFG.set("last_dir", str(Path(p).parent if Path(p).is_file() else p))


class DependencyDialog(W.QDialog):
    """Non-blocking progress window for the dependency installer (runs the work in a QThread)."""

    def __init__(self, parent, title):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(680, 420)
        lay = W.QVBoxLayout(self)
        self.head = W.QLabel(title)
        self.head.setObjectName("Section")
        self.bar = W.QProgressBar()
        self.bar.setRange(0, 0)
        self.log = W.QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setObjectName("Hex")
        self.btn = W.QPushButton("Cancel")
        self.btn.clicked.connect(self._click)
        lay.addWidget(self.head)
        lay.addWidget(self.bar)
        lay.addWidget(self.log, 1)
        lay.addWidget(self.btn)
        self.worker = None
        self.finished_flag = False

    def start(self, fn, on_done):
        self._on_done = on_done
        self.worker = Worker(fn, self)
        self.worker.progress.connect(self._prog)
        self.worker.finished_ok.connect(self._ok)
        self.worker.failed.connect(self._fail)
        self.worker.cancelled.connect(lambda: self._end("Cancelled by user."))
        self.show()
        self.worker.start()

    def _prog(self, pct, msg):
        if pct < 0:
            self.bar.setRange(0, 0)
        else:
            self.bar.setRange(0, 100)
            self.bar.setValue(min(100, pct))
        if msg:
            self.log.appendPlainText(msg)

    def _end(self, msg):
        self.finished_flag = True
        self.bar.setRange(0, 100)
        self.bar.setValue(100)
        self.log.appendPlainText(msg)
        self.btn.setText("Close")

    def _ok(self, res):
        self._end("Finished.")
        try:
            self._on_done(res)
        except Exception as e:
            LOG.error("dependency callback failed: %s", e)
            self.log.appendPlainText(f"Internal error: {e}")

    def _fail(self, msg):
        self._end(f"FAILED: {msg}")
        LOG.error("Dependency job failed: %s", msg)
        try:
            self._on_done(None)
        except Exception:
            pass

    def _click(self):
        if self.finished_flag or not (self.worker and self.worker.isRunning()):
            self.close()
        else:
            self.worker.cancel()
            self.btn.setEnabled(False)

    def shutdown(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(4000)


# --------------------------------------------------------------------------
# Shared framework for the multi-file analysis workspaces
# --------------------------------------------------------------------------
class MultiFileModule(ModuleBase):
    """Common plumbing (queue, list, background analysis, hash/compare/anomaly/report tabs).
    Each subclass supplies its own analyzer, dashboards, charts and report model."""
    KIND = ""
    TITLE = ""
    SUBTITLE = ""
    DROP_TEXT = "Drop files here or click to browse"
    EXTS = None
    FILTER = "All files (*)"
    REPORT_TITLE = "Analysis Report"
    COMPARE_PREVIEW = False

    def analyze_one(self, path, w):  # overridden
        raise NotImplementedError

    def charts_for(self, results):
        return []

    def specific_tabs(self):
        return []

    def assemble_tabs(self):
        for title, wdg in self.specific_tabs():
            self.tabs.addTab(wdg, title)
        self.tabs.addTab(self.meta, "Metadata Explorer")
        self.tabs.addTab(self.charts, "Visualizations")
        self.tabs.addTab(self.hash_w, "Hash Analyzer")
        self.tabs.addTab(self.cmp_w, "Compare")
        self.tabs.addTab(self.an_w, "Anomalies")
        self.tabs.addTab(self.report_w, "Report")

    def on_select(self, rec):
        pass

    def on_results_changed(self):
        pass

    def observations(self):
        return []

    def __init__(self):
        super().__init__(self.TITLE, self.SUBTITLE)
        self.results = []
        top = W.QHBoxLayout()
        self.drop = DropZone(self.DROP_TEXT)
        self.drop.setFixedHeight(76)
        self.drop.dropped.connect(self.add_paths)
        self.drop.clicked.connect(self.browse)
        top.addWidget(self.drop, 1)
        col = W.QVBoxLayout()
        b1 = W.QPushButton("Add files...")
        b1.setObjectName("Primary")
        b1.clicked.connect(self.browse)
        b2 = W.QPushButton("Clear all")
        b2.clicked.connect(self.clear)
        col.addWidget(b1)
        col.addWidget(b2)
        top.addLayout(col)
        self.outer.addLayout(top)
        split = W.QSplitter(Qt.Horizontal)
        left = W.QWidget()
        ll = W.QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.addWidget(W.QLabel("Loaded items"))
        self.list = W.QListWidget()
        self.list.currentRowChanged.connect(self._select)
        ll.addWidget(self.list)
        split.addWidget(left)
        self.tabs = W.QTabWidget()
        self.meta = MetaTree()
        self.charts = ChartsView(2)
        self.hash_w = self._build_hash_tab()
        self.cmp_w = self._build_compare_tab()
        self.an_w = self._build_anomaly_tab()
        self.report = ReportPanel(f"{self.KIND.title()} Report Generator", self._report)
        self.report_w = W.QScrollArea()
        self.report_w.setWidgetResizable(True)
        self.report_w.setWidget(self.report)
        self.assemble_tabs()
        split.addWidget(self.tabs)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([240, 900])
        self.outer.addWidget(split, 1)

    # ---------------------------------------------------------------- input
    def browse(self):
        files, _ = W.QFileDialog.getOpenFileNames(self, "Select files", CFG.get("last_dir", str(Path.home())), self.FILTER)
        if files:
            self.add_paths(files)

    def add_paths(self, paths):
        try:
            files = expand_paths(paths, self.EXTS)
        except Exception as e:
            return self.warn(f"Could not read the selected paths: {e}")
        known = {r["path"] for r in self.results}
        new = []
        for f in files:
            try:
                validate_path(f)
            except ValueError as e:
                LOG.warning("%s", e)
                continue
            fp = str(Path(f).resolve())
            if fp not in known and fp not in new:
                new.append(fp)
        if not new:
            self.warn("No new supported files were found in the selection." if files else "None of the selected items is a supported file type for this module.")
            return
        self.remember_dir(new[0])

        def job(w):
            out = []
            for i, p in enumerate(new):
                if w.is_cancelled():
                    raise Cancelled()
                w.report(int(100 * i / len(new)), f"Analyzing {Path(p).name} ({i + 1}/{len(new)})")
                w.base, w.total = i, len(new)
                out.append(self.analyze_one(p, w))
            w.report(100, "Done")
            return out

        self.task.run(job, self._done)

    def _done(self, recs):
        self.results += recs
        self._tmp.extend(d for d in (r["extra"].get("tmpdir") for r in recs) if d)
        DB.add_session(self.KIND, ", ".join(r["name"] for r in recs[:3]) + (f" (+{len(recs) - 3} more)" if len(recs) > 3 else ""), len(recs), sum(count_props(r) for r in recs))
        self.changed.emit()
        self.refresh()
        bad = [r for r in recs if r.get("error")]
        if bad:
            self.warn(f"{len(bad)} file(s) could not be fully analysed:\n" + "\n".join(f"- {r['name']}: {r['error']}" for r in bad[:8]))

    def clear(self):
        self.results = []
        self.refresh()

    # -------------------------------------------------------------- display
    def refresh(self):
        self.list.blockSignals(True)
        self.list.clear()
        for r in self.results:
            flag = "!" if r.get("error") else "▲" if any(l in ("warning", "critical") for l, _ in r["anomalies"]) else "●"
            it = W.QListWidgetItem(f"{flag}  {r['name']}")
            it.setToolTip(r["path"])
            col = SEV_COLOR["critical"] if r.get("error") else SEV_COLOR["warning"] if flag == "▲" else CFG.get("accent")
            it.setForeground(QColor(col))
            self.list.addItem(it)
        self.list.blockSignals(False)
        self.charts.set_specs(self.charts_for(self.results))
        self._fill_hashes()
        self._fill_anomalies()
        self._fill_compare_combos()
        self.on_results_changed()
        if self.results:
            self.list.setCurrentRow(len(self.results) - 1)
        else:
            self.meta.load({})
            self.on_select(None)

    def rec(self):
        r = self.list.currentRow()
        return self.results[r] if 0 <= r < len(self.results) else None

    def _select(self, row):
        r = self.rec()
        self.meta.load(r["metadata"] if r else {})
        self.on_select(r)

    def summary_widget(self, rec):
        items = [(k, safe_str(v)) for k, v in (rec["summary"].items() if rec else []) if k not in HIDDEN_SUMMARY_KEYS]
        return kv_table(items)

    # ------------------------------------------------------------ hash tab
    def _build_hash_tab(self):
        w = W.QWidget()
        lay = W.QVBoxLayout(w)
        self.hash_tbl = make_table()
        lay.addWidget(self.hash_tbl, 1)
        row = W.QHBoxLayout()
        self.hash_in = W.QLineEdit()
        self.hash_in.setPlaceholderText("Paste a known hash (MD5 / SHA-1 / SHA-256 / SHA-512) to check against loaded items...")
        b = W.QPushButton("Verify hash")
        b.clicked.connect(self._verify_hash)
        row.addWidget(self.hash_in, 1)
        row.addWidget(b)
        lay.addLayout(row)
        self.hash_msg = W.QLabel("")
        self.hash_msg.setWordWrap(True)
        lay.addWidget(self.hash_msg)
        return w

    def _fill_hashes(self):
        algos = [a for a in ("md5", "sha1", "sha256", "sha512", "blake2b") if any(a in r["hashes"] for r in self.results)] or CFG.hashes()
        rows = [[r["name"]] + [r["hashes"].get(a, "") for a in algos] for r in self.results]
        fill_table(self.hash_tbl, ["File"] + [a.upper() for a in algos], rows, max_col=700)
        groups = {}
        for r in self.results:
            h = r["hashes"].get("sha256") or next(iter(r["hashes"].values()), None)
            if h and not str(h).startswith("skipped"):
                groups.setdefault(h, []).append(r["name"])
        dup = [g for g in groups.values() if len(g) > 1]
        self.hash_msg.setText("Duplicate content detected (identical hashes): " + "; ".join(" = ".join(g) for g in dup) if dup else "No identical files among loaded items." if self.results else "")

    def _verify_hash(self):
        h = self.hash_in.text().strip().lower().replace(" ", "")
        if not h:
            return
        hits = [f"{r['name']} ({a.upper()})" for r in self.results for a, v in r["hashes"].items() if str(v).lower() == h]
        self.hash_msg.setText(f"<span style='color:{CFG.get('accent')}'>MATCH:</span> " + ", ".join(hits) if hits else "<span style='color:#e5484d'>No loaded item matches this hash.</span>")

    # --------------------------------------------------------- compare tab
    def _build_compare_tab(self):
        w = W.QWidget()
        lay = W.QVBoxLayout(w)
        row = W.QHBoxLayout()
        self.ca, self.cb_ = W.QComboBox(), W.QComboBox()
        self.only_diff = W.QCheckBox("Differences only")
        self.only_diff.setChecked(True)
        row.addWidget(W.QLabel("A:"))
        row.addWidget(self.ca, 1)
        row.addWidget(W.QLabel("B:"))
        row.addWidget(self.cb_, 1)
        row.addWidget(self.only_diff)
        lay.addLayout(row)
        self.cmp_a = self.cmp_b = None
        if self.COMPARE_PREVIEW:
            pr = W.QHBoxLayout()
            self.cmp_a, self.cmp_b = W.QLabel(), W.QLabel()
            for lb in (self.cmp_a, self.cmp_b):
                lb.setAlignment(Qt.AlignCenter)
                lb.setMinimumHeight(190)
                pr.addWidget(lb, 1)
            lay.addLayout(pr)
        self.cmp_tbl = make_table()
        lay.addWidget(self.cmp_tbl, 1)
        self.cmp_msg = W.QLabel("")
        lay.addWidget(self.cmp_msg)
        for c in (self.ca, self.cb_):
            c.currentIndexChanged.connect(self._compare)
        self.only_diff.toggled.connect(self._compare)
        return w

    def _fill_compare_combos(self):
        for c in (self.ca, self.cb_):
            c.blockSignals(True)
            c.clear()
            c.addItems([r["name"] for r in self.results])
            c.blockSignals(False)
        if len(self.results) > 1:
            self.cb_.setCurrentIndex(1)
        self._compare()

    @staticmethod
    def _flat(rec):
        d = OrderedDict()
        for k, v in rec["summary"].items():
            if k not in HIDDEN_SUMMARY_KEYS and k not in ("Filename", "File Path"):
                d[f"Summary / {k}"] = safe_str(v)
        for c, items in rec["metadata"].items():
            if c == "File System":
                continue
            for k, v in items.items():
                d[f"{c} / {k}"] = safe_str(v)
        for a, v in rec["hashes"].items():
            d[f"Hash / {a.upper()}"] = v
        return d

    def _compare(self):
        ia, ib = self.ca.currentIndex(), self.cb_.currentIndex()
        if not (0 <= ia < len(self.results) and 0 <= ib < len(self.results)):
            fill_table(self.cmp_tbl, ["Property", "A", "B", "Result"], [])
            self.cmp_msg.setText("Load at least two items to compare." if len(self.results) < 2 else "")
            return
        A, B = self.results[ia], self.results[ib]
        if self.cmp_a is not None:
            for lb, r in ((self.cmp_a, A), (self.cmp_b, B)):
                pm = load_pixmap(r["path"], 320)
                lb.setPixmap(pm) if not pm.isNull() else lb.setText("(no preview)")
        fa, fb = self._flat(A), self._flat(B)
        rows, colors = [], {}
        for k in list(fa.keys()) + [k for k in fb if k not in fa]:
            a, b = fa.get(k), fb.get(k)
            st = "Same" if a == b else "Only in A" if b is None else "Only in B" if a is None else "Different"
            if self.only_diff.isChecked() and st == "Same":
                continue
            rows.append((k, a or "", b or "", st))
            colors[(len(rows) - 1, 3)] = {"Same": CFG.get("accent"), "Different": SEV_COLOR["warning"]}.get(st, SEV_COLOR["info"])
        fill_table(self.cmp_tbl, ["Property", "A", "B", "Result"], rows, colors)
        same = A["hashes"].get("sha256") and A["hashes"].get("sha256") == B["hashes"].get("sha256")
        self.cmp_msg.setText("Files are byte-identical (same SHA-256)." if same else f"{len(rows)} row(s) shown.")

    # ------------------------------------------------------- anomalies tab
    def _build_anomaly_tab(self):
        w = W.QWidget()
        lay = W.QVBoxLayout(w)
        self.an_tbl = make_table()
        lay.addWidget(self.an_tbl)
        n = W.QLabel("Anomaly indicators are automated heuristics, not conclusions. Review them in context.")
        n.setObjectName("Subtitle")
        lay.addWidget(n)
        return w

    def _fill_anomalies(self):
        order = {"critical": 0, "warning": 1, "info": 2}
        rows = sorted([(r["name"], l.upper(), t) for r in self.results for l, t in r["anomalies"]], key=lambda x: order.get(x[1].lower(), 3))
        rows += [(r["name"], "WARNING", w_) for r in self.results for w_ in r["warnings"]]
        colors = {(i, 1): SEV_COLOR.get(x[1].lower(), "#f2a900") for i, x in enumerate(rows)}
        fill_table(self.an_tbl, ["File", "Severity", "Finding"], rows, colors, max_col=900)

    # --------------------------------------------------------------- report
    def _report(self):
        if not self.results:
            return None
        model = ReportGenerator.build_model(self.KIND, self.REPORT_TITLE, self.results, observations=self.observations())
        return model, self.charts_for(self.results)


# --------------------------------------------------------------------------
# IMAGE MODULE
# --------------------------------------------------------------------------
class ImageModule(MultiFileModule):
    KIND = "image"
    TITLE = "Image Analysis Dashboard"
    SUBTITLE = "EXIF, XMP, IPTC, ICC, GPS, embedded thumbnails, RIFF/PNG/JPEG structures and hashes for one or many images."
    DROP_TEXT = "Drop images here (JPG, PNG, WEBP, TIFF, BMP, GIF, HEIC, RAW) - or click to browse"
    EXTS = IMAGE_EXTS
    FILTER = "Images (" + " ".join("*" + e for e in sorted(IMAGE_EXTS)) + ");;All files (*)"
    REPORT_TITLE = "Image Forensic Report"
    COMPARE_PREVIEW = True

    def analyze_one(self, path, w):
        return ImageAnalyzer.analyze(path, cancel=w.is_cancelled)

    def charts_for(self, results):
        return ChartSpecs.image(results)

    def specific_tabs(self):
        # Preview & summary
        w = W.QWidget()
        lay = W.QHBoxLayout(w)
        self.preview = W.QLabel("Select an image")
        self.preview.setAlignment(Qt.AlignCenter)
        self.preview.setMinimumWidth(320)
        self.preview.setObjectName("Subtitle")
        lay.addWidget(self.preview, 1)
        right = W.QVBoxLayout()
        self.sum_holder = W.QVBoxLayout()
        right.addLayout(self.sum_holder, 3)
        self.flags = W.QListWidget()
        self.flags.setMaximumHeight(130)
        right.addWidget(W.QLabel("Anomaly indicators"))
        right.addWidget(self.flags, 1)
        lay.addLayout(right, 1)
        # GPS map
        g = W.QWidget()
        gl = W.QVBoxLayout(g)
        self.gps_chart = ChartsView(1)
        self.gps_chart.setMinimumHeight(300)
        gl.addWidget(self.gps_chart, 2)
        self.gps_tbl = make_table()
        gl.addWidget(self.gps_tbl, 1)
        row = W.QHBoxLayout()
        note = W.QLabel("Offline plot. 'Open in map' launches your browser (OpenStreetMap) - only when you click it.")
        note.setObjectName("Subtitle")
        b = W.QPushButton("Open selected in map (browser)")
        b.clicked.connect(self._open_map)
        row.addWidget(note, 1)
        row.addWidget(b)
        gl.addLayout(row)
        return [("Preview & Summary", w), ("GPS Map", g)]

    def on_results_changed(self):
        pts = [(r["name"], r["gps"]) for r in self.results if r["gps"]]
        rows = [(n, g[0], g[1], g[2] if g[2] is not None else "") for n, g in pts]
        fill_table(self.gps_tbl, ["Image", "Latitude", "Longitude", "Altitude (m)"], rows)
        self.gps_chart.set_specs([ChartSpecs.image(self.results)[4]])

    def _open_map(self):
        r = self.gps_tbl.currentRow()
        if r < 0:
            return self.warn("Select a GPS-tagged image row first.")
        lat, lon = self.gps_tbl.item(r, 1).text(), self.gps_tbl.item(r, 2).text()
        if W.QMessageBox.question(self, APP_NAME, "This opens your web browser and contacts openstreetmap.org with these coordinates.\nContinue?") == W.QMessageBox.Yes:
            QDesktopServices.openUrl(QUrl(f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon}"))

    def on_select(self, rec):
        while self.sum_holder.count():
            it = self.sum_holder.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        self.flags.clear()
        if not rec:
            self.preview.setText("Select an image")
            return
        self.sum_holder.addWidget(self.summary_widget(rec))
        pm = load_pixmap(rec["path"], 640)
        self.preview.setPixmap(pm) if not pm.isNull() else self.preview.setText("Preview unavailable for this format")
        for l, t in rec["anomalies"]:
            it = W.QListWidgetItem(f"[{l.upper()}] {t}")
            it.setForeground(QColor(SEV_COLOR.get(l, "#8b7cf6")))
            self.flags.addItem(it)
        if not rec["anomalies"]:
            self.flags.addItem("No anomaly indicators for this image.")

    def observations(self):
        R = _ok(self.results)
        o = []
        g = sum(1 for r in R if r["gps"])
        if g:
            o.append(f"{g} image(s) carry embedded GPS coordinates.")
        sw = Counter(r["summary"].get("Software") for r in R if r["summary"].get("Software"))
        if sw:
            o.append("Software tags observed: " + ", ".join(f"{k} ({v})" for k, v in sw.most_common(5)) + ".")
        if R:
            o.append(f"Average metadata completeness: {sum(r['completeness'] for r in R) / len(R) * 100:.0f}%.")
        return o




# --------------------------------------------------------------------------
# VIDEO MODULE
# --------------------------------------------------------------------------
class VideoModule(MultiFileModule):
    KIND = "video"
    TITLE = "Video Forensics Dashboard"
    SUBTITLE = "FFprobe, MediaInfo, PyAV, OpenCV and Mutagen combined: container, streams, embedded tags, frames, keyframes, timeline, hashes and anomalies."
    DROP_TEXT = "Drop videos here (MP4, MOV, MKV, AVI, WEBM, WMV, FLV, MPEG/MPG, M4V, 3GP, TS ...) - or click to browse"
    EXTS = VIDEO_EXTS
    FILTER = "Videos (" + " ".join("*" + e for e in sorted(VIDEO_EXTS)) + ");;All files (*)"
    REPORT_TITLE = "VIDEO FORENSIC REPORT"
    install_requested = Signal()
    player = None

    def __init__(self):
        super().__init__()
        self.banner = W.QFrame()
        self.banner.setObjectName("Card")
        bl = W.QHBoxLayout(self.banner)
        self.banner_lbl = W.QLabel("")
        self.banner_lbl.setWordWrap(True)
        bb = W.QPushButton("Install missing tools")
        bb.setObjectName("Primary")
        bb.clicked.connect(self.install_requested.emit)
        bl.addWidget(self.banner_lbl, 1)
        bl.addWidget(bb)
        self.outer.insertWidget(2, self.banner)
        self.refresh_banner()

    # ------------------------------------------------------------ plumbing
    def refresh_banner(self):
        miss = [t for t in ("ffprobe", "ffmpeg", "mediainfo") if t in DependencyManager.missing_tools()]
        self.banner.setVisible(bool(miss))
        if miss:
            self.banner_lbl.setText("Not found: " + ", ".join(miss) + ". METAVEXIS keeps working with the remaining engines "
                                    "(MediaInfo / PyAV / OpenCV / imageio-ffmpeg) but extraction detail is reduced. Installation asks for your permission first.")

    def analyze_one(self, path, w):
        base, total = getattr(w, "base", 0), max(1, getattr(w, "total", 1))
        return VideoAnalyzer.analyze(path, cancel=w.is_cancelled, progress=lambda f, m: w.report(int(100 * (base + min(1.0, f)) / total), f"{Path(path).name}: {m}"))

    def charts_for(self, results):
        return ChartSpecs.video(results)

    def _report(self):
        if not self.results:
            return None
        return VideoReportGenerator.build_model(self.results, self.observations()), ChartSpecs.video(self.results)

    def assemble_tabs(self):
        t = self.tabs
        t.addTab(self._tab_overview(), "Overview")
        self.gen_tree, self.vid_tree, self.aud_tree, self.sub_tree = PropTree(), PropTree(), PropTree(), PropTree()
        for tree, name in ((self.gen_tree, "General Information"), (self.vid_tree, "Video Stream"), (self.aud_tree, "Audio Stream"), (self.sub_tree, "Subtitle Stream")):
            t.addTab(tree, name)
        emb = W.QWidget()
        el = W.QVBoxLayout(emb)
        n = W.QLabel("All container and stream tags (title, author, artist, album, copyright, description, comment, encoder, creation time, GPS and custom tags) from every engine.")
        n.setObjectName("Subtitle")
        n.setWordWrap(True)
        el.addWidget(n)
        el.addWidget(self.meta)
        t.addTab(emb, "Embedded Metadata")
        t.addTab(self._tab_frames(), "Frame Analysis")
        t.addTab(self._tab_timeline(), "Timeline Analysis")
        self.b2 = W.QCheckBox("Also compute BLAKE2b for new analyses (MD5, SHA-1, SHA-256 and SHA-512 are always computed)")
        self.b2.setChecked(bool(CFG.get("hash_blake2b")))
        self.b2.toggled.connect(lambda on: (CFG.set("hash_blake2b", on), CFG.save()))
        self.hash_w.layout().insertWidget(0, self.b2)
        t.addTab(self.hash_w, "Hash Analysis")
        t.addTab(self.an_w, "Anomaly Detection")
        t.addTab(self.charts, "Visualizations")
        t.addTab(self.cmp_w, "Compare")
        t.addTab(self.report_w, "Report")

    # ------------------------------------------------------------ overview
    def _tab_overview(self):
        w = W.QWidget()
        lay = W.QVBoxLayout(w)
        grid = W.QGridLayout()
        self.ov = {}
        for i, nme in enumerate(("File", "File size", "Duration", "Resolution", "Frame rate", "Video codec", "Audio codec", "Overall bitrate", "Total streams", "Metadata properties")):
            c = StatCard(nme, "-")
            c.val.setStyleSheet("font-size:16px;font-weight:700;")
            self.ov[nme] = c
            grid.addWidget(c, i // 5, i % 5)
        lay.addLayout(grid)
        row = W.QHBoxLayout()
        left = W.QVBoxLayout()
        self.stack = W.QStackedWidget()
        self.poster = W.QLabel("Select a video")
        self.poster.setAlignment(Qt.AlignCenter)
        self.poster.setMinimumSize(380, 230)
        self.poster.setObjectName("Subtitle")
        self.stack.addWidget(self.poster)
        if HAS_MULTIMEDIA:
            try:
                self.vw = QVideoWidget()
                self.player = QMediaPlayer()
                self.audio_out = QAudioOutput()
                self.player.setAudioOutput(self.audio_out)
                self.player.setVideoOutput(self.vw)
                self.player.errorOccurred.connect(self._player_error)
                self.stack.addWidget(self.vw)
            except Exception as e:
                LOG.warning("video player unavailable: %s", e)
                self.player = None
        left.addWidget(self.stack, 1)
        ctl = W.QHBoxLayout()
        pp = W.QPushButton("▶ Play / Pause")
        pp.clicked.connect(self._toggle)
        ps = W.QPushButton("Poster frame")
        ps.clicked.connect(lambda: self.stack.setCurrentIndex(0))
        self.seek = W.QSlider(Qt.Horizontal)
        ctl.addWidget(pp)
        ctl.addWidget(ps)
        ctl.addWidget(self.seek, 1)
        left.addLayout(ctl)
        self.pl_msg = W.QLabel("Preview decodes the file read-only; nothing is executed or modified. If your system lacks the codec, the poster frame is shown instead.")
        self.pl_msg.setObjectName("Subtitle")
        self.pl_msg.setWordWrap(True)
        left.addWidget(self.pl_msg)
        if self.player:
            self.seek.sliderMoved.connect(self.player.setPosition)
            self.player.positionChanged.connect(lambda p: self.seek.setValue(p))
            self.player.durationChanged.connect(lambda d: self.seek.setRange(0, d))
        row.addLayout(left, 3)
        self.ov_holder = W.QVBoxLayout()
        row.addLayout(self.ov_holder, 2)
        lay.addLayout(row, 1)
        return w

    def _toggle(self):
        if not self.player:
            return self.warn("Video playback is not available in this build; the poster frame is shown instead.")
        self.stack.setCurrentIndex(1)
        self.player.pause() if self.player.playbackState() == QMediaPlayer.PlayingState else self.player.play()

    def _player_error(self, *a):
        self.stack.setCurrentIndex(0)
        self.pl_msg.setText("The system player could not play this file (missing codec or corrupted data) - showing the extracted poster frame instead.")

    # ------------------------------------------------------- frame analysis
    def _tab_frames(self):
        w = W.QWidget()
        lay = W.QVBoxLayout(w)
        row = W.QHBoxLayout()
        self.fr_n = W.QSpinBox()
        self.fr_n.setRange(2, 200)
        self.fr_n.setValue(int(CFG.get("keyframe_limit")))
        self.fr_n.setSuffix(" frames")
        b1 = W.QPushButton("Extract evenly spaced frames")
        b2 = W.QPushButton("Extract keyframes (I-frames)")
        b3 = W.QPushButton("Analyze frame types (first 300)")
        b4 = W.QPushButton("Build contact sheet")
        b5 = W.QPushButton("Save contact sheet...")
        b1.clicked.connect(self._extract_samples)
        b2.clicked.connect(self._extract_keyframes)
        b3.clicked.connect(self._frame_types)
        b4.clicked.connect(self._contact)
        b5.clicked.connect(self._save_contact)
        for x in (W.QLabel("Count:"), self.fr_n, b1, b2, b3, b4, b5):
            row.addWidget(x)
        row.addStretch(1)
        lay.addLayout(row)
        self.fr_msg = W.QLabel("")
        self.fr_msg.setObjectName("Subtitle")
        self.fr_msg.setWordWrap(True)
        lay.addWidget(self.fr_msg)
        inner = W.QTabWidget()
        # viewer
        vw = W.QWidget()
        vl = W.QHBoxLayout(vw)
        self.fr_tbl = make_table()
        self.fr_tbl.currentCellChanged.connect(lambda r, c, pr, pc: self._show_frame(r))
        vl.addWidget(self.fr_tbl, 3)
        rv = W.QVBoxLayout()
        self.fr_img = W.QLabel("Extract frames to inspect them here")
        self.fr_img.setAlignment(Qt.AlignCenter)
        self.fr_img.setMinimumSize(420, 260)
        self.fr_img.setObjectName("Subtitle")
        rv.addWidget(self.fr_img, 1)
        nav = W.QHBoxLayout()
        pv, nx = W.QPushButton("◀ Previous frame"), W.QPushButton("Next frame ▶")
        pv.clicked.connect(lambda: self._step(-1))
        nx.clicked.connect(lambda: self._step(1))
        self.fr_slider = W.QSlider(Qt.Horizontal)
        self.fr_slider.valueChanged.connect(lambda v: self.fr_tbl.selectRow(v) if self._view_frames else None)
        nav.addWidget(pv)
        nav.addWidget(self.fr_slider, 1)
        nav.addWidget(nx)
        rv.addLayout(nav)
        self.fr_info = W.QLabel("")
        self.fr_info.setWordWrap(True)
        rv.addWidget(self.fr_info)
        vl.addLayout(rv, 2)
        inner.addTab(vw, "Frame-by-frame viewer")
        # contact sheet
        self.sheet = W.QLabel("Build a contact sheet from the extracted frames.")
        self.sheet.setAlignment(Qt.AlignCenter)
        ssc = W.QScrollArea()
        ssc.setWidgetResizable(True)
        ssc.setWidget(self.sheet)
        inner.addTab(ssc, "Contact sheet")
        # frame types
        ft = W.QWidget()
        fl = W.QVBoxLayout(ft)
        self.ft_tbl = make_table()
        self.ft_tbl.setMaximumHeight(170)
        fl.addWidget(self.ft_tbl)
        self.ft_chart = ChartsView(2)
        fl.addWidget(self.ft_chart, 1)
        inner.addTab(ft, "Frame types & GOP")
        lay.addWidget(inner, 1)
        self._view_frames = []
        return w

    def _need(self, tool_ok=True):
        r = self.rec()
        if not r:
            self.warn("Select a video first.")
            return None
        if r.get("error"):
            self.warn("This file could not be parsed, so frames cannot be extracted.")
            return None
        if not (find_tool("ffmpeg") or cv2 is not None):
            self.warn("Frame extraction needs FFmpeg or OpenCV. Use 'Install missing tools' or install opencv-python.")
            return None
        return r

    def _rec_tmp(self, r):
        if not r["extra"].get("tmpdir"):
            r["extra"]["tmpdir"] = tempfile.mkdtemp(prefix="mvx_vid_")
            self._tmp.append(r["extra"]["tmpdir"])
        return r["extra"]["tmpdir"]

    def _src(self, r):
        return (r["summary"].get("Width", 0), r["summary"].get("Height", 0))

    def _replace_frames(self, r, kind, frames):
        r["extra"]["frames"] = [f for f in r["extra"]["frames"] if f["kind"] != kind] + frames
        self._frames_changed()

    def _extract_samples(self):
        r = self._need()
        if not r:
            return
        n, tmp = self.fr_n.value(), self._rec_tmp(r)
        dur, off = r["extra"].get("dur", 0), r["summary"].get("Start Time (num)", 0) or 0
        if not dur:
            return self.warn("Duration is unknown for this video, so evenly spaced frames cannot be planned.")

        def job(w):
            return VideoFrameAnalyzer.extract(r["path"], [t + off for t in VideoFrameAnalyzer.sample_times(dur, n)], tmp, "sample", self._src(r), cancel=w.is_cancelled, progress=lambda f, m: w.report(int(f * 100), m))
        self.task.run(job, lambda fr: self._replace_frames(r, "sample", fr), lambda m: self.warn(f"Frame extraction failed:\n{m}"))

    def _extract_keyframes(self):
        r = self._need()
        if not r:
            return
        n, tmp = self.fr_n.value(), self._rec_tmp(r)

        def job(w):
            w.report(-1, "Scanning packets for keyframes (no decoding)...")
            times = VideoFrameAnalyzer.keyframe_times(r["path"], cancel=w.is_cancelled)
            sel = times if len(times) <= n else [times[int(i * len(times) / n)] for i in range(n)]
            return times, VideoFrameAnalyzer.extract(r["path"], sel, tmp, "keyframe", self._src(r), cancel=w.is_cancelled, progress=lambda f, m: w.report(int(f * 100), m))

        def done(res):
            times, fr = res
            r["extra"]["keyframes"] = times
            if not times:
                self.warn("No keyframe positions could be read (FFprobe or PyAV required).")
            self._replace_frames(r, "keyframe", fr)
        self.task.run(job, done, lambda m: self.warn(f"Keyframe extraction failed:\n{m}"))

    def _frame_types(self):
        r = self.rec()
        if not r:
            return self.warn("Select a video first.")

        def job(w):
            w.report(-1, "Reading frame headers (first 300 frames)...")
            return VideoFrameAnalyzer.frame_table(r["path"], 300)

        def done(rows):
            r["extra"]["frame_table"] = rows
            r["extra"]["measured_fps"] = VideoFrameAnalyzer.measured_fps(rows)
            self._frames_changed()
        self.task.run(job, done, lambda m: self.warn(f"Frame analysis failed:\n{m}"))

    def _contact(self, quiet=False):
        r = self.rec()
        if not r or not r["extra"].get("frames"):
            return None if quiet else self.warn("Extract frames first.")
        out = Path(self._rec_tmp(r)) / "contact_sheet.jpg"
        p = VideoFrameAnalyzer.contact_sheet(sorted(r["extra"]["frames"], key=lambda f: f["time"]), out, cols=4)
        r["extra"]["contact"] = p
        if p:
            self.sheet.setPixmap(QPixmap(p))
        return p

    def _save_contact(self):
        p = self._contact(quiet=True)
        if not p:
            return self.warn("Extract frames first.")
        fn, _ = W.QFileDialog.getSaveFileName(self, "Save contact sheet", str(Path(CFG.get("export_dir")) / "contact_sheet.jpg"), "JPEG (*.jpg)")
        if fn:
            shutil.copy2(p, fn)

    def _frames_changed(self):
        r = self.rec()
        self._fill_frames(r)
        self._fill_timeline(r)
        self.charts.set_specs(self.charts_for(self.results))

    def _fill_frames(self, r):
        fr = sorted(r["extra"].get("frames", []), key=lambda f: f["time"]) if r else []
        self._view_frames = fr
        rows = [(i, f["kind"], round(f["time"], 3), f"{f['width']}x{f['height']}", f"{f['src_width']}x{f['src_height']}", f["dhash"], f.get("phash") or NA, "" if f.get("delta") is None else f["delta"], f["engine"]) for i, f in enumerate(fr)]
        fill_table(self.fr_tbl, ["#", "Kind", "Time (s)", "Thumbnail", "Original frame", "dHash", "pHash", "Δ vs prev", "Engine"], rows)
        self.fr_slider.setRange(0, max(0, len(fr) - 1))
        if r:
            kt, ft = r["extra"].get("keyframes", []), r["extra"].get("frame_table", [])
            bits = [f"{len(fr)} frame(s) extracted" if fr else "No frames extracted yet"]
            if kt:
                bits.append(f"{len(kt)} keyframes found; GOP " + ", ".join(f"{k.replace('_gop_s', '')} {v}s" for k, v in VideoFrameAnalyzer.gop_stats(kt).items() if k.endswith("gop_s")))
            if ft:
                bits.append(f"{len(ft)} frame headers inspected")
            self.fr_msg.setText(" · ".join(bits) + ".  Δ = Hamming distance between consecutive dHashes (a large value indicates a scene change or cut).")
        if fr:
            self.fr_tbl.selectRow(0)
        else:
            self.fr_img.setText("Extract frames to inspect them here")
            self.fr_info.setText("")
        # frame types table + charts
        ft = r["extra"].get("frame_table", []) if r else []
        if ft:
            c = Counter(x["type"] for x in ft)
            mf = r["extra"].get("measured_fps") or {}
            fill_table(self.ft_tbl, ["Property", "Value"], [("Frames inspected", len(ft)), ("Frame types", ", ".join(f"{k}={v}" for k, v in c.items())),
                                                          ("Measured frame rate", f"{mf.get('fps')} fps" if mf.get("fps") else NA), ("Timestamp jitter ratio", f"{mf['jitter']:.3f}" if mf.get("jitter") is not None else NA)])

            def sizes(ax, st):
                col = {"I": st["pal"][3], "P": st["pal"][0], "B": st["pal"][2]}
                ax.bar(range(len(ft)), [x["size"] / 1024 for x in ft], color=[col.get(x["type"], st["muted"]) for x in ft], width=1.0)
                ax.set_xlabel("Frame # (I = amber, P = green, B = violet)")
                ax.set_ylabel("Packet size (KB)")
            self.ft_chart.set_specs([("Frame Type Distribution", lambda ax, st: _bars(ax, st, c.most_common(), horiz=False, xlabel="Frames")), ("Frame Size Profile", sizes)])
        else:
            fill_table(self.ft_tbl, ["Property", "Value"], [("Frame types", "Not Available – run 'Analyze frame types' for this video.")])
            self.ft_chart.set_specs([])

    def _show_frame(self, row):
        if not (0 <= row < len(self._view_frames)):
            return
        f = self._view_frames[row]
        pm = QPixmap(f["path"])
        self.fr_img.setPixmap(pm.scaledToWidth(min(560, pm.width()), Qt.SmoothTransformation) if not pm.isNull() else pm)
        if self.fr_slider.value() != row:
            self.fr_slider.blockSignals(True)
            self.fr_slider.setValue(row)
            self.fr_slider.blockSignals(False)
        self.fr_info.setText(f"Frame {row + 1}/{len(self._view_frames)} · {f['kind']} · t = {f['time']:.3f}s ({fmt_duration(f['time'])}) · thumbnail {f['width']}×{f['height']} · source {f['src_width']}×{f['src_height']}\n"
                             f"dHash {f['dhash']} · pHash {f.get('phash') or NA} · engine {f['engine']}")

    def _step(self, d):
        if self._view_frames:
            self.fr_tbl.selectRow(max(0, min(len(self._view_frames) - 1, self.fr_tbl.currentRow() + d)))

    # ------------------------------------------------------------ timeline
    def _tab_timeline(self):
        w = W.QWidget()
        lay = W.QVBoxLayout(w)
        row = W.QHBoxLayout()
        b = W.QPushButton("Scan keyframe positions (no decoding)")
        b.clicked.connect(self._scan_keys)
        self.tl_msg = W.QLabel("")
        self.tl_msg.setObjectName("Subtitle")
        self.tl_msg.setWordWrap(True)
        row.addWidget(b)
        row.addWidget(self.tl_msg, 1)
        lay.addLayout(row)
        self.tl_chart = ChartsView(1)
        self.tl_chart.setMinimumHeight(260)
        lay.addWidget(self.tl_chart, 2)
        self.tl_tbl = make_table()
        lay.addWidget(self.tl_tbl, 1)
        self.ts_tbl = make_table()
        lay.addWidget(self.ts_tbl, 1)
        return w

    def _scan_keys(self):
        r = self.rec()
        if not r:
            return self.warn("Select a video first.")

        def job(w):
            w.report(-1, "Scanning packet flags for keyframes...")
            return VideoFrameAnalyzer.keyframe_times(r["path"], cancel=w.is_cancelled)

        def done(times):
            r["extra"]["keyframes"] = times
            self._frames_changed()
        self.task.run(job, done, lambda m: self.warn(f"Keyframe scan failed:\n{m}"))

    def _fill_timeline(self, r):
        if not r:
            fill_table(self.tl_tbl, ["Stream"], [])
            self.tl_chart.set_specs([])
            return
        tl = VideoTimelineAnalyzer.build(r)
        fill_table(self.tl_tbl, ["Stream", "Type", "Start (s)", "End (s)", "Duration (s)", "Offset vs video start (s)"], tl["rows"] or [("Timeline", "", "", "", "", NA)])
        fill_table(self.ts_tbl, ["Timestamp", "Value"], r["extra"].get("timestamps", []))
        g = VideoFrameAnalyzer.gop_stats(r["extra"].get("keyframes", []))
        self.tl_msg.setText((f"{g['keyframes']} keyframes · GOP min/avg/max {g['min_gop_s']}/{g['avg_gop_s']}/{g['max_gop_s']} s" if g else
                             f"{len(r['extra'].get('keyframes', []))} keyframe position(s) known" if r["extra"].get("keyframes") else "Keyframe positions have not been scanned yet - use the button.")
                            + f" · container duration {r['summary'].get('Duration', NA)}")
        self.tl_chart.set_specs([VideoTimelineAnalyzer.spec(r)])

    # ------------------------------------------------------------ selection
    def on_select(self, rec):
        for lay in (self.ov_holder,):
            while lay.count():
                it = lay.takeAt(0)
                if it.widget():
                    it.widget().deleteLater()
        if self.player:
            self.player.stop()
        if not rec:
            for c in self.ov.values():
                c.set("-")
            for tr in (self.gen_tree, self.vid_tree, self.aud_tree, self.sub_tree):
                tr.load([], "Load a video to see its properties.")
            self.poster.setText("Select a video")
            self.stack.setCurrentIndex(0)
            self._fill_frames(None)
            self._fill_timeline(None)
            return
        S, ex = rec["summary"], rec["extra"]
        nm = rec["name"]
        vals = {"File": nm if len(nm) < 24 else nm[:21] + "…", "File size": S["File Size"].split(" (")[0], "Duration": S.get("Duration", NA).split(".")[0] if S.get("Duration") != NA else "N/A",
                "Resolution": S.get("Resolution", NA) if S.get("Resolution") != NA else "N/A", "Frame rate": S.get("Frame Rate", NA) if S.get("Frame Rate") != NA else "N/A",
                "Video codec": S.get("Video Codec") if S.get("Video Codec") != NA else "N/A", "Audio codec": S.get("Audio Codec") if S.get("Audio Codec") != NA else "N/A",
                "Overall bitrate": S.get("Overall Bitrate") if S.get("Overall Bitrate") != NA else "N/A", "Total streams": S.get("Total Streams", 0), "Metadata properties": S.get("Metadata Properties", 0)}
        for k, c in self.ov.items():
            c.set(vals[k])
            c.setToolTip(nm if k == "File" else "")
        self.ov_holder.addWidget(kv_table([(r_[0], r_[1]) for r_ in ex.get("general", [])[:5]] + [(k, safe_str(S.get(k))) for k in ("Container", "Duration", "Resolution", "Frame Rate", "Video Codec", "Audio Codec", "Overall Bitrate", "Video Streams", "Audio Streams", "Subtitle Streams", "Extraction Engines") if S.get(k) is not None]))
        frs = ex.get("frames", [])
        if frs:
            pm = QPixmap(frs[len(frs) // 2]["path"])
            self.poster.setPixmap(pm.scaledToWidth(min(520, pm.width()), Qt.SmoothTransformation) if not pm.isNull() else pm)
        else:
            self.poster.setText("No poster frame available (frame extraction needs FFmpeg or OpenCV and a decodable video)")
        self.stack.setCurrentIndex(0)
        self.pl_msg.setText("Preview decodes the file read-only; nothing is executed or modified. If your system lacks the codec, the poster frame is shown instead.")
        if self.player and not rec.get("error"):
            self.player.setSource(QUrl.fromLocalFile(rec["path"]))
        self.gen_tree.load([("General Information", ex.get("general", []))], NA)
        self.vid_tree.load([(g["title"], g["rows"]) for g in ex.get("video_streams", [])], "Not Available – This video has no video stream.")
        self.aud_tree.load([(g["title"], g["rows"]) for g in ex.get("audio_streams", [])], "Not Available – This video has no audio streams.")
        self.sub_tree.load([(g["title"], g["rows"]) for g in ex.get("subtitle_streams", [])], "Not Available – This video has no subtitle streams.")
        self.meta.load(OrderedDict((k, v) for k, v in ex.get("embedded", {}).items() if not k.endswith("(source)")))
        self._fill_frames(rec)
        self._fill_timeline(rec)

    def on_results_changed(self):
        self.refresh_banner()

    def observations(self):
        R = _ok(self.results)
        o = []
        if R:
            o.append(f"Total duration analysed: {fmt_duration(sum(r['summary'].get('Duration (s)', 0) or 0 for r in R))}.")
            o.append("Analysis engines used: " + ", ".join(sorted({e for r in R for e in r["extra"].get("engines", [])})) + ".")
            na = sum(1 for r in R for g in [r["extra"].get("general", [])] + [x["rows"] for x in r["extra"].get("video_streams", []) + r["extra"].get("audio_streams", [])] for row in g if row[1] == NA)
            o.append(f"{na} property value(s) were not exposed by the analysed video(s) and are reported as unavailable (never estimated).")
        g = sum(1 for r in R if r["gps"])
        if g:
            o.append(f"{g} video(s) carry embedded GPS information.")
        bad = [r["name"] for r in self.results if r.get("error")]
        if bad:
            o.append("Files that could not be parsed (corrupted, truncated or unsupported): " + ", ".join(bad[:8]) + ".")
        o.append("Missing tags such as creation_time or encoder are common in converted or privacy-stripped video and are not, by themselves, evidence of manipulation.")
        return o


# --------------------------------------------------------------------------
# FILE MODULE
# --------------------------------------------------------------------------
class FileModule(MultiFileModule):
    KIND = "file"
    TITLE = "File Metadata Analysis Dashboard"
    SUBTITLE = "Documents, archives, executables, code and data files: signatures, document properties, structure, entropy, hex view and hashes."
    DROP_TEXT = "Drop files here (PDF, Office, TXT, RTF, ZIP, TAR, GZ, EXE, DLL, source, HTML, XML, JSON, CSV, LOG) - or click to browse"
    EXTS = None
    FILTER = "Supported (" + " ".join("*" + e for e in sorted(FILE_EXTS)) + ");;All files (*)"
    REPORT_TITLE = "File Forensic Report"
    HEX_PAGE = 2048

    def analyze_one(self, path, w):
        return FileAnalyzer.analyze(path, cancel=w.is_cancelled)

    def charts_for(self, results):
        return ChartSpecs.file(results)

    def specific_tabs(self):
        sm = W.QWidget()
        sl = W.QVBoxLayout(sm)
        self.sum_holder = W.QVBoxLayout()
        sl.addLayout(self.sum_holder, 3)
        self.flags = W.QListWidget()
        self.flags.setMaximumHeight(130)
        sl.addWidget(W.QLabel("Findings"))
        sl.addWidget(self.flags, 1)
        # header & hex
        hx = W.QWidget()
        hl = W.QVBoxLayout(hx)
        self.sig_tbl = make_table()
        self.sig_tbl.setMaximumHeight(170)
        hl.addWidget(self.sig_tbl)
        row = W.QHBoxLayout()
        self.off = W.QLineEdit("0")
        self.off.setMaximumWidth(110)
        self.off.setPlaceholderText("offset (hex ok)")
        go = W.QPushButton("Go")
        pv = W.QPushButton("◀ Prev")
        nx = W.QPushButton("Next ▶")
        go.clicked.connect(lambda: self._hex(self._parse_off()))
        pv.clicked.connect(lambda: self._hex(max(0, self._parse_off() - self.HEX_PAGE)))
        nx.clicked.connect(lambda: self._hex(self._parse_off() + self.HEX_PAGE))
        self.hex_info = W.QLabel("")
        self.hex_info.setObjectName("Subtitle")
        for wdg in (W.QLabel("Offset:"), self.off, go, pv, nx):
            row.addWidget(wdg)
        row.addWidget(self.hex_info, 1)
        hl.addLayout(row)
        self.hex = W.QPlainTextEdit()
        self.hex.setObjectName("Hex")
        self.hex.setReadOnly(True)
        self.hex.setLineWrapMode(W.QPlainTextEdit.NoWrap)
        hl.addWidget(self.hex, 1)
        # entropy
        en = W.QWidget()
        el = W.QVBoxLayout(en)
        self.ent_msg = W.QLabel("")
        el.addWidget(self.ent_msg)
        self.ent_chart = ChartsView(1)
        el.addWidget(self.ent_chart, 1)
        # structure
        stt = W.QWidget()
        tl = W.QVBoxLayout(stt)
        self.struct_tbl = make_table()
        tl.addWidget(self.struct_tbl)
        return [("Summary", sm), ("Header & Hex Viewer", hx), ("Entropy", en), ("Archive & Structure", stt)]

    def _parse_off(self):
        t = self.off.text().strip().lower()
        try:
            return int(t, 16) if t.startswith("0x") else int(t)
        except ValueError:
            return 0

    def _hex(self, offset=0):
        r = self.rec()
        if not r:
            return
        try:
            size = os.path.getsize(r["path"])
            offset = min(max(0, offset), max(0, size - 1))
            with open(r["path"], "rb") as f:
                f.seek(offset)
                data = f.read(self.HEX_PAGE)
            self.off.setText(str(offset))
            self.hex.setPlainText(hexdump(data, offset))
            self.hex_info.setText(f"Showing {len(data)} bytes @ {offset:#x} of {size:,} (read-only)")
        except Exception as e:
            self.hex.setPlainText(f"Cannot read file: {e}")

    def on_select(self, rec):
        while self.sum_holder.count():
            it = self.sum_holder.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        self.flags.clear()
        if not rec:
            self.hex.clear()
            fill_table(self.struct_tbl, ["Name", "Detail"], [])
            fill_table(self.sig_tbl, ["Property", "Value"], [])
            self.ent_chart.set_specs([])
            return
        self.sum_holder.addWidget(self.summary_widget(rec))
        for l, t in rec["anomalies"]:
            it = W.QListWidgetItem(f"[{l.upper()}] {t}")
            it.setForeground(QColor(SEV_COLOR.get(l, "#8b7cf6")))
            self.flags.addItem(it)
        if not rec["anomalies"]:
            self.flags.addItem("No findings for this file.")
        sig = rec["metadata"].get("Signature", {})
        fill_table(self.sig_tbl, ["Signature inspection", "Value"], list(sig.items()))
        self._hex(0)
        self.ent_msg.setText(f"Average entropy: {rec['extra'].get('entropy', 0):.3f} bits/byte  (≈0 constant data · ≈4-5 text/code · ≈7.5+ compressed/encrypted)" if rec["extra"].get("entropy") is not None else "Entropy not available.")
        self.ent_chart.set_specs(ChartSpecs.file([rec])[2:3])
        fill_table(self.struct_tbl, ["Name", "Detail"], [(a, b) for a, b in rec["extra"].get("structure", [])])

    def observations(self):
        R = _ok(self.results)
        o = []
        mism = [r["name"] for r in R if any("does not match" in t for _, t in r["anomalies"])]
        if mism:
            o.append(f"Extension/signature mismatches: {', '.join(mism[:8])}.")
        hi = [r["name"] for r in R if r["extra"].get("entropy", 0) > 7.5]
        if hi:
            o.append(f"High-entropy content (compressed/encrypted/packed): {', '.join(hi[:8])}.")
        return o


# --------------------------------------------------------------------------
# FOLDER MODULE
# --------------------------------------------------------------------------
class FolderModule(ModuleBase):
    def __init__(self):
        super().__init__("Folder Analysis Dashboard", "Recursive scan with categorisation, sizes, duplicates, hashes, timestamps, GPS-tagged file detection and a file tree.")
        self.rec = None
        top = W.QHBoxLayout()
        self.drop = DropZone("Drop a folder here - or click to choose a directory")
        self.drop.setFixedHeight(76)
        self.drop.dropped.connect(lambda p: self.scan(p[0]))
        self.drop.clicked.connect(self.choose)
        top.addWidget(self.drop, 1)
        col = W.QVBoxLayout()
        b = W.QPushButton("Choose folder...")
        b.setObjectName("Primary")
        b.clicked.connect(self.choose)
        self.hash_all = W.QCheckBox("Hash every file")
        self.hash_all.setChecked(bool(CFG.get("folder_hash_all")))
        self.meta_scan = W.QCheckBox("Inspect GPS / metadata")
        self.meta_scan.setChecked(True)
        col.addWidget(b)
        col.addWidget(self.hash_all)
        col.addWidget(self.meta_scan)
        top.addLayout(col)
        self.outer.addLayout(top)
        self.tabs = W.QTabWidget()
        # overview
        ov = W.QWidget()
        ol = W.QVBoxLayout(ov)
        grid = W.QGridLayout()
        self.cards = {}
        for i, k in enumerate(("Files", "Subfolders", "Total size", "Empty files", "Duplicate groups", "GPS-tagged files")):
            self.cards[k] = StatCard(k, "-")
            grid.addWidget(self.cards[k], 0, i)
        ol.addLayout(grid)
        self.sum_holder = W.QVBoxLayout()
        ol.addLayout(self.sum_holder, 1)
        self.flags = W.QListWidget()
        self.flags.setMaximumHeight(120)
        ol.addWidget(self.flags)
        self.tabs.addTab(ov, "Overview")
        # tree
        self.tree = W.QTreeWidget()
        self.tree.setHeaderLabels(["Name", "Size", "Category"])
        self.tree.setColumnWidth(0, 440)
        self.tabs.addTab(self.tree, "File Tree")
        # files
        fw = W.QWidget()
        fl = W.QVBoxLayout(fw)
        row = W.QHBoxLayout()
        self.flt = W.QLineEdit()
        self.flt.setPlaceholderText("Filter by name / path / hash...")
        self.catc = W.QComboBox()
        self.catc.addItem("All categories")
        self.flt.textChanged.connect(self._fill_files)
        self.catc.currentIndexChanged.connect(self._fill_files)
        row.addWidget(self.flt, 1)
        row.addWidget(self.catc)
        fl.addLayout(row)
        self.files_tbl = make_table()
        fl.addWidget(self.files_tbl)
        self.tabs.addTab(fw, "Files & Timestamps")
        self.dup_tree = W.QTreeWidget()
        self.dup_tree.setHeaderLabels(["Duplicate group / file", "Size", "SHA-256"])
        self.dup_tree.setColumnWidth(0, 520)
        self.tabs.addTab(self.dup_tree, "Duplicates")
        self.gps_tbl = make_table()
        self.tabs.addTab(self.gps_tbl, "GPS & Metadata")
        self.charts = ChartsView(2)
        self.tabs.addTab(self.charts, "Visualizations")
        self.report = ReportPanel("Folder Report Generator", self._report)
        sc = W.QScrollArea()
        sc.setWidgetResizable(True)
        sc.setWidget(self.report)
        self.tabs.addTab(sc, "Report")
        self.outer.addWidget(self.tabs, 1)

    def choose(self):
        d = pick_dir(self, "Select folder to analyse")
        if d:
            self.scan(d)

    def scan(self, path):
        try:
            p = validate_path(path)
            if not p.is_dir():
                return self.warn("Please choose a folder, not a file.")
        except ValueError as e:
            return self.warn(str(e))
        self.remember_dir(str(p))
        ha, ms = self.hash_all.isChecked(), self.meta_scan.isChecked()
        self.task.run(lambda w: FolderAnalyzer.analyze(str(p), progress=lambda pc, m: w.report(pc, m), cancel=w.is_cancelled, hash_all=ha, scan_meta=ms), self._done)

    def _done(self, rec):
        self.rec = rec
        DB.add_session("folder", rec["path"], rec["summary"].get("Total Files", 0), count_props(rec))
        self.changed.emit()
        S, ex = rec["summary"], rec["extra"]
        self.cards["Files"].set(f"{S['Total Files']:,}")
        self.cards["Subfolders"].set(f"{S['Subfolders']:,}")
        self.cards["Total size"].set(human_size(ex["total_size"]))
        self.cards["Empty files"].set(S["Empty Files"])
        self.cards["Duplicate groups"].set(S["Duplicate Groups"])
        self.cards["GPS-tagged files"].set(S["GPS-tagged Files"])
        while self.sum_holder.count():
            it = self.sum_holder.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        self.sum_holder.addWidget(kv_table([(k, safe_str(v)) for k, v in S.items()]))
        self.flags.clear()
        for l, t in rec["anomalies"] + [("warning", w_) for w_ in rec["warnings"]]:
            it = W.QListWidgetItem(f"[{l.upper()}] {t}")
            it.setForeground(QColor(SEV_COLOR.get(l, "#8b7cf6")))
            self.flags.addItem(it)
        self.catc.blockSignals(True)
        self.catc.clear()
        self.catc.addItem("All categories")
        self.catc.addItems(sorted({f["category"] for f in ex["files"]}))
        self.catc.blockSignals(False)
        self._build_tree()
        self._fill_files()
        self.dup_tree.clear()
        for i, g in enumerate(ex["dups"][:500]):
            top = W.QTreeWidgetItem([f"Group {i + 1}: {len(g)} identical files", human_size(g[0]["size"]), g[0]["hash"]])
            top.setForeground(0, QColor(SEV_COLOR["warning"]))
            self.dup_tree.addTopLevelItem(top)
            for f in g:
                top.addChild(W.QTreeWidgetItem([f["rel"], human_size(f["size"]), ""]))
        rows = [(f["rel"], "GPS present" if f["gps"] else "", f["meta"]) for f in ex["files"] if f["gps"] or f["meta"] == "embedded"]
        fill_table(self.gps_tbl, ["File", "GPS", "Embedded metadata"], rows[:20000], {(i, 1): SEV_COLOR["warning"] for i in range(len(rows))})
        self.charts.set_specs(ChartSpecs.folder(rec))

    def _build_tree(self):
        self.tree.clear()
        ex = self.rec["extra"]
        root = W.QTreeWidgetItem([Path(ex["root"]).name or ex["root"], human_size(ex["total_size"]), "Folder"])
        self.tree.addTopLevelItem(root)
        nodes, dsize = {"": root}, Counter()
        files = sorted(ex["files"], key=lambda f: f["rel"].lower())
        for n, f in enumerate(files):
            if n >= 20000:
                root.addChild(W.QTreeWidgetItem([f"... {len(files) - n:,} more files not shown (see Files tab)", "", ""]))
                break
            parts = f["rel"].split(os.sep)
            parent = ""
            for i, part in enumerate(parts[:-1]):
                key = os.sep.join(parts[:i + 1])
                dsize[key] += f["size"]
                if key not in nodes:
                    nodes[key] = W.QTreeWidgetItem(nodes[parent], [part, "", "Folder"])
                    nodes[key].setForeground(0, QColor(CFG.get("accent")))
                parent = key
            W.QTreeWidgetItem(nodes[parent], [parts[-1], human_size(f["size"]), f["category"]])
        for key, node in nodes.items():
            if key:
                node.setText(1, human_size(dsize[key]))
        root.setExpanded(True)

    def _fill_files(self, *_):
        if not self.rec:
            return
        q, cat = self.flt.text().lower(), self.catc.currentText()
        rows = []
        for f in self.rec["extra"]["files"]:
            if cat != "All categories" and f["category"] != cat:
                continue
            if q and q not in f["rel"].lower() and q not in f["hash"]:
                continue
            rows.append((f["name"], f["rel"], f["ext"], f["category"], f["size"], fmt_ts(f["mtime"]), fmt_ts(f["ctime"]), fmt_ts(f["atime"]), f["hash"], f["meta"], "Yes" if f["gps"] else ""))
            if len(rows) >= 50000:
                break
        fill_table(self.files_tbl, ["Name", "Path", "Ext", "Category", "Size (B)", "Modified", "Created", "Accessed", "SHA-256", "Metadata", "GPS"], rows)

    def _report(self):
        if not self.rec:
            return None
        ex = self.rec["extra"]
        obs = [f"Folder '{ex['root']}' contains {len(ex['files']):,} files totalling {human_size(ex['total_size'])}.",
               f"{len(ex['dups'])} duplicate group(s) waste {human_size(ex['wasted'])}.", f"{len(ex['gps_files'])} file(s) carry GPS metadata."]
        item = ReportGenerator.item_from_record(self.rec)
        item["tables"] = {"Largest files": (["File", "Size", "Modified"], [(f["rel"], human_size(f["size"]), fmt_ts(f["mtime"])) for f in sorted(ex["files"], key=lambda x: -x["size"])[:25]])}
        model = ReportGenerator.build_model("folder", "Folder Investigation Report", [self.rec], observations=obs, items=[item])
        return model, ChartSpecs.folder(self.rec)


# --------------------------------------------------------------------------
# REMOVE METADATA MODULE
# --------------------------------------------------------------------------
class MetadataRemovalModule(ModuleBase):
    def __init__(self):
        super().__init__("Remove Metadata", "Create a sanitised COPY of images, videos, documents and audio. The original is never modified or overwritten.")
        self.paths, self.results = [], []
        ban = W.QLabel("Metadata removal is not anonymisation or re-encoding. Structural, file-system and format-specific information (timestamps of the new copy, "
                       "pixel/audio content, embedded objects, comments, tracked changes, etc.) may remain. Every output is re-scanned, but no scan can prove that "
                       "all identifying information is gone.")
        ban.setObjectName("Banner")
        ban.setWordWrap(True)
        self.outer.addWidget(ban)
        split = W.QSplitter(Qt.Horizontal)
        # ---- left: inputs
        left = W.QWidget()
        ll = W.QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        self.drop = DropZone("1. Drop files here or click to select\n(images, videos, documents, audio)")
        self.drop.setFixedHeight(84)
        self.drop.dropped.connect(self.add_paths)
        self.drop.clicked.connect(self.browse)
        ll.addWidget(self.drop)
        self.list = W.QListWidget()
        self.list.currentRowChanged.connect(self._detect_sel)
        ll.addWidget(self.list, 1)
        row = W.QHBoxLayout()
        b = W.QPushButton("Remove selected")
        b.clicked.connect(self._rm)
        c = W.QPushButton("Clear")
        c.clicked.connect(self._clear)
        row.addWidget(b)
        row.addWidget(c)
        ll.addLayout(row)
        ll.addWidget(W.QLabel("2. Existing metadata in selected file"))
        self.det = W.QTreeWidget()
        self.det.setHeaderLabels(["Category / Property", "Value"])
        self.det.setColumnWidth(0, 230)
        ll.addWidget(self.det, 2)
        split.addWidget(left)
        # ---- right
        right = W.QWidget()
        rl = W.QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        self.tabs = W.QTabWidget()
        setup = W.QWidget()
        sl = W.QVBoxLayout(setup)
        cat = Card("3. Choose metadata to remove")
        self.all_cb = W.QCheckBox("Select all supported removable metadata")
        self.all_cb.toggled.connect(self._all)
        cat.add(self.all_cb)
        g = W.QGridLayout()
        self.cbs = {}
        for i, c_ in enumerate(ALL_CATEGORIES):
            cb = W.QCheckBox(c_)
            self.cbs[c_] = cb
            g.addWidget(cb, i // 3, i % 3)
        cat.v.addLayout(g)
        hint = W.QLabel("Categories are applied only to file types that support them (e.g. 'EXIF' to images, 'Author' to Office files).")
        hint.setObjectName("Subtitle")
        hint.setWordWrap(True)
        cat.add(hint)
        sl.addWidget(cat)
        out = Card("4. Output")
        r1 = W.QHBoxLayout()
        self.dest = W.QLineEdit(str(Path(CFG.get("export_dir")) / "Sanitized"))
        bb = W.QPushButton("Browse...")
        bb.clicked.connect(lambda: self.dest.setText(pick_dir(self, "Destination folder") or self.dest.text()))
        r1.addWidget(W.QLabel("Destination folder:"))
        r1.addWidget(self.dest, 1)
        r1.addWidget(bb)
        out.v.addLayout(r1)
        r2 = W.QHBoxLayout()
        self.suffix = W.QLineEdit("_sanitized")
        self.suffix.setMaximumWidth(160)
        self.engine = W.QComboBox()
        self.engine.addItems(["Built-in lossless handlers (recommended)", "ExifTool (if installed)"])
        r2.addWidget(W.QLabel("Filename suffix:"))
        r2.addWidget(self.suffix)
        r2.addSpacing(16)
        r2.addWidget(W.QLabel("Engine:"))
        r2.addWidget(self.engine, 1)
        out.v.addLayout(r2)
        sl.addWidget(out)
        self.go = W.QPushButton("5. Create Sanitized Copies (batch)")
        self.go.setObjectName("Primary")
        self.go.clicked.connect(self.run)
        sl.addWidget(self.go)
        sl.addStretch(1)
        self.tabs.addTab(setup, "Sanitize")
        # results
        res = W.QWidget()
        rs = W.QVBoxLayout(res)
        self.res_tbl = make_table()
        self.res_tbl.itemSelectionChanged.connect(self._show_res)
        rs.addWidget(self.res_tbl, 1)
        self.cmp_tbl = make_table()
        rs.addWidget(W.QLabel("Before / after comparison for the selected file"))
        rs.addWidget(self.cmp_tbl, 2)
        self.notes = W.QPlainTextEdit()
        self.notes.setReadOnly(True)
        self.notes.setMaximumHeight(110)
        rs.addWidget(self.notes)
        row = W.QHBoxLayout()
        sv = W.QPushButton("Save sanitized copy as...")
        sv.clicked.connect(self._save_as)
        op = W.QPushButton("Open output folder")
        op.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(self.dest.text())))
        row.addWidget(sv)
        row.addWidget(op)
        row.addStretch(1)
        rs.addLayout(row)
        self.tabs.addTab(res, "Results & Verification")
        self.charts = ChartsView(2)
        self.tabs.addTab(self.charts, "Visualizations")
        self.report = ReportPanel("Sanitization Report Generator", self._report)
        sc = W.QScrollArea()
        sc.setWidgetResizable(True)
        sc.setWidget(self.report)
        self.tabs.addTab(sc, "Report")
        rl.addWidget(self.tabs)
        split.addWidget(right)
        split.setSizes([380, 780])
        self.outer.addWidget(split, 1)

    # ---------------------------------------------------------------- input
    def browse(self):
        f, _ = W.QFileDialog.getOpenFileNames(self, "Select files to sanitize", CFG.get("last_dir", str(Path.home())), "All files (*)")
        if f:
            self.add_paths(f)

    def add_paths(self, paths):
        for f in expand_paths(paths):
            fp = str(Path(f).resolve())
            if fp not in self.paths:
                self.paths.append(fp)
                it = W.QListWidgetItem(Path(fp).name)
                it.setToolTip(fp)
                self.list.addItem(it)
        if self.paths:
            self.remember_dir(self.paths[0])
            if self.list.currentRow() < 0:
                self.list.setCurrentRow(0)

    def _rm(self):
        r = self.list.currentRow()
        if r >= 0:
            self.paths.pop(r)
            self.list.takeItem(r)

    def _clear(self):
        self.paths.clear()
        self.list.clear()
        self.det.clear()

    def _all(self, on):
        for c in self.cbs.values():
            c.setChecked(on)

    def _detect_sel(self, row):
        self.det.clear()
        if not (0 <= row < len(self.paths)):
            return
        p = self.paths[row]
        try:
            kind = MetadataSanitizer.kind_of(p)
            found = MetadataSanitizer.detect(p)
        except Unsupported as e:
            return self.det.addTopLevelItem(W.QTreeWidgetItem([str(e), ""]))
        except Exception as e:
            return self.det.addTopLevelItem(W.QTreeWidgetItem([f"Detection failed: {e}", ""]))
        hdr = W.QTreeWidgetItem([f"File type handler: {kind}", ""])
        self.det.addTopLevelItem(hdr)
        if not found:
            self.det.addTopLevelItem(W.QTreeWidgetItem(["No removable metadata detected" if kind != "other" else "Type not supported by built-in handlers", ""]))
        for c, d in found.items():
            top = W.QTreeWidgetItem([f"{c} ({len(d)})", ""])
            top.setForeground(0, QColor(CFG.get("accent")))
            self.det.addTopLevelItem(top)
            for k, v in list(d.items())[:300]:
                top.addChild(W.QTreeWidgetItem([k, v]))
            top.setExpanded(True)

    # ------------------------------------------------------------------ run
    def run(self):
        if not self.paths:
            return self.warn("Add at least one file first.")
        cats = [c for c, cb in self.cbs.items() if cb.isChecked()]
        if not cats:
            return self.warn("Select at least one metadata category to remove.")
        dest = Path(self.dest.text().strip() or str(Path(CFG.get("export_dir")) / "Sanitized"))
        suffix = self.suffix.text() or "_sanitized"
        engine = "exiftool" if self.engine.currentIndex() == 1 else "auto"
        if engine == "exiftool" and not find_tool("exiftool"):
            return self.warn("ExifTool was not found. Set its path in Settings or choose the built-in engine.")
        paths = list(self.paths)

        def job(w):
            out = []
            for i, src in enumerate(paths):
                if w.is_cancelled():
                    raise Cancelled()
                w.report(int(100 * i / len(paths)), f"Sanitizing {Path(src).name} ({i + 1}/{len(paths)})")
                out.append(self.one(src, dest, suffix, cats, engine))
            w.report(100, "Done")
            return out

        self.task.run(job, self._done)

    @staticmethod
    def one(src, dest, suffix, cats, engine):
        p = Path(src)
        r = {"name": p.name, "path": src, "output": "", "kind": "?", "engine": "", "reencoded": False, "notes": [], "before": {}, "after": {}, "rows": [],
             "before_count": 0, "after_count": 0, "status": "", "status_short": "", "error": "", "sha_before": "", "sha_after": "", "out_sha": "", "unchanged": None, "cats": []}
        try:
            r["sha_before"] = HashAnalyzer.compute(src, ["sha256"])["sha256"]
            kind = MetadataSanitizer.kind_of(src)
            r["kind"] = kind
            applicable = [c for c in cats if c in MetadataSanitizer.applicable_categories(kind)]
            r["cats"] = applicable
            if not applicable and engine != "exiftool":
                raise Unsupported("None of the selected categories apply to this file type" if kind != "other" else "File type not supported by built-in handlers (install ExifTool for broader coverage)")
            r["before"] = MetadataSanitizer.detect(src)
            dest.mkdir(parents=True, exist_ok=True)
            out = dest / f"{p.stem}{suffix}{p.suffix}"
            n = 1
            while out.exists():
                out = dest / f"{p.stem}{suffix}_{n}{p.suffix}"
                n += 1
            res = MetadataSanitizer.sanitize(src, out, applicable or cats, engine)
            r.update(output=res["output"], engine=res["engine"], reencoded=res["reencoded"], notes=res["notes"])
            r["after"] = MetadataSanitizer.detect(res["output"])
            r["rows"] = MetadataSanitizer.compare(r["before"], r["after"])
            r["out_sha"] = HashAnalyzer.compute(res["output"], ["sha256"])["sha256"]
            r["sha_after"] = HashAnalyzer.compute(src, ["sha256"])["sha256"]
            r["unchanged"] = r["sha_after"] == r["sha_before"]
            r["before_count"] = sum(len(v) for v in r["before"].values())
            r["after_count"] = sum(len(v) for v in r["after"].values())
            sel_left = sum(len(r["after"].get(c, {})) for c in applicable)
            other = r["after_count"] - sel_left
            if sel_left == 0 and other == 0:
                r["status"], r["status_short"] = "Re-scan detected no removable metadata (limitations apply)", "Verified clean"
            elif sel_left == 0:
                r["status"], r["status_short"] = f"Selected categories removed; {other} unselected propert(y/ies) remain", "Partial"
            else:
                r["status"], r["status_short"] = f"PARTIAL: {sel_left} propert(y/ies) in selected categories remain", "Partial"
            if not r["unchanged"]:
                r["status"] += " | WARNING: source hash changed!"
        except Unsupported as e:
            r["error"], r["status"], r["status_short"] = str(e), f"Unsupported: {e}", "Unsupported"
        except Exception as e:
            LOG.error("Sanitize failed %s: %s\n%s", src, e, traceback.format_exc())
            r["error"], r["status"], r["status_short"] = str(e), f"Failed: {e}", "Failed"
        return r

    def _done(self, res):
        self.results = res
        ok = [r for r in res if r["output"]]
        DB.add_session("sanitize", ", ".join(r["name"] for r in res[:3]), len(ok), 0)
        self.changed.emit()
        rows = [(r["name"], r["kind"], r["engine"], r["before_count"], r["after_count"], "Yes" if r["reencoded"] else "No", r["status"], r["output"]) for r in res]
        colors = {(i, 6): (CFG.get("accent") if r["status_short"] == "Verified clean" else SEV_COLOR["warning"] if r["status_short"] == "Partial" else SEV_COLOR["critical"]) for i, r in enumerate(res)}
        fill_table(self.res_tbl, ["File", "Handler", "Engine", "Props before", "Props after", "Re-encoded", "Status", "Output"], rows, colors, max_col=520)
        self.charts.set_specs(ChartSpecs.sanitize([r for r in res if r["output"] or r["status_short"] in ("Failed", "Unsupported")]))
        self.tabs.setCurrentIndex(1)
        if res:
            self.res_tbl.selectRow(0)

    def _cur(self):
        r = self.res_tbl.currentRow()
        if 0 <= r < len(self.results):
            name = self.res_tbl.item(r, 0).text()
            out = self.res_tbl.item(r, 7).text()
            for x in self.results:
                if x["name"] == name and x["output"] == out:
                    return x
        return None

    def _show_res(self):
        r = self._cur()
        if not r:
            return
        colors = {}
        for i, row in enumerate(r["rows"]):
            colors[(i, 4)] = {"Removed": CFG.get("accent"), "Remains": SEV_COLOR["warning"]}.get(row[4], SEV_COLOR["info"])
        fill_table(self.cmp_tbl, ["Category", "Property", "Before", "After", "Status"], r["rows"], colors)
        txt = [f"Status: {r['status']}", f"Re-encoded: {'YES - ' if r['reencoded'] else 'No - '}metadata removal and re-encoding are different operations.",
               f"Original unchanged (SHA-256 before/after): {r['unchanged']}"] + r["notes"]
        if r["error"]:
            txt.append("Error: " + r["error"])
        txt.append("Reminder: structural, file-system and format-specific information may remain; this scan cannot prove complete anonymity.")
        self.notes.setPlainText("\n".join(txt))

    def _save_as(self):
        r = self._cur()
        if not r or not r["output"]:
            return self.warn("Select a successfully sanitized result first.")
        fn, _ = W.QFileDialog.getSaveFileName(self, "Save sanitized copy", str(Path(CFG.get("last_dir", str(Path.home()))) / Path(r["output"]).name))
        if not fn:
            return
        if Path(fn).resolve() == Path(r["path"]).resolve():
            return self.warn("Refusing to overwrite the original evidence file.")
        try:
            shutil.copy2(r["output"], fn)
            W.QMessageBox.information(self, APP_NAME, f"Saved:\n{fn}")
        except Exception as e:
            self.warn(f"Could not save: {e}")

    def _report(self):
        if not self.results:
            return None
        items = []
        for r in self.results:
            flat = lambda d: OrderedDict((c, OrderedDict(v)) for c, v in d.items())
            items.append({"name": r["name"], "path": r["path"], "kind": "sanitization",
                          "summary": OrderedDict([("Status", r["status"]), ("Handler", r["kind"]), ("Engine", r["engine"]), ("Re-encoded", "Yes" if r["reencoded"] else "No"),
                                                  ("Categories applied", ", ".join(r["cats"])), ("Output file", r["output"]),
                                                  ("Properties before", r["before_count"]), ("Properties after", r["after_count"]), ("Original unchanged", r["unchanged"])]),
                          "metadata": OrderedDict([("Metadata before removal", OrderedDict((f"{c}: {k}", v) for c, d in r["before"].items() for k, v in d.items())),
                                                   ("Metadata remaining after removal", OrderedDict((f"{c}: {k}", v) for c, d in r["after"].items() for k, v in d.items()))]),
                          "hashes": OrderedDict([("source sha256 (before)", r["sha_before"]), ("source sha256 (after)", r["sha_after"]), ("output sha256", r["out_sha"])]),
                          "anomalies": [("warning" if r["status_short"] in ("Partial", "Failed") else "info", r["status"])],
                          "warnings": r["notes"] + (["Error: " + r["error"]] if r["error"] else []) + ["Some structural, file-system or format-specific information may remain in the output."],
                          "missing": [], "completeness": 100 if r["status_short"] == "Verified clean" else 0,
                          "tables": {"Before / After Comparison": (["Category", "Property", "Before", "After", "Status"], r["rows"])}})
        model = ReportGenerator.build_model("sanitize", "Metadata Sanitization Report", [], items=items,
                                            observations=[f"{sum(1 for r in self.results if r['output'])} of {len(self.results)} file(s) produced a sanitized copy.",
                                                          "All outputs are separate copies; originals were not modified (verified by SHA-256)."],
                                            conclusion="Sanitized copies were re-scanned. This report lists what was detected before and after; it does not guarantee that all identifying information has been removed.",
                                            extra_limits=["Metadata removal differs from re-encoding; pixel/audio/video content and document body text are untouched.", "Hidden, structural or file-system information (e.g. new file timestamps, comments, tracked changes, embedded objects) may remain."])
        return model, ChartSpecs.sanitize([r for r in self.results])


# --------------------------------------------------------------------------
# OVERVIEW
# --------------------------------------------------------------------------
class OverviewDashboard(ModuleBase):
    navigate = Signal(int)

    def __init__(self):
        super().__init__("Overview", "Application-wide statistics calculated from your local analysis history.")
        sc = W.QScrollArea()
        sc.setWidgetResizable(True)
        host = W.QWidget()
        v = W.QVBoxLayout(host)
        grid = W.QGridLayout()
        self.cards = {}
        for i, (k, cap) in enumerate((("sessions", "Analysis sessions"), ("images", "Images analysed"), ("videos", "Videos analysed"), ("files", "Files analysed"),
                                      ("folders", "Folders analysed"), ("props", "Metadata properties"), ("sanitized", "Sanitized files"), ("last", "Last activity"))):
            self.cards[k] = StatCard(cap, "0")
            grid.addWidget(self.cards[k], i // 4, i % 4)
        v.addLayout(grid)
        q = Card("Quick access")
        row = W.QHBoxLayout()
        for idx, (label, ico) in enumerate((("Image", "image"), ("Folder", "folder"), ("Video", "video"), ("File", "file"), ("Remove Metadata", "shield"), ("Settings", "gear")), start=1):
            b = W.QPushButton("  " + label)
            b.setObjectName("Quick")
            b.setIcon(make_icon(ico, CFG.get("accent"), CFG.get("accent")))
            b.setIconSize(QSize(20, 20))
            b.clicked.connect(lambda _=False, n=idx if label != "Settings" else 6: self.navigate.emit(n))
            row.addWidget(b)
        q.v.addLayout(row)
        v.addWidget(q)
        self.charts = ChartsView(3)
        self.charts.setMinimumHeight(340)
        v.addWidget(self.charts)
        v.addWidget(W.QLabel("Recent analysis history"))
        self.hist = make_table()
        self.hist.setMinimumHeight(260)
        v.addWidget(self.hist)
        sc.setWidget(host)
        self.outer.addWidget(sc, 1)

    def refresh(self):
        s = DB.stats()
        for k, c in self.cards.items():
            if k == "last":
                r = DB.query("SELECT ts FROM sessions ORDER BY id DESC LIMIT 1")
                c.set(r[0][0][5:16] if r else "-")
                c.val.setStyleSheet("font-size:18px;")
            else:
                c.set(f"{int(s[k]):,}")
        rows = DB.query("SELECT ts, module, target, items, props FROM sessions ORDER BY id DESC LIMIT 20")
        fill_table(self.hist, ["Time", "Module", "Target", "Items", "Properties"], rows, max_col=600)
        self.charts.set_specs(ChartSpecs.overview(DB))


# --------------------------------------------------------------------------
# SETTINGS
# --------------------------------------------------------------------------
class SettingsModule(ModuleBase):
    settings_changed = Signal()

    def __init__(self):
        super().__init__("Settings", "Appearance, export, tool paths, processing, privacy, history and logging.")
        sc = W.QScrollArea()
        sc.setWidgetResizable(True)
        host = W.QWidget()
        v = W.QVBoxLayout(host)
        # appearance
        a = Card("Appearance")
        r = W.QHBoxLayout()
        self.theme = W.QComboBox()
        self.theme.addItems(list(THEMES))
        self.theme.setCurrentText(CFG.get("theme"))
        self.accent = W.QPushButton(CFG.get("accent"))
        self.accent.clicked.connect(self._pick)
        r.addWidget(W.QLabel("Theme:"))
        r.addWidget(self.theme)
        r.addWidget(W.QLabel("Accent colour:"))
        r.addWidget(self.accent)
        r.addStretch(1)
        a.v.addLayout(r)
        v.addWidget(a)
        # export / reports
        e = Card("Export & Reports")
        r = W.QHBoxLayout()
        self.exp = W.QLineEdit(CFG.get("export_dir"))
        b = W.QPushButton("Browse...")
        b.clicked.connect(lambda: self.exp.setText(pick_dir(self, "Default export location") or self.exp.text()))
        r.addWidget(W.QLabel("Default export location:"))
        r.addWidget(self.exp, 1)
        r.addWidget(b)
        e.v.addLayout(r)
        r = W.QHBoxLayout()
        self.org, self.inv = W.QLineEdit(CFG.get("report_org")), W.QLineEdit(CFG.get("report_investigator"))
        self.org.setPlaceholderText("Organization (shown on report cover)")
        self.inv.setPlaceholderText("Examiner / investigator name")
        r.addWidget(self.org)
        r.addWidget(self.inv)
        e.v.addLayout(r)
        self.rc = W.QCheckBox("Include graphs in reports by default")
        self.rc.setChecked(bool(CFG.get("report_charts")))
        self.mask = W.QCheckBox("Mask GPS coordinates in generated reports")
        self.mask.setChecked(bool(CFG.get("report_mask_gps")))
        e.add(self.rc)
        e.add(self.mask)
        v.addWidget(e)
        # tools
        t = Card("External tool paths (optional - auto-detected from PATH or a 'tools' folder next to the app)")
        self.tool_e = {}
        for name in ("exiftool", "ffmpeg", "ffprobe", "mediainfo"):
            r = W.QHBoxLayout()
            le = W.QLineEdit(CFG.get(name))
            le.setPlaceholderText(find_tool(name) or "not found")
            bb = W.QPushButton("Browse...")
            bb.clicked.connect(lambda _=False, l=le: l.setText(W.QFileDialog.getOpenFileName(self, "Select executable")[0] or l.text()))
            r.addWidget(W.QLabel(name))
            r.addWidget(le, 1)
            r.addWidget(bb)
            self.tool_e[name] = le
            t.v.addLayout(r)
        v.addWidget(t)
        # processing
        p = Card("Processing")
        r = W.QHBoxLayout()
        self.hc = {}
        for a_ in ("md5", "sha1", "sha256", "sha512"):
            c = W.QCheckBox(a_.upper())
            c.setChecked(bool(CFG.get("hash_" + a_)))
            self.hc[a_] = c
            r.addWidget(c)
        self.chunk = W.QSpinBox()
        self.chunk.setRange(1, 256)
        self.chunk.setValue(int(CFG.get("chunk_mb")))
        self.chunk.setSuffix(" MB chunk")
        self.maxh = W.QSpinBox()
        self.maxh.setRange(16, 1_000_000)
        self.maxh.setValue(int(CFG.get("max_hash_mb")))
        self.maxh.setSuffix(" MB max hashed")
        self.kfl = W.QSpinBox()
        self.kfl.setRange(1, 200)
        self.kfl.setValue(int(CFG.get("keyframe_limit")))
        self.kfl.setSuffix(" keyframes")
        for x in (self.chunk, self.maxh, self.kfl):
            r.addWidget(x)
        r.addStretch(1)
        p.v.addLayout(r)
        self.fha = W.QCheckBox("Folder scan: hash every file (otherwise only files with equal sizes)")
        self.fha.setChecked(bool(CFG.get("folder_hash_all")))
        p.add(self.fha)
        v.addWidget(p)
        # privacy + logging
        pr = Card("Privacy & Logging")
        self.sp = W.QCheckBox("Store file paths in analysis history")
        self.sp.setChecked(bool(CFG.get("store_paths")))
        self.lg = W.QCheckBox("Enable application logging")
        self.lg.setChecked(bool(CFG.get("logging")))
        self.ll = W.QComboBox()
        self.ll.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        self.ll.setCurrentText(CFG.get("log_level"))
        pr.add(self.sp)
        r = W.QHBoxLayout()
        r.addWidget(self.lg)
        r.addWidget(self.ll)
        vl = W.QPushButton("View log")
        vl.clicked.connect(self._log)
        ol = W.QPushButton("Open data folder")
        ol.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(app_dir()))))
        r.addWidget(vl)
        r.addWidget(ol)
        r.addStretch(1)
        pr.v.addLayout(r)
        note = W.QLabel("Analysis is local only. METAVEXIS never uploads evidence; the only network action is the optional, user-triggered map link.")
        note.setObjectName("Subtitle")
        note.setWordWrap(True)
        pr.add(note)
        v.addWidget(pr)
        # history
        h = Card("Analysis history")
        r = W.QHBoxLayout()
        self.hl = W.QLabel("")
        ex = W.QPushButton("Export history (CSV)")
        ex.clicked.connect(self._export)
        cl = W.QPushButton("Clear history")
        cl.setObjectName("Danger")
        cl.clicked.connect(self._clear)
        r.addWidget(self.hl, 1)
        r.addWidget(ex)
        r.addWidget(cl)
        h.v.addLayout(r)
        v.addWidget(h)
        save = W.QPushButton("Apply && Save Settings")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        v.addWidget(save)
        sc.setWidget(host)
        self.outer.addWidget(sc, 1)
        self.refresh()

    def refresh(self):
        n = (DB.query("SELECT COUNT(*) FROM sessions") or [(0,)])[0][0]
        self.hl.setText(f"{n} session record(s) in this session. History is cleared automatically every time METAVEXIS closes and starts empty on launch.")

    def _pick(self):
        c = W.QColorDialog.getColor(QColor(CFG.get("accent")), self, "Accent colour")
        if c.isValid():
            self.accent.setText(c.name())

    def save(self):
        CFG.set("theme", self.theme.currentText())
        CFG.set("accent", self.accent.text())
        CFG.set("export_dir", self.exp.text().strip() or DEFAULTS["export_dir"])
        CFG.set("report_org", self.org.text())
        CFG.set("report_investigator", self.inv.text())
        CFG.set("report_charts", self.rc.isChecked())
        CFG.set("report_mask_gps", self.mask.isChecked())
        for n, le in self.tool_e.items():
            CFG.set(n, le.text().strip())
        for a_, c in self.hc.items():
            CFG.set("hash_" + a_, c.isChecked())
        CFG.set("chunk_mb", self.chunk.value())
        CFG.set("max_hash_mb", self.maxh.value())
        CFG.set("keyframe_limit", self.kfl.value())
        CFG.set("folder_hash_all", self.fha.isChecked())
        CFG.set("store_paths", self.sp.isChecked())
        CFG.set("logging", self.lg.isChecked())
        CFG.set("log_level", self.ll.currentText())
        CFG.save()
        setup_logging(CFG.get("logging"), CFG.get("log_level"))
        self.refresh()
        self.settings_changed.emit()
        W.QMessageBox.information(self, APP_NAME, "Settings saved.")

    def _log(self):
        p = app_dir() / "metavexis.log"
        dlg = W.QDialog(self)
        dlg.setWindowTitle("Application log")
        dlg.resize(860, 520)
        lay = W.QVBoxLayout(dlg)
        te = W.QPlainTextEdit()
        te.setReadOnly(True)
        try:
            te.setPlainText("\n".join(p.read_text(encoding="utf-8", errors="replace").splitlines()[-400:]) if p.exists() else "(log is empty)")
        except Exception as e:
            te.setPlainText(str(e))
        lay.addWidget(te)
        dlg.exec()

    def _export(self):
        fn, _ = W.QFileDialog.getSaveFileName(self, "Export history", str(Path(CFG.get("export_dir")) / "metavexis_history.csv"), "CSV (*.csv)")
        if fn:
            with open(fn, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["id", "timestamp", "module", "target", "items", "properties", "report_id"])
                w.writerows(DB.query("SELECT * FROM sessions ORDER BY id"))

    def _clear(self):
        if W.QMessageBox.question(self, APP_NAME, "Delete all analysis history? This cannot be undone.") == W.QMessageBox.Yes:
            DB.clear()
            self.refresh()
            self.changed.emit()


# --------------------------------------------------------------------------
# ABOUT
# --------------------------------------------------------------------------
class AboutModule(ModuleBase):
    def __init__(self):
        super().__init__("About", "")
        sc = W.QScrollArea()
        sc.setWidgetResizable(True)
        host = W.QWidget()
        v = W.QVBoxLayout(host)
        head = W.QHBoxLayout()
        logo = W.QLabel()
        pm = logo_pixmap(190)
        if not pm.isNull():
            logo.setPixmap(pm)
        head.addWidget(logo)
        col = W.QVBoxLayout()
        n = W.QLabel(APP_NAME)
        n.setStyleSheet(f"font-size:38px;font-weight:800;letter-spacing:6px;color:{CFG.get('accent')};")
        col.addWidget(n)
        col.addWidget(W.QLabel(f"Version {APP_VERSION}   ·   Python {sys.version.split()[0]}   ·   {platform_summary()}"))
        d = W.QLabel("Advanced modular digital forensics and metadata extraction platform. Analyse images, videos, files and whole folders; compare, hash, "
                     "visualise and report - and create sanitised copies with verified before/after results. Everything runs locally; evidence is opened read-only, "
                     "never executed and never uploaded.")
        d.setWordWrap(True)
        col.addWidget(d)
        col.addStretch(1)
        head.addLayout(col, 1)
        v.addLayout(head)
        for title, text in (
                ("Developer", "METAVEXIS Project - open-source contributors. See the GitHub repository for issues, discussions and contributions."),
                ("Supported formats", "Images: JPG, PNG, WEBP, TIFF, BMP, GIF, HEIC/HEIF, RAW (CR2, NEF, ARW, DNG ...)\nVideo: MP4, MOV, AVI, MKV, WMV, FLV, WEBM, MPEG, M4V, 3GP\n"
                 "Files: PDF, DOCX/DOC, XLSX/XLS, PPTX/PPT, TXT, RTF, ZIP, TAR, GZ, EXE, DLL, PY, C, CPP, JAVA, HTML, XML, JSON, CSV, LOG\nAudio tags: MP3, FLAC, M4A, OGG, WAV, AAC, OPUS"),
                ("Technology stack", "Python 3.11+ · PySide6 · Pillow · ExifRead · piexif · pypdf · python-docx · openpyxl · ReportLab · Matplotlib · SQLite · hashlib\nOptional: ExifTool, FFmpeg/FFprobe, MediaInfo"),
                ("License", "MIT License - free to use, modify and distribute, provided the copyright notice is retained. Provided \"as is\" without warranty. "
                 "Results are investigative aids and must be validated by a qualified examiner.")):
            c = Card(title)
            lab = W.QLabel(text)
            lab.setWordWrap(True)
            lab.setTextInteractionFlags(Qt.TextSelectableByMouse)
            c.add(lab)
            v.addWidget(c)
        v.addStretch(1)
        sc.setWidget(host)
        self.outer.addWidget(sc, 1)


# --------------------------------------------------------------------------
# MAIN WINDOW
# --------------------------------------------------------------------------
class MainWindow(W.QMainWindow):
    NAV = (("Overview", "overview"), ("Image", "image"), ("Folder", "folder"), ("Video", "video"), ("File", "file"),
           ("Remove Metadata", "shield"), ("Settings", "gear"), ("About", "info"))

    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_FULL)
        self.setWindowIcon(app_icon())
        self.resize(1360, 840)
        self.setMinimumSize(1060, 660)
        root = W.QWidget()
        self.setCentralWidget(root)
        h = W.QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        nav = W.QFrame()
        nav.setObjectName("Nav")
        nav.setFixedWidth(220)
        nl = W.QVBoxLayout(nav)
        nl.setContentsMargins(0, 18, 0, 12)
        nl.setSpacing(2)
        logo = W.QLabel()
        pm = logo_pixmap(84)
        if not pm.isNull():
            logo.setPixmap(pm)
        logo.setAlignment(Qt.AlignCenter)
        nl.addWidget(logo)
        br = W.QLabel(APP_NAME)
        br.setObjectName("Brand")
        br.setAlignment(Qt.AlignCenter)
        nl.addWidget(br)
        sub = W.QLabel("DIGITAL FORENSICS")
        sub.setObjectName("Ver")
        sub.setAlignment(Qt.AlignCenter)
        nl.addWidget(sub)
        nl.addSpacing(16)
        self.stack = W.QStackedWidget()
        self.mods = [OverviewDashboard(), ImageModule(), FolderModule(), VideoModule(), FileModule(), MetadataRemovalModule(), SettingsModule(), AboutModule()]
        self.btns = []
        for i, ((label, ico), m) in enumerate(zip(self.NAV, self.mods)):
            b = W.QPushButton("  " + label)
            b.setObjectName("Nav")
            b.setCheckable(True)
            b.setIcon(make_icon(ico, CFG.get("accent")))
            b.setIconSize(QSize(20, 20))
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _=False, n=i: self.go(n))
            nl.addWidget(b)
            self.btns.append(b)
            self.stack.addWidget(m)
            if hasattr(m, "changed"):
                m.changed.connect(self._dirty)
        nl.addStretch(1)
        ver = W.QLabel(f"v{APP_VERSION}  ·  local analysis only")
        ver.setObjectName("Ver")
        ver.setAlignment(Qt.AlignCenter)
        nl.addWidget(ver)
        h.addWidget(nav)
        h.addWidget(self.stack, 1)
        self.mods[0].navigate.connect(self.go)
        self.mods[6].settings_changed.connect(self._restyle)
        self._anim = None
        self._dep = None
        self.mods[3].install_requested.connect(lambda: self.start_dependency_check(True))
        self.go(0)
        QTimer.singleShot(900, self.start_dependency_check)       # automatic dependency detection/installation at startup

    # ------------------------------------------------------------------ dependency management
    def start_dependency_check(self, force=False):
        """1) detect + install missing Python packages (background thread)  2) detect external tools, ask permission, install."""
        scan = DependencyManager.scan()
        LOG.info("Dependency scan: missing python=%s, missing tools=%s, frozen=%s", scan["python"], scan["tools"], scan["frozen"])
        py = scan["python"]
        if py and not scan["frozen"] and (force or CFG.get("auto_install_python")):
            dlg = DependencyDialog(self, "METAVEXIS - installing missing Python packages")
            self._dep = dlg
            dlg.start(lambda w: DependencyManager.install_python(py, progress=w.report, cancel=w.is_cancelled), lambda res: self._after_python(res, force))
        else:
            self._offer_tools(force)

    def _after_python(self, res, force):
        global MPL_QT
        if MPL_QT is None and matplotlib is not None:
            try:
                from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as _C
                MPL_QT = _C
            except Exception:
                pass
        if res:
            for pkg, why in res["failed"]:
                self._dep.log.appendPlainText(f"Could not install {pkg}: {why}. METAVEXIS continues without it.")
            if res["installed"]:
                self._dep.log.appendPlainText("Installed and verified: " + ", ".join(res["installed"]))
            if not res["failed"]:
                self._dep.close()
            if res.get("restart"):
                W.QMessageBox.information(self, APP_NAME, "Matplotlib was just installed. Please restart METAVEXIS to enable the charts.")
        self._refresh_after_deps()
        self._offer_tools(force)

    def _offer_tools(self, force=False):
        miss = DependencyManager.missing_tools()
        self._refresh_after_deps()
        if not miss or (CFG.get("tools_prompt_declined") and not force):
            return
        can_auto = os.name == "nt" or (sys.platform == "darwin" and shutil.which("brew"))
        if not can_auto:
            if force:
                W.QMessageBox.information(self, APP_NAME, "Install the missing tools with your package manager, then restart METAVEXIS:\n\n" + "\n".join(f"  {t}: {DependencyManager.LINUX_HINT.get(t, '')}" for t in miss))
            return
        how = {"ffmpeg": "FFmpeg", "ffprobe": "FFprobe (installed together with FFmpeg)", "mediainfo": "MediaInfo CLI", "exiftool": "ExifTool"}
        box = W.QMessageBox(self)
        box.setWindowTitle("METAVEXIS - optional tools")
        box.setIcon(W.QMessageBox.Question)
        box.setText("These optional external tools were not found:\n\n" + "\n".join("  • " + how[t] for t in miss) +
                    "\n\nThey are standalone programs (not Python packages). METAVEXIS can install them for you using winget (or a direct download of the official FFmpeg build "
                    "into its own tools folder). Nothing is downloaded without your permission and administrator rights are not requested by METAVEXIS itself.\n\n"
                    "Install them now? You can decline - the app keeps working with the remaining engines.")
        cb = W.QCheckBox("Don't ask me again")
        box.setCheckBox(cb)
        box.setStandardButtons(W.QMessageBox.Yes | W.QMessageBox.No)
        box.setDefaultButton(W.QMessageBox.Yes)
        ans = box.exec()
        if ans != W.QMessageBox.Yes:
            if cb.isChecked():
                CFG.set("tools_prompt_declined", True)
                CFG.save()
            return
        CFG.set("tools_prompt_declined", False)
        dlg = DependencyDialog(self, "METAVEXIS - installing external tools")
        self._dep = dlg

        def done(res):
            if res:
                for t, why in res["failed"] + res["manual"]:
                    dlg.log.appendPlainText(f"{t}: {why}")
                dlg.log.appendPlainText("Installed and verified: " + (", ".join(res["installed"]) or "nothing new"))
            self._refresh_after_deps()
        dlg.start(lambda w: DependencyManager.install_tools(miss, progress=w.report, cancel=w.is_cancelled), done)

    def _refresh_after_deps(self):
        clear_tool_cache()
        try:
            self.mods[3].refresh_banner()
            self.mods[6].refresh()
        except Exception:
            pass

    def _dirty(self):
        self.mods[6].refresh()

    def _restyle(self):
        W.QApplication.instance().setStyleSheet(build_qss())
        for b, (_, ico) in zip(self.btns, self.NAV):
            b.setIcon(make_icon(ico, CFG.get("accent")))
        self.mods[0].refresh()

    def go(self, i):
        for k, b in enumerate(self.btns):
            b.setChecked(k == i)
        page = self.mods[i]
        self.stack.setCurrentIndex(i)
        if i == 0:
            page.refresh()
        if i == 6:
            page.refresh()
        try:
            eff = W.QGraphicsOpacityEffect(page)
            page.setGraphicsEffect(eff)
            self._anim = QPropertyAnimation(eff, b"opacity", self)
            self._anim.setDuration(180)
            self._anim.setStartValue(0.0)
            self._anim.setEndValue(1.0)
            self._anim.setEasingCurve(QEasingCurve.OutCubic)
            self._anim.finished.connect(lambda p=page: p.setGraphicsEffect(None))
            self._anim.start()
        except Exception:
            pass

    def closeEvent(self, e):
        busy = [m for m in self.mods if hasattr(m, "task") and m.task.busy()]
        if busy and W.QMessageBox.question(self, APP_NAME, "An analysis is still running. Cancel it and exit?") != W.QMessageBox.Yes:
            e.ignore()
            return
        if self._dep is not None:
            self._dep.shutdown()
        for m in self.mods:
            try:
                m.cleanup()
            except Exception:
                pass
        CFG.save()
        DB.clear()          # privacy: analysis history is wiped every time the application closes
        LOG.info("Application closed - analysis history cleared.")
        e.accept()


def main():
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
        except Exception:
            pass
    def _hook(t, v, tb):
        LOG.error("Unhandled: %s", "".join(traceback.format_exception(t, v, tb)))
        try:
            if sys.stderr:                  # --noconsole builds have no stderr
                sys.__excepthook__(t, v, tb)
        except Exception:
            pass
    sys.excepthook = _hook
    DB.clear()                              # always start with a clean interface and empty history (covers crashes / forced exits)
    app = W.QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    app.setWindowIcon(app_icon())
    app.setStyleSheet(build_qss())
    Path(CFG.get("export_dir")).mkdir(parents=True, exist_ok=True)
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
