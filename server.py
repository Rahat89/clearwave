#!/usr/bin/env python3
"""Clearwave: a developer-aware disk usage viewer and cleaner for macOS.

A local server (127.0.0.1 only) that the Clearwave app window talks to. It walks
the disk once with `du`, runs detectors over the result (projects, worktrees,
containers, editors, package caches, databases, AI tools, apps, large files,
system caches) and turns the findings into ranked recommendations.

Nothing is removed unless it is selected in the UI and confirmed, and only
items found by the scan can be cleaned: the API never accepts arbitrary paths.
"""
import ctypes
import json
import os
import plistlib
import re
import secrets
import shutil
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOME = os.path.expanduser("~")
HERE = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(HERE, "web")
TOKEN = secrets.token_hex(16)
APP_KEY = os.environ.get("CLEARWAVE_KEY", "")   # set by the app when it starts the scanner
DATA_VOLUME = "/System/Volumes/Data" if os.path.exists("/System/Volumes/Data") else "/"
DATA_DIR = os.path.join(HOME, "Library/Application Support/Clearwave")
DAY = 86400
NOW = time.time

LIB = os.path.join(HOME, "Library")
SUPPORT = os.path.join(LIB, "Application Support")
CACHES = os.path.join(LIB, "Caches")


def user_temp():
    try:
        out = subprocess.run(["getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True).stdout.strip()
        return os.path.realpath(out).rstrip("/") if out else None
    except Exception:  # noqa: BLE001
        return None


TEMP = user_temp()

# ---------------------------------------------------------------- helpers

_env = None


def nvm_default_version():
    base = os.path.join(HOME, ".nvm/versions/node")
    try:
        alias = open(os.path.join(HOME, ".nvm/alias/default")).read().strip()
        versions = sorted(os.listdir(base))
    except OSError:
        return None
    if alias in versions:
        return alias
    major = alias.lstrip("v").split(".")[0]
    matches = [v for v in versions if v.lstrip("v").split(".")[0] == major]
    return matches[-1] if matches else None


def tool_env():
    """PATH with Homebrew, nvm, Go and OrbStack: an app starts with a bare PATH."""
    global _env
    if _env is None:
        env = dict(os.environ)
        extra = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/local/go/bin", os.path.join(HOME, "go/bin"),
                 os.path.join(HOME, ".local/bin"), os.path.join(LIB, "pnpm"), os.path.join(HOME, ".orbstack/bin")]
        nd = nvm_default_version()
        if nd:
            extra.append(os.path.join(HOME, ".nvm/versions/node", nd, "bin"))
        env["PATH"] = ":".join(extra + [env.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")])
        _env = env
    return _env


def which(name):
    return shutil.which(name, path=tool_env()["PATH"])


def run(cmd, timeout=120):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=tool_env())
        return p.returncode, p.stdout, p.stderr
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def du_one(path):
    try:
        p = subprocess.run(["du", "-sk", path], capture_output=True, text=True, timeout=600)
        first = p.stdout.strip().split("\t", 1)[0]
        return int(first) * 1024 if first.isdigit() else 0
    except Exception:  # noqa: BLE001
        return 0


# ---- sizes that don't count shared blocks twice
# APFS can store copies of a file as "clones" that share the same blocks on disk. `du` counts every
# clone at full size, so a folder full of copies can look bigger than the whole disk. This walk counts
# each set of clones (and each hard-linked file) once.
_libc = None
_ATTRLIST = struct.pack("HHIIIII", 5, 0, 0, 0, 0, 0, 0x8 | 0x100 | 0x200)   # private size, clone id, flags


def _clone_info(path, buf):
    """(private bytes, clone id, may share blocks) for a file, or None."""
    global _libc
    try:
        if _libc is None:
            _libc = ctypes.CDLL(None, use_errno=True)
        if _libc.getattrlist(os.fsencode(path), _ATTRLIST, buf, 64, 0x1 | 0x20) != 0:   # no follow, extended
            return None
        _, private, clone_id, flags = struct.unpack_from("<IqQQ", buf.raw)
        return private, clone_id, bool(flags & 1)
    except Exception:  # noqa: BLE001
        return None


def real_sizes(root, keep_depth=0, max_files=3000000):
    """Walk `root` and return {dir: bytes} for folders down to keep_depth, counting shared blocks once.

    Returns None if the folder can't be read or is too large to walk this way.
    """
    try:
        dev = os.lstat(root).st_dev
    except OSError:
        return None
    buf = ctypes.create_string_buffer(64)
    inodes, clones, out = set(), set(), {}
    count = [0]

    def walk(d, depth):
        total = 0
        try:
            entries = list(os.scandir(d))
        except OSError:
            entries = []
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if st.st_dev != dev:
                continue
            total += 0 if e.is_file(follow_symlinks=False) else st.st_blocks * 512
            if e.is_dir(follow_symlinks=False):
                total += walk(e.path, depth + 1)
                continue
            if not e.is_file(follow_symlinks=False):
                continue
            count[0] += 1
            if count[0] > max_files:
                raise OverflowError
            size = st.st_blocks * 512
            if st.st_nlink > 1:
                if st.st_ino in inodes:
                    continue
                inodes.add(st.st_ino)
            if size:
                info = _clone_info(e.path, buf)
                if info and info[2]:
                    if info[1] in clones:
                        size = max(info[0], 0)      # only the blocks this copy doesn't share
                    else:
                        clones.add(info[1])
            total += size
        if depth <= keep_depth:
            out[d] = total
        return total

    try:
        walk(root, 0)
    except (OverflowError, RecursionError):
        return None
    return out


def disk_info():
    u = shutil.disk_usage(DATA_VOLUME)
    return {"total": u.total, "used": u.used, "free": u.free}


def has_full_disk_access():
    try:
        os.listdir(os.path.join(LIB, "Safari"))
        return True
    except PermissionError:
        return False
    except OSError:
        return True


def newest_mtime(path, limit=4000):
    """Newest file modification time directly under path (bounded walk)."""
    newest, n = 0, 0
    try:
        for root, dirs, files in os.walk(path):
            for f in files:
                try:
                    m = os.lstat(os.path.join(root, f)).st_mtime
                except OSError:
                    continue
                newest = max(newest, m)
                n += 1
            if n > limit:
                break
    except OSError:
        pass
    return newest or None


_running = {"at": 0, "paths": []}


def running_paths():
    """Executable paths of every running process (cached for a few seconds)."""
    if NOW() - _running["at"] > 10:
        _running["paths"] = [l.strip() for l in run(["ps", "-axo", "comm="], timeout=10)[1].splitlines() if l.startswith("/")]
        _running["at"] = NOW()
    return _running["paths"]


def in_use(path):
    """True if a running process was started from inside this path."""
    real = os.path.realpath(path)
    return any(p == real or p.startswith(real + "/") or p == path or p.startswith(path + "/") for p in running_paths())


def app_running(name):
    return any(("/%s.app/" % name) in p for p in running_paths())


def docker_size(s):
    m = re.match(r"([\d.]+)\s*([kKMGT]?B)", s or "")
    if not m:
        return 0
    return int(float(m.group(1)) * {"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[m.group(2)])


# ---------------------------------------------------------------- state

lock = threading.Lock()
S = {
    "scanning": False, "cleaning": False, "phase": "", "path": "", "pct": 0.0, "bytes": 0,
    "chips": {}, "items": {}, "rev": 0, "scanned_at": None, "disk": disk_info(), "error": None,
    "clean": {"log": [], "total": 0, "freed": 0, "done": True}, "fda": has_full_disk_access(),
    "scan_secs": None,
}
SIZES = {}      # path -> bytes for every directory the scan kept
CHILDREN = {}   # path -> [child paths]
ROOTS = []

GROUPS = [
    ("projects", "Projects", "Dependencies and build output in your projects, with what deleting each one really frees."),
    ("worktrees", "Worktrees", "Found in every git repo on this Mac, not only in known folders."),
    ("containers", "Containers & VMs", "Every container runtime and VM image, whichever tool created it."),
    ("editors", "Editors & IDEs", "Caches, indexes, old versions and leftover workspace data."),
    ("packages", "Package caches", "Downloads kept by package managers and toolchains."),
    ("databases", "Databases", "Database servers on this Mac and the space each database uses."),
    ("ai", "AI tools", "Local models, sandboxes and session history from AI apps."),
    ("apps", "Apps", "Each app with the data it keeps, so you see its real footprint."),
    ("files", "Large files", "Videos, database dumps, archives and installers."),
    ("system", "System & caches", "App caches, temporary files, logs and the Trash."),
]

# bundle key -> (title, why, 2-letter mark)
BUNDLES = {
    "docker-cache": ("Docker build cache", "Unused build layers. The next build takes a little longer.", "Dk"),
    "docker-anon": ("Anonymous Docker volumes", "Unnamed volumes that no container uses or can reattach.", "Dk"),
    "docker-images": ("Docker images no container uses", "Pulled or rebuilt when needed.", "Dk"),
    "docker-volumes": ("Unused Docker volumes", "No container uses them, but some may hold database data. Check first.", "Dk"),
    "docker-stopped": ("Stopped containers", "Containers that are not running.", "Dk"),
    "docker-desktop": ("Docker Desktop leftovers", "Data left by Docker Desktop, which is not running.", "Dk"),
    "db-logs": ("Database logs", "Old change logs kept by the database server. Your databases are not touched.", "Db"),
    "temp": ("Temporary files older than 3 days", "Left behind by test runs and build tools.", "Tm"),
    "app-caches": ("App caches", "Rebuilt automatically when apps need them.", "Ca"),
    "logs": ("Old logs", "Log files from apps and tools.", "Lg"),
    "pkg-caches": ("Package caches", "Downloaded packages. They are downloaded again when needed.", "Pk"),
    "editor-caches": ("Editor caches", "Indexes and caches. Rebuilt the next time the editor opens.", "Ed"),
    "editor-orphans": ("Editor data for deleted folders", "Workspace data whose project folder no longer exists.", "Ed"),
    "editor-old": ("Old editor versions", "Settings and data from versions you have since upgraded.", "Ed"),
    "tool-old-versions": ("Old versions of coding tools", "Kept after self-updates. The versions you run now stay.", "Ai"),
    "ai-models": ("Re-downloadable AI models", "Downloaded again automatically if needed.", "Ai"),
    "ai-sandbox": ("AI sandbox images", "Downloaded again the next time the app needs its sandbox.", "Ai"),
    "ai-history": ("Old AI session history", "Session transcripts older than 30 days.", "Ai"),
    "ai-local-models": ("Local AI models", "Models you downloaded. Only you know which you still use.", "Ai"),
    "worktrees-done": ("Finished worktrees", "Clean, pushed or merged, and idle for 14+ days. Branches stay in the main repo.", "Wt"),
    "worktrees-local": ("Finished worktrees with local-only files", "Pushed or merged, but each holds files that are not in git (such as .env). Those would be lost.", "Wt"),
    "stale-deps": ("Dependencies in idle projects", "No commits or edits for 30+ days. Reinstall with one command.", "Nm"),
    "old-installers": ("Old installers", "Installers older than 14 days. They go to the Trash.", "Dl"),
    "old-dumps": ("Old database dumps", "Dumps older than 60 days. They go to the Trash.", "Dl"),
    "videos": ("Large videos", "Only you know if you still want them. They go to the Trash.", "Mv"),
    "old-archives": ("Old archives", "Large archives untouched for 90+ days. They go to the Trash.", "Ar"),
    "old-node": ("Old Node versions", "Installed with nvm. Keep them if a project still needs one.", "Nd"),
    "unused-apps": ("Apps you seem to have stopped using", "No sign of use for 6+ months. The app and its data go to the Trash.", "Ap"),
    "app-leftovers": ("Leftovers from removed apps", "Data whose app is no longer installed.", "Ap"),
    "trash": ("Trash", "Emptying the Trash can't be undone.", "Tr"),
    "backups": ("iPhone and iPad backups", "Local device backups.", "Bk"),
    "xcode": ("Xcode build data", "Rebuilt the next time you build.", "Xc"),
    "simulators": ("Simulators and device support", "Emulator images and old device symbols.", "Sm"),
}


def prefs():
    try:
        return json.load(open(os.path.join(DATA_DIR, "prefs.json")))
    except (OSError, ValueError):
        return {}


def save_pref(key, value):
    p = prefs()
    p[key] = value
    os.makedirs(DATA_DIR, exist_ok=True)
    json.dump(p, open(os.path.join(DATA_DIR, "prefs.json"), "w"))


def set_scan(**kw):
    with lock:
        S.update(kw)


def chip(group, status, size=None):
    with lock:
        c = S["chips"].setdefault(group, {"status": "pending", "size": 0})
        c["status"] = status
        if size is not None:
            c["size"] = size


# ---------------------------------------------------------------- pass 1: one walk of the disk

ARTIFACT_DIRS = {
    "node_modules": "Dependencies. Run your package manager's install to restore.",
    ".next": "Next.js build output.", ".nuxt": "Nuxt build output.", ".turbo": "Turborepo cache.",
    ".parcel-cache": "Parcel cache.", ".angular": "Angular cache.", ".svelte-kit": "SvelteKit build output.",
}
CONDITIONAL_DIRS = {
    "vendor": ("composer.json", "Composer dependencies. Run composer install to restore."),
    "target": ("Cargo.toml", "Rust build output. Run cargo build to restore."),
    ".venv": (None, "Python virtual environment. Recreate it from your requirements."),
    "Pods": ("Podfile", "CocoaPods dependencies. Run pod install to restore."),
    "build": ("build.gradle", "Gradle build output."),
}
KEEP_NAMES = set(ARTIFACT_DIRS) | set(CONDITIONAL_DIRS) | {".git"}
KEEP_DEPTH = 4


def pnpm_store():
    if not which("pnpm"):
        return None
    code, out, _ = run(["pnpm", "store", "path"], timeout=30)
    p = out.strip()
    return p if code == 0 and os.path.isdir(p) else None


def walk_disk(store, expected):
    """Stream `du` over the whole disk once, keeping the sizes we need.

    The pnpm store goes first so that files it shares (hard links) with
    node_modules folders are counted in the store. Each node_modules then
    reports only what deleting it would actually free.
    """
    roots = [HOME]
    for p in ("/opt/homebrew", "/usr/local", "/Applications"):
        if os.path.isdir(p) and not os.path.islink(p):
            roots.append(p)
    if TEMP:
        roots.append(os.path.dirname(TEMP))
    args = ["du", "-k", "-x"] + ([store] if store else []) + roots
    sizes, git_dirs, artifacts = {}, [], []
    root_depth = {r: r.count("/") for r in roots}
    store_first, store_again = None, 0
    seen_store = False
    store_depth = store.count("/") if store else 0
    scanned = 0
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=1 << 20)
    n = 0
    for raw in proc.stdout:
        n += 1
        try:
            kb, path = raw.decode("utf-8", "replace").rstrip("\n").split("\t", 1)
            size = int(kb) * 1024
        except ValueError:
            continue
        if store and (path == store or path.startswith(store + "/")):
            if not seen_store:                      # first visit: the store's own sizes
                if path.count("/") <= store_depth + 1:
                    sizes[path] = size
                if path == store:
                    seen_store, store_first = True, size
            elif path == store:                     # second visit, while walking the home folder
                store_again = size
            continue
        if "/node_modules/" in path or "/.git/" in path:
            continue
        base = path[path.rfind("/") + 1:]
        root = next((r for r in roots if path == r or path.startswith(r + "/")), None)
        if root is None:
            continue
        depth = path.count("/") - root_depth[root]
        if base in KEEP_NAMES:
            sizes[path] = size
            if base == ".git":
                git_dirs.append(path)
            else:
                artifacts.append(path)
        elif depth <= KEEP_DEPTH or path in WANTED:
            sizes[path] = size
        if depth == 2:
            scanned += size
        if n % 1500 == 0:
            with lock:
                S["path"] = path
                S["bytes"] = scanned
                S["pct"] = min(0.9, 0.9 * scanned / expected) if expected else min(0.9, n / 4e6)
    proc.wait()
    if store and store_first is not None:
        # The second visit to the store only counted files nothing else links to.
        fix = store_first - store_again
        p = os.path.dirname(store)
        while len(p) >= len(HOME):
            if p in sizes:
                sizes[p] += fix
            if p == HOME:
                break
            p = os.path.dirname(p)
    return roots, sizes, git_dirs, artifacts


WANTED = set()   # deeper paths detectors want sized by the main walk


def sz(path):
    if path in SIZES:
        return SIZES[path]
    if not os.path.lexists(path):
        return 0
    if os.path.isfile(path) and not os.path.islink(path):
        try:
            return os.lstat(path).st_blocks * 512
        except OSError:
            return 0
    v = du_one(path)
    SIZES[path] = v
    return v


def build_children():
    CHILDREN.clear()
    for p in SIZES:
        CHILDREN.setdefault(os.path.dirname(p), []).append(p)


# ---------------------------------------------------------------- items

class Items:
    def __init__(self):
        self.d = {}
        self.n = 0
        self.lock = threading.Lock()

    def add(self, group, name, size, path=None, action=None, tier=None, bundle=None, note="", **kw):
        """tier: 0 no downside, 1 worth it, 2 your call, None = not recommended."""
        if size is None:
            size = 0
        with self.lock:
            self.n += 1
            i = "i%d" % self.n
            item = {"id": i, "group": group, "name": name, "size": int(size), "path": path, "action": action,
                    "tier": tier if action else None, "bundle": bundle, "note": note,
                    "cmd": None, "last_used": None, "tag": None, "parts": None, "inside": None}
            item.update(kw)
            self.d[i] = item
            return i


def age_days(ts):
    return (NOW() - ts) / DAY if ts else None


# ---------------------------------------------------------------- detectors

CACHE_OWNERS = {  # name under ~/Library/Caches or ~/.cache -> (group, bundle, label)
    "ms-playwright": ("packages", "pkg-caches", "Playwright browsers"), "pnpm": ("packages", "pkg-caches", "pnpm cache"),
    "Homebrew": ("packages", "pkg-caches", "Homebrew downloads"), "go-build": ("packages", "pkg-caches", "Go build cache"),
    "composer": ("packages", "pkg-caches", "Composer cache"), "Yarn": ("packages", "pkg-caches", "Yarn cache"),
    "pip": ("packages", "pkg-caches", "pip cache"), "CocoaPods": ("packages", "pkg-caches", "CocoaPods cache"),
    "Cypress": ("packages", "pkg-caches", "Cypress browsers"), "electron": ("packages", "pkg-caches", "Electron downloads"),
    "puppeteer": ("packages", "pkg-caches", "Puppeteer browsers"), "uv": ("packages", "pkg-caches", "uv cache"),
    "node": ("packages", "pkg-caches", "Node download cache"), "typescript": ("packages", "pkg-caches", "TypeScript cache"),
    "pypoetry": ("packages", "pkg-caches", "Poetry cache"), "node-gyp": ("packages", "pkg-caches", "node-gyp headers"),
    "JetBrains": ("editors", "editor-caches", "JetBrains caches"), "Zed": ("editors", "editor-caches", "Zed cache"),
    "com.microsoft.VSCode": ("editors", "editor-caches", "VS Code cache"),
    "com.microsoft.VSCode.ShipIt": ("editors", "editor-caches", "VS Code update cache"),
    "huggingface": ("ai", "ai-local-models", "Hugging Face models"),
}


def d_system(it):
    for root in (CACHES, os.path.join(HOME, ".cache")):
        if not os.path.isdir(root):
            continue
        for name in os.listdir(root):
            p = os.path.join(root, name)
            size = sz(p)
            if size < 5 << 20:
                continue
            if name == "JetBrains" and os.path.isdir(p):
                for v in os.listdir(p):
                    vp = os.path.join(p, v)
                    it.add("editors", v + ": caches and indexes", sz(vp), vp, "delete", 0, "editor-caches",
                           "Rebuilt the next time the IDE opens. The first start re-indexes your projects.",
                           last_used=newest_mtime(vp, 200))
                continue
            group, bundle, label = CACHE_OWNERS.get(name, ("system", "app-caches", name))
            if name == "huggingface":
                it.add(group, label, size, p, "delete", 2, bundle, "Models downloaded from Hugging Face.")
                continue
            apple = name.startswith("com.apple.") or name in ("SiriTTS", "GeoServices", "CloudKit", "FamilyCircle")
            browsers = name in ("ms-playwright", "Cypress", "puppeteer")
            note = "Cache. It is rebuilt or downloaded again when needed."
            tier = 0 if size >= 30 << 20 else None
            if apple:
                tier, note = None, "A macOS system cache. macOS rebuilds it, but there is little to gain from clearing it."
            elif browsers:
                tier, note = 1, ("Browser builds downloaded for automated tests. Tests fail until you reinstall them "
                                 "(for example `npx playwright install`).")
            it.add(group, label, size, p, "delete", tier, bundle, note)
    if TEMP and os.path.isdir(TEMP):
        for name in os.listdir(TEMP):
            p = os.path.join(TEMP, name)
            size = sz(p)
            if size < 10 << 20:
                continue
            try:
                m = os.lstat(p).st_mtime
            except OSError:
                continue
            m = max(m, newest_mtime(p, 300) or 0) if os.path.isdir(p) else m
            old = age_days(m) > 3
            it.add("system", "Temp: " + name, size, p, "delete", 0 if old else None, "temp",
                   "Temporary files." + ("" if old else " Used in the last 3 days, so it may still be needed."),
                   last_used=m)
    if os.path.isdir(SUPPORT):
        bases = [os.path.join(SUPPORT, n) for n in os.listdir(SUPPORT) if n not in VSCODE_LIKE]
        chrome = os.path.join(SUPPORT, "Google/Chrome")
        if os.path.isdir(chrome):
            bases += [os.path.join(chrome, n) for n in os.listdir(chrome) if n == "Default" or n.startswith("Profile ")]
        for base in bases:
            parts = []
            for sub in ELECTRON_CACHE_DIRS:
                p = os.path.join(base, sub)
                if os.path.isdir(p):
                    s = sz(p)
                    if s > 1 << 20:
                        parts.append({"label": sub, "path": p, "size": s})
            total = sum(x["size"] for x in parts)
            if total > 20 << 20:
                label = os.path.basename(base)
                if "/Google/Chrome/" in base:
                    label = "Chrome (%s)" % label
                app = "Google Chrome" if "/Google/Chrome/" in base else os.path.basename(base)
                live = app_running(app)
                it.add("system", label + ": caches", total, base, "delete_parts", 1 if live else 0, "app-caches",
                       "Web caches, compiled code and logs kept by the app. Rebuilt as you use it."
                       + (" The app is open right now: quit it first, or pages and views may misbehave until you restart it."
                          if live else ""), parts=parts, tag="app is open" if live else None)
    logs = os.path.join(LIB, "Logs")
    if os.path.isdir(logs):
        for name in os.listdir(logs):
            p = os.path.join(logs, name)
            size = sz(p)
            if size >= 20 << 20:
                it.add("system", "Logs: " + name, size, p, "delete", 0, "logs", "Log files. Apps create new ones.")
    trash = os.path.join(HOME, ".Trash")
    size = sz(trash)
    if size > 50 << 20:
        it.add("system", "Trash", size, trash, "empty_trash", 2, "trash", "Everything in the Trash is deleted for good.")
    backups = os.path.join(SUPPORT, "MobileSync/Backup")
    if os.path.isdir(backups):
        for name in os.listdir(backups):
            p = os.path.join(backups, name)
            it.add("system", "Device backup " + name[:8], sz(p), p, "trash", 2, "backups",
                   "A local iPhone or iPad backup.", last_used=newest_mtime(p, 50))


def d_packages(it, store):
    def cache(name, rel, note, tier=0, bundle="pkg-caches"):
        p = rel if rel.startswith("/") else os.path.join(HOME, rel)
        if os.path.isdir(p):
            size = sz(p)
            if size > 5 << 20:
                it.add("packages", name, size, p, "delete", tier, bundle, note)
    cache("npm cache", ".npm/_cacache", "Downloaded npm packages.")
    cache("Bun cache", ".bun/install/cache", "Downloaded Bun packages.")
    cache("Yarn Berry cache", ".yarn/berry/cache", "Downloaded Yarn packages.")
    cache("Composer cache", ".composer/cache", "Downloaded Composer packages.")
    cache("Gradle caches", ".gradle/caches", "Gradle dependencies. Downloaded again on the next build.", 1)
    cache("Maven repository", ".m2/repository", "Maven dependencies. Downloaded again on the next build.", 1)
    cache("Cargo registry", ".cargo/registry", "Downloaded Rust crates.", 1)
    cache("WP-CLI cache", ".wp-cli/cache", "Downloaded WordPress core and plugin zips.")
    if store:
        it.add("packages", "pnpm store: unused packages", 0, store, "command", 0, "pkg-caches",
               "Removes packages in the pnpm store that no project links to. The store itself (%s) stays."
               % human(sz(store)), cmd=["pnpm", "store", "prune"], size_unknown=True)
        it.add("packages", "pnpm store", sz(store), store, None, None, None,
               "Shared by every pnpm project. Files here are linked into node_modules folders, not copied.")
    if which("go"):
        code, out, _ = run(["go", "env", "GOMODCACHE"], timeout=30)
        mod = out.strip()
        if code == 0 and os.path.isdir(mod):
            it.add("packages", "Go module cache", sz(mod), mod, "command", 1, "pkg-caches",
                   "Downloaded Go modules. Go downloads them again on the next build.", cmd=["go", "clean", "-modcache"])
    if which("brew"):
        it.add("packages", "Homebrew: old versions", 0, None, "command", 0, "pkg-caches",
               "Removes old versions of installed packages and stale downloads.",
               cmd=["brew", "cleanup", "-s", "--prune=all"], size_unknown=True)
    nvm = os.path.join(HOME, ".nvm/versions/node")
    if os.path.isdir(nvm):
        default = nvm_default_version()
        for v in sorted(os.listdir(nvm)):
            p = os.path.join(nvm, v)
            if not v.startswith("v") or not os.path.isdir(p):
                continue
            if in_use(p):
                it.add("packages", "Node %s (running)" % v, sz(p), p, None, None, None,
                       "A process is running on this version right now.", tag="in use")
            elif v == default:
                it.add("packages", "Node %s (default)" % v, sz(p), p, None, None, None, "Your default nvm version.", tag="in use")
            else:
                it.add("packages", "Node " + v, sz(p), p, "delete", 2, "old-node",
                       "Reinstall with `nvm install %s` if a project needs it." % v)


VSCODE_LIKE = ["Code", "Code - Insiders", "Cursor", "Windsurf", "Antigravity", "VSCodium", "Trae", "Kiro"]
ELECTRON_CACHE_DIRS = ["Cache", "Code Cache", "GPUCache", "CachedData", "CachedExtensionVSIXs", "CachedProfilesData",
                       "DawnGraphiteCache", "DawnWebGPUCache", "Service Worker/CacheStorage", "Service Worker/ScriptCache",
                       "Crashpad", "logs"]


def d_editors(it):
    jb = os.path.join(SUPPORT, "JetBrains")
    if os.path.isdir(jb):
        versions = {}
        for name in os.listdir(jb):
            m = re.match(r"^([A-Za-z]+)(\d{4}\.\d+)$", name)
            if m:
                versions.setdefault(m.group(1), []).append((m.group(2), name))
        for product, vs in versions.items():
            vs.sort()
            for ver, name in vs[:-1]:
                p = os.path.join(jb, name)
                it.add("editors", "%s %s: old settings" % (product, ver), sz(p), p, "trash", 1, "editor-old",
                       "You now use %s %s. Goes to the Trash." % (product, vs[-1][0]), last_used=newest_mtime(p, 200))
            ver, name = vs[-1]
            p = os.path.join(jb, name)
            it.add("editors", "%s %s: settings and plugins" % (product, ver), sz(p), p, None, None, None,
                   "Your current settings and plugins.", last_used=newest_mtime(p, 200), tag="in use")
    for app in VSCODE_LIKE:
        base = os.path.join(SUPPORT, app)
        if not os.path.isdir(base):
            continue
        parts, total = [], 0
        for sub in ELECTRON_CACHE_DIRS:
            p = os.path.join(base, sub)
            if os.path.isdir(p):
                s = sz(p)
                if s > 1 << 20:
                    parts.append({"label": sub, "path": p, "size": s})
                    total += s
        if total > 5 << 20:
            live = app_running(app) or app_running("Visual Studio Code" if app == "Code" else app)
            it.add("editors", app + ": caches", total, base, "delete_parts", 1 if live else 0, "editor-caches",
                   "Caches, compiled code and logs. Rebuilt when the editor opens."
                   + (" The editor is open right now: quit it first." if live else ""), parts=parts,
                   tag="app is open" if live else None)
        ws = os.path.join(base, "User/workspaceStorage")
        if os.path.isdir(ws):
            orphans, live = [], 0
            for name in os.listdir(ws):
                p = os.path.join(ws, name)
                folder = None
                try:
                    meta = json.load(open(os.path.join(p, "workspace.json")))
                    uri = meta.get("folder") or ""
                    if uri.startswith("file://"):
                        from urllib.parse import unquote
                        folder = unquote(uri[7:])
                except (OSError, ValueError):
                    pass
                if folder and not os.path.exists(folder):
                    orphans.append({"label": folder.replace(HOME, "~"), "path": p, "size": sz(p)})
                else:
                    live += sz(p)
            if orphans:
                orphans.sort(key=lambda o: -o["size"])
                it.add("editors", "%s: data for %d deleted folders" % (app, len(orphans)),
                       sum(o["size"] for o in orphans), ws, "delete_parts", 0, "editor-orphans",
                       "Workspace state for project folders that no longer exist.", parts=orphans)
            if live > 20 << 20:
                it.add("editors", app + ": workspace data", live, ws, None, None, None,
                       "Per-project state (open files, chat history, extension data) for folders that still exist.", tag="in use")
        for ext_dir in (".vscode", ".cursor", ".windsurf", ".antigravity"):
            pass
    for ext_home, label in ((".vscode/extensions", "VS Code"), (".cursor/extensions", "Cursor"),
                            (".windsurf/extensions", "Windsurf"), (".antigravity/extensions", "Antigravity")):
        p = os.path.join(HOME, ext_home)
        if os.path.isdir(p) and sz(p) > 50 << 20:
            it.add("editors", label + ": extensions", sz(p), p, None, None, None,
                   "Installed extensions. Remove the ones you don't use from inside the editor.", tag="in use")
    zed = os.path.join(SUPPORT, "Zed")
    if os.path.isdir(zed):
        parts = []
        for sub in ("languages", "node", "prettier"):
            p = os.path.join(zed, sub)
            if os.path.isdir(p) and sz(p) > 1 << 20:
                parts.append({"label": sub, "path": p, "size": sz(p)})
        if parts:
            it.add("editors", "Zed: language servers and tools", sum(x["size"] for x in parts), zed, "delete_parts",
                   None, "editor-caches", "Zed downloads these again when you open a file that needs them.", parts=parts)
        for sub, note in (("extensions", "Installed Zed extensions."), ("external_agents", "AI agents Zed downloaded.")):
            p = os.path.join(zed, sub)
            if os.path.isdir(p) and sz(p) > 50 << 20:
                it.add("editors", "Zed: " + sub.replace("_", " "), sz(p), p, None, None, None, note, tag="in use")
    xc = os.path.join(LIB, "Developer")
    for name, rel, tier, bundle, note in [
        ("Xcode DerivedData", "Xcode/DerivedData", 0, "xcode", "Build output and indexes. Rebuilt on the next build."),
        ("Xcode archives", "Xcode/Archives", 2, "xcode", "Archived builds. Keep the ones you need to re-symbolicate crashes."),
        ("iOS device support", "Xcode/iOS DeviceSupport", 1, "simulators", "Debug symbols for devices you connected. Recreated on connect."),
        ("Simulator caches", "CoreSimulator/Caches", 0, "simulators", "Simulator caches."),
        ("Simulator devices", "CoreSimulator/Devices", 2, "simulators", "Simulator devices and their apps and data."),
    ]:
        p = os.path.join(xc, rel)
        if os.path.isdir(p) and sz(p) > 20 << 20:
            it.add("editors", name, sz(p), p, "delete", tier, bundle, note)
    avd = os.path.join(HOME, ".android/avd")
    if os.path.isdir(avd):
        for name in os.listdir(avd):
            if name.endswith(".avd"):
                p = os.path.join(avd, name)
                it.add("editors", "Android emulator: " + name[:-4], sz(p), p, "trash", 2, "simulators",
                       "An Android virtual device.", last_used=newest_mtime(p, 50))


def d_ai(it):
    chrome = os.path.join(SUPPORT, "Google/Chrome/OptGuideOnDeviceModel")
    if os.path.isdir(chrome) and sz(chrome) > 100 << 20:
        it.add("ai", "Chrome on-device AI model", sz(chrome), chrome, "delete", 0, "ai-models",
               "Gemini Nano, downloaded by Chrome. Chrome downloads it again if a page needs it.")
    vm = os.path.join(SUPPORT, "Claude/vm_bundles")
    if os.path.isdir(vm) and sz(vm) > 100 << 20:
        it.add("ai", "Claude sandbox image", sz(vm), vm, "delete", 2, "ai-sandbox",
               "The virtual machine Claude's desktop app uses to run code. Downloaded again when needed."
               + (" Claude is open right now: quit it first." if app_running("Claude") else ""),
               last_used=newest_mtime(vm, 50))
    for label, rel in (("Claude Code session history", ".claude/projects"), ("Codex session history", ".codex/sessions")):
        base = os.path.join(HOME, rel)
        if not os.path.isdir(base):
            continue
        old, count, total = 0, 0, sz(base)
        cutoff = NOW() - 30 * DAY
        for root, _dirs, files in os.walk(base):
            for f in files:
                try:
                    st = os.lstat(os.path.join(root, f))
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    old += st.st_blocks * 512
                    count += 1
        if old > 20 << 20:
            it.add("ai", label + ": older than 30 days", old, base, "delete_old", 2, "ai-history",
                   "%d files from past sessions. You lose the ability to resume those sessions. "
                   "Recent sessions (%s) are kept." % (count, human(max(total - old, 0))), days=30)
    for label, rel in (("Ollama models", ".ollama/models"), ("LM Studio models", ".lmstudio/models"),
                       ("LM Studio models", ".cache/lm-studio/models")):
        p = os.path.join(HOME, rel)
        if os.path.isdir(p) and sz(p) > 100 << 20:
            it.add("ai", label, sz(p), p, "trash", 2, "ai-local-models",
                   "Models you downloaded. Remove single models from inside the app.", last_used=newest_mtime(p, 100))


def d_agents(it):
    """Old versions that coding tools keep after they update themselves."""
    vdir = os.path.join(HOME, ".local/share/claude/versions")
    if os.path.isdir(vdir):
        current = os.path.realpath(os.path.join(HOME, ".local/bin/claude"))
        olds = [{"label": n, "path": os.path.join(vdir, n), "size": sz(os.path.join(vdir, n))}
                for n in sorted(os.listdir(vdir))
                if os.path.realpath(os.path.join(vdir, n)) != current and not in_use(os.path.join(vdir, n))]
        if olds and os.path.exists(current):
            it.add("ai", "Claude Code: %d old versions" % len(olds), sum(o["size"] for o in olds), vdir, "delete_parts",
                   0, "tool-old-versions", "Kept after updates. The version you run now (%s) stays."
                   % os.path.basename(current), parts=olds)
    for pkg in ([os.path.join(HOME, ".codex/packages", n) for n in os.listdir(os.path.join(HOME, ".codex/packages"))]
                if os.path.isdir(os.path.join(HOME, ".codex/packages")) else []):
        rel = os.path.join(pkg, "releases")
        if not os.path.isdir(rel):
            continue
        names = [n for n in os.listdir(rel) if os.path.isdir(os.path.join(rel, n))]
        if len(names) < 2:
            continue
        # Keep the newest release and anything a running process was started from.
        newest = max(names, key=lambda n: os.lstat(os.path.join(rel, n)).st_mtime)
        olds = [{"label": n, "path": os.path.join(rel, n), "size": sz(os.path.join(rel, n))}
                for n in sorted(names) if n != newest and not in_use(os.path.join(rel, n))]
        if olds:
            it.add("ai", "Codex: %d old releases" % len(olds), sum(o["size"] for o in olds), rel, "delete_parts",
                   1, "tool-old-versions", "Kept after updates. The newest release and any that is running stay.", parts=olds)
    warp_old = os.path.join(SUPPORT, "dev.warp.Warp-Stable/old")
    if os.path.isdir(warp_old) and sz(warp_old) > 20 << 20:
        it.add("ai", "Warp: previous version", sz(warp_old), warp_old, "delete", 1, "tool-old-versions",
               "The version Warp ran before its last update.", last_used=newest_mtime(warp_old, 50))
    for label, p, note in [
        ("Conductor: bundled agents", os.path.join(SUPPORT, "com.conductor.app/agent-binaries"),
         "Copies of Claude Code and Codex that Conductor runs. Conductor downloads them again if removed."),
        ("Conductor: repos and workspaces", os.path.join(HOME, "conductor"),
         "Repos Conductor cloned and its workspaces. Workspaces also appear under Worktrees."),
        ("T3 Code: data", os.path.join(HOME, ".t3"), "T3 Code's sessions and worktrees. Worktrees also appear under Worktrees."),
        ("Claude Code: plugins and skills", os.path.join(HOME, ".claude/plugins"), "Installed plugins."),
        ("Augment: IDE data", os.path.join(HOME, ".augmentcode"), "Data kept by the Augment plugin."),
    ]:
        if os.path.isdir(p) and sz(p) > 50 << 20:
            it.add("ai", label, sz(p), p, None, None, None, note, tag="in use", last_used=newest_mtime(p, 100))


def d_databases(it):
    for datadir in ("/opt/homebrew/var/mysql", "/usr/local/var/mysql"):
        if not os.path.isdir(datadir):
            continue
        logs, logsize = [], 0
        try:
            names = os.listdir(datadir)
        except OSError:
            continue
        for n in names:
            p = os.path.join(datadir, n)
            if re.match(r"^(binlog|mysql-bin)\.\d+$", n):
                try:
                    s = os.lstat(p).st_blocks * 512
                except OSError:
                    continue
                logs.append({"label": n, "path": p, "size": s})
                logsize += s
        # MySQL tracks its live logs in binlog.index. Files it no longer lists are orphans it will never clean up.
        try:
            indexed = {os.path.basename(l.strip()) for l in open(os.path.join(datadir, "binlog.index")) if l.strip()}
        except OSError:
            indexed = None
        logs.sort(key=lambda x: x["label"])
        running = run(["pgrep", "-x", "mysqld"], timeout=5)[0] == 0
        if indexed is not None:
            orphans = [l for l in logs if l["label"] not in indexed]
            live = [l for l in logs if l["label"] in indexed]
        else:
            orphans, live = [], logs
        if orphans:
            it.add("databases", "MySQL: %d old binary logs" % len(orphans), sum(l["size"] for l in orphans), datadir,
                   "delete_parts", 0, "db-logs",
                   "Old change logs that MySQL has already dropped from its own list (binlog.index) but left on disk. "
                   "MySQL never reads them again. Your databases and tables are separate files and are not touched.",
                   parts=orphans)
        if live and sum(l["size"] for l in live) > 100 << 20:
            can = running and which("mysql")
            it.add("databases", "MySQL: %d current binary logs" % len(live), sum(l["size"] for l in live), datadir,
                   "command" if can else None, 1 if can else None, "db-logs",
                   "Change logs MySQL still tracks. They are only needed for replication or point-in-time recovery. "
                   + ("Purging asks MySQL to drop all but the newest. If it can't log in as root, run it in your MySQL client."
                      if can else "MySQL isn't running, so Clearwave leaves these alone. Start MySQL to purge them.")
                   + " To stop them building up, add disable-log-bin under [mysqld] in my.cnf.",
                   cmd=["mysql", "-uroot", "-e", "PURGE BINARY LOGS BEFORE NOW()"], parts=live,
                   tag=None if can else "view only")
        for n in names:
            p = os.path.join(datadir, n)
            if not os.path.isdir(p) or n.startswith("#") or n in ("mysql", "sys", "performance_schema"):
                continue
            s = sz(p)
            if s < 20 << 20:
                continue
            last = newest_mtime(p, 500)
            it.add("databases", "MySQL: " + n.replace("@002d", "-"), s, p, None, None, None,
                   "A local database. To remove it, drop it from your database tool so MySQL stays consistent.",
                   last_used=last, tag="idle" if (age_days(last) or 0) > 90 else "in use")
    for label, paths in (("PostgreSQL data", ["/opt/homebrew/var/postgres", "/opt/homebrew/var/postgresql@14",
                                              "/opt/homebrew/var/postgresql@15", "/opt/homebrew/var/postgresql@16",
                                              "/opt/homebrew/var/postgresql@17", os.path.join(SUPPORT, "Postgres")]),
                         ("MongoDB data", ["/opt/homebrew/var/mongodb"]), ("Redis data", ["/opt/homebrew/var/db/redis"]),
                         ("DBngin databases", ["/Users/Shared/DBngin"]),
                         ("Herd services", [os.path.join(SUPPORT, "Herd/config/services")]),
                         ("Local sites", [os.path.join(HOME, "Local Sites")])):
        for p in paths:
            if os.path.isdir(p) and sz(p) > 20 << 20:
                it.add("databases", label, sz(p), p, None, None, None, "Database files managed by the server.",
                       last_used=newest_mtime(p, 300), tag="view only")


def d_containers(it):
    seen_endpoints = set()
    contexts = []
    if which("docker"):
        code, out, _ = run(["docker", "context", "ls", "--format", "{{.Name}}\t{{.DockerEndpoint}}"], timeout=15)
        for line in out.splitlines():
            if "\t" in line:
                name, ep = line.split("\t", 1)
                sock = ep.replace("unix://", "")
                real = os.path.realpath(sock)
                if ep.startswith("unix://") and os.path.exists(sock) and real not in seen_endpoints:
                    seen_endpoints.add(real)
                    contexts.append(name)
    for ctx in contexts:
        code, out, _ = run(["docker", "--context", ctx, "system", "df", "-v", "--format", "json"], timeout=60)
        if code != 0:
            continue
        try:
            d = json.loads(out)
        except ValueError:
            continue
        pre = ["docker", "--context", ctx]
        label = "" if len(contexts) == 1 else " (%s)" % ctx
        # Layers shared with an image stay on disk after a prune, so don't count them.
        cache = [b for b in d.get("BuildCache") or [] if b.get("InUse") != "true" and b.get("Shared") != "true"]
        csize = sum(docker_size(b.get("Size")) for b in cache)
        if csize:
            it.add("containers", "Build cache%s: %d unused layers" % (label, len(cache)), csize, None, "command", 0,
                   "docker-cache", "Layers cached from past builds. Running containers, images and volumes are not touched. "
                   "Builds are slower the first time after.",
                   cmd=pre + ["builder", "prune", "-af"])
        for im in d.get("Images") or []:
            name = "%s:%s" % (im.get("Repository") or "<none>", im.get("Tag") or "<none>")
            used = im.get("Containers") not in ("0", "", None)
            it.add("containers", "Image " + name + label, docker_size(im.get("UniqueSize")), None,
                   None if used else "command", None if used else 1, "docker-images",
                   ("Used by %s container(s)." % im.get("Containers")) if used else
                   "No container uses this image. Size shown is what only this image holds (shared layers excluded). "
                   "Created %s." % (im.get("CreatedSince") or "?"),
                   cmd=pre + ["image", "rm", name if "<none>" not in name else im.get("ID", "")],
                   tag="in use" if used else None)
        for c in d.get("Containers") or []:
            running = c.get("State") == "running"
            it.add("containers", "Container " + c.get("Names", "") + label, docker_size(c.get("Size")), None,
                   None if running else "command", None if running else 2, "docker-stopped",
                   "%s · image %s" % (c.get("Status", ""), c.get("Image", "")),
                   cmd=pre + ["container", "rm", c.get("ID", "")], tag="in use" if running else None)
        for v in d.get("Volumes") or []:
            name = v.get("Name", "")
            labels = v.get("Labels") or ""
            anon = "com.docker.volume.anonymous" in labels
            used = v.get("Links") not in ("0", "", None)
            proj = re.search(r"com\.docker\.compose\.project=([^,]+)", labels)
            note = ("In use by %s container(s)" % v.get("Links")) if used else "No container uses this volume"
            if proj:
                note += " · compose project " + proj.group(1)
            dbish = re.search(r"db|mysql|maria|postgres|mongo|redis|data", name, re.I)
            if not used and dbish and not anon:
                note += ". Looks like database data: check before removing"
            it.add("containers", "Volume " + ((name[:12] + "… (anonymous)") if anon else name) + label,
                   docker_size(v.get("Size")), None, None if used else "command",
                   None if used else (1 if anon else 2), "docker-anon" if anon else "docker-volumes",
                   note + (". Compose can't reattach an unnamed volume, but it may still hold data from a container you removed"
                           if anon and not used else "") + ".",
                   cmd=pre + ["volume", "rm", name], tag="in use" if used else None)
    for label, p, note in [
        ("OrbStack disk", os.path.join(LIB, "Group Containers/HUAQ24HBR6.dev.orbstack"),
         "Holds every image, volume and Linux machine in OrbStack. It shrinks after you remove Docker data above."),
        ("Colima VMs", os.path.join(HOME, ".colima"), "Colima virtual machines."),
        ("Lima VMs", os.path.join(HOME, ".lima"), "Lima virtual machines."),
        ("Podman data", os.path.join(HOME, ".local/share/containers"), "Podman images and containers."),
        ("UTM virtual machines", os.path.join(LIB, "Containers/com.utmapp.UTM"), "UTM virtual machines."),
        ("Parallels virtual machines", os.path.join(HOME, "Parallels"), "Parallels virtual machines."),
        ("VMware virtual machines", os.path.join(HOME, "Virtual Machines.localized"), "VMware Fusion virtual machines."),
        ("VirtualBox virtual machines", os.path.join(HOME, "VirtualBox VMs"), "VirtualBox virtual machines."),
        ("Multipass instances", "/var/root/Library/Application Support/multipassd", "Multipass instances."),
    ]:
        if os.path.isdir(p) and sz(p) > 50 << 20:
            it.add("containers", label, sz(p), p, None, None, None, note, tag="view only", last_used=newest_mtime(p, 50))
    dd = os.path.join(LIB, "Containers/com.docker.docker")
    if os.path.isdir(dd) and sz(dd) > 50 << 20:
        running = run(["pgrep", "-f", "com.docker.backend"], timeout=5)[0] == 0
        it.add("containers", "Docker Desktop data", sz(dd), dd, None if running else "trash",
               None if running else 1, "docker-desktop",
               "Docker Desktop's disk image, with its own images and volumes. " +
               ("Docker Desktop is running." if running else "Docker Desktop is not running. Goes to the Trash."),
               last_used=newest_mtime(dd, 100), tag="in use" if running else None)


def project_activity(project):
    newest = 0
    code, out, _ = run(["git", "-C", project, "log", "-1", "--format=%ct"], timeout=20)
    if code == 0 and out.strip().isdigit():
        newest = int(out.strip())
    skip = KEEP_NAMES | {"uploads", "dist", "Library", ".cache"}
    count = 0
    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            try:
                m = os.lstat(os.path.join(root, f)).st_mtime
            except OSError:
                continue
            newest = max(newest, m)
            count += 1
        if count > 20000:
            break
    return newest or None


def in_user_projects(path):
    """True for paths in the user's own folders (not Library, dotfolders or system roots)."""
    if not path.startswith(HOME + "/"):
        return False
    first = path[len(HOME) + 1:].split("/", 1)[0]
    return not first.startswith(".") and first not in ("Library", "Applications", "Pictures", "Music", "Movies", "go")


def d_worktrees(it, git_dirs):
    repos = [os.path.dirname(g) for g in git_dirs if in_user_projects(g) or g.startswith(HOME + "/.")]
    repos = [r for r in repos if "/vendor/" not in r and "/.cache/" not in r and "/Library/" not in r]
    found = {}

    def inspect(repo):
        code, out, _ = run(["git", "-C", repo, "worktree", "list", "--porcelain"], timeout=20)
        if code != 0:
            return
        entries, cur = [], {}
        for line in out.splitlines() + [""]:
            if not line:
                if cur:
                    entries.append(cur)
                cur = {}
            elif " " in line:
                k, v = line.split(" ", 1)
                cur[k] = v
            else:
                cur[line] = True
        if len(entries) < 2:
            return
        _, head, _ = run(["git", "-C", repo, "symbolic-ref", "--short", "refs/remotes/origin/HEAD"], timeout=10)
        default = head.strip()
        if not default:
            for cand in ("main", "master", "develop"):
                if run(["git", "-C", repo, "rev-parse", "--verify", "-q", cand], timeout=10)[0] == 0:
                    default = cand
                    break
        for e in entries[1:]:
            wt = e.get("worktree")
            if not wt or not os.path.isdir(wt) or wt in found:
                continue
            branch = (e.get("branch") or "").replace("refs/heads/", "") or "detached"
            _, status, _ = run(["git", "-C", wt, "status", "--porcelain"], timeout=60)
            dirty = len([l for l in status.splitlines() if l.strip()])
            has_up = run(["git", "-C", wt, "rev-parse", "@{u}"], timeout=10)[0] == 0
            _, ahead, _ = run(["git", "-C", wt, "rev-list", "--count", "@{u}..HEAD"], timeout=10) if has_up else (0, "", "")
            unpushed = int(ahead.strip()) if ahead.strip().isdigit() else 0
            merged = bool(default) and run(["git", "-C", wt, "merge-base", "--is-ancestor", "HEAD", default], timeout=10)[0] == 0
            _, ct, _ = run(["git", "-C", wt, "log", "-1", "--format=%ct"], timeout=10)
            last = int(ct.strip()) if ct.strip().isdigit() else None
            _, ign, _ = run(["git", "-C", wt, "status", "--porcelain", "--ignored"], timeout=60)
            rebuildable = KEEP_NAMES | {".DS_Store", "dist", "coverage", ".phpunit.cache", ".phpunit.result.cache",
                                        ".eslintcache", ".idea", ".vscode", "bootstrap", ".cache", ".pnpm-store"}
            local = [l[3:].rstrip("/") for l in ign.splitlines() if l.startswith("!! ")]
            local = [f for f in local if f.split("/")[0] not in rebuildable and not f.endswith((".log", ".map"))]
            found[wt] = dict(repo=repo, branch=branch, dirty=dirty, has_up=has_up, unpushed=unpushed, merged=merged,
                             last=last, local=local)

    with ThreadPoolExecutor(8) as ex:
        list(ex.map(inspect, repos))
    ids = {}
    for wt, w in found.items():
        safe = not w["dirty"] and (w["merged"] or (w["has_up"] and not w["unpushed"]))
        idle = (age_days(w["last"]) or 999) > 14
        if w["dirty"]:
            tag, note = "uncommitted", "%d uncommitted change(s). Commit or discard them before removing." % w["dirty"]
        elif w["merged"]:
            tag, note = "merged", "Merged into the main branch. Removing deletes the folder; the branch stays in the repo."
        elif w["has_up"] and not w["unpushed"]:
            tag, note = "pushed", "Everything is pushed. Removing deletes the folder; the branch stays in the repo."
        elif w["unpushed"]:
            tag, note = "unpushed", "%d commit(s) not pushed. They stay on the local branch if you remove the folder." % w["unpushed"]
        elif w["branch"] == "detached":
            tag, note = "detached", "Not on a branch. Commits made here that aren't on any branch could be lost if you remove it."
        else:
            tag, note = "local only", "The branch has no remote copy. It stays in the local repo if you remove the folder."
        if w["local"] and not w["dirty"]:
            shown = ", ".join(w["local"][:5]) + (" and %d more" % (len(w["local"]) - 5) if len(w["local"]) > 5 else "")
            note += " Warning: it holds files that are not in git and would be deleted for good: %s." % shown
            tag = "has local files"
        ids[wt] = it.add("worktrees", os.path.basename(wt), sz(wt), wt, None if w["dirty"] else "command",
                         (2 if w["local"] else 1) if (safe and idle) else None,
                         "worktrees-local" if w["local"] else "worktrees-done", note,
                         cmd=["git", "-C", w["repo"], "worktree", "remove", wt], last_used=w["last"], tag=tag,
                         sub="%s · %s" % (os.path.basename(w["repo"]), w["branch"]))
    return ids


def d_projects(it, artifacts, wt_ids, stale_days=30):
    cands = []
    for p in artifacts:
        if not in_user_projects(p):
            continue
        base = os.path.basename(p)
        parent = os.path.dirname(p)
        if base in CONDITIONAL_DIRS:
            marker, note = CONDITIONAL_DIRS[base]
            if marker and not os.path.exists(os.path.join(parent, marker)):
                continue
            if base == ".venv" and not os.path.exists(os.path.join(p, "pyvenv.cfg")):
                continue
        else:
            note = ARTIFACT_DIRS[base]
        if SIZES.get(p, 0) < 5 << 20:
            continue
        # A folder that is committed to git is source, not something a package manager can rebuild.
        if run(["git", "-C", parent, "ls-files", "--", base], timeout=20)[1].strip():
            continue
        restorable = True
        if base == "node_modules" and not os.path.exists(os.path.join(parent, "package.json")):
            restorable = False
            note = "No package.json next to it, so it can't be reinstalled automatically."
        cands.append((p, parent, note, restorable))
    activity = {}
    parents = sorted({c[1] for c in cands})
    with ThreadPoolExecutor(6) as ex:
        for parent, last in zip(parents, ex.map(project_activity, parents)):
            activity[parent] = last
    for p, parent, note, restorable in cands:
        last = activity.get(parent)
        stale = last is None or age_days(last) > stale_days
        inside = next((i for wt, i in wt_ids.items() if p.startswith(wt + "/")), None)
        extra = ""
        if os.path.basename(p) == "node_modules" and os.path.isdir(os.path.join(p, ".pnpm")):
            extra = " pnpm project: the size shown is what deleting it really frees (shared packages stay in the pnpm store)."
        it.add("projects", os.path.relpath(parent, HOME) + "/" + os.path.basename(p), SIZES[p], p, "delete",
               1 if (stale and restorable and not inside and SIZES[p] >= 20 << 20) else None, "stale-deps", note + extra,
               last_used=last, tag="idle" if stale else "active", inside=inside)


def app_info(app):
    try:
        with open(os.path.join(app, "Contents/Info.plist"), "rb") as f:
            pl = plistlib.load(f)
        return pl.get("CFBundleIdentifier") or "", pl.get("CFBundleName") or pl.get("CFBundleDisplayName") or ""
    except Exception:  # noqa: BLE001
        return "", ""


def spotlight_last_used(app):
    code, out, _ = run(["mdls", "-raw", "-name", "kMDItemLastUsedDate", app], timeout=10)
    m = re.match(r"(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)", out or "")
    if not m:
        return None
    import calendar
    return calendar.timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0))


def d_apps(it):
    apps = []
    for root in ("/Applications", os.path.join(HOME, "Applications"), "/Applications/Utilities"):
        if os.path.isdir(root):
            for n in os.listdir(root):
                if n.endswith(".app"):
                    apps.append(os.path.join(root, n))
    claimed = set()
    orb = os.path.isdir("/Applications/OrbStack.app")

    def inspect(app):
        bid, bname = app_info(app)
        if bid.startswith("com.apple."):
            return None
        name = os.path.basename(app)[:-4]
        parts = [{"label": "App", "path": app, "size": sz(app)}]
        cands = []
        for nm in {name, bname, bid} - {""}:
            cands += [os.path.join(SUPPORT, nm), os.path.join(CACHES, nm), os.path.join(LIB, "Logs", nm)]
        if bid:
            cands += [os.path.join(LIB, "Containers", bid), os.path.join(LIB, "HTTPStorages", bid),
                      os.path.join(LIB, "WebKit", bid), os.path.join(LIB, "Saved Application State", bid + ".savedState")]
            gc = os.path.join(LIB, "Group Containers")
            # Only a group container named for this exact app. A vendor prefix alone (com.microsoft, com.google)
            # would catch containers shared with that vendor's other apps.
            if os.path.isdir(gc):
                cands += [os.path.join(gc, g) for g in os.listdir(gc) if g.lower().endswith("." + bid.lower())]
        last = spotlight_last_used(app) or 0
        seen = set()
        for c in cands:
            if c in seen or not os.path.isdir(c):
                continue
            seen.add(c)
            s = sz(c)
            last = max(last, newest_mtime(c, 400) or 0)
            if s > 1 << 20:
                parts.append({"label": c.replace(LIB + "/", "Library/"), "path": c, "size": s})
        return app, name, bid, parts, last or None, seen

    with ThreadPoolExecutor(8) as ex:
        results = [r for r in ex.map(inspect, apps) if r]
    for app, name, bid, parts, last, seen in results:
        claimed |= seen
        total = sum(p["size"] for p in parts)
        if total < 100 << 20:
            continue
        live = app_running(name)
        unused = not live and (age_days(last) or 0) > 180
        tier, note = None, "App %s + data %s." % (human(parts[0]["size"]), human(total - parts[0]["size"]))
        docker_cli = os.path.realpath(which("docker") or "")
        if live:
            note += " It is open right now."
        elif name == "Docker" and orb and not docker_cli.startswith(app):
            tier, note = 1, note + " You use OrbStack, which replaces Docker Desktop, and your docker command comes from OrbStack."
        elif unused and total >= 300 << 20:
            tier, note = 2, note + " No sign of use for 6+ months (based on when the app and its data last changed)."
        it.add("apps", name, total, app, "trash_parts", tier, "unused-apps", note + " Removing moves the app and its data to the Trash.",
               parts=parts, last_used=last, tag="in use" if live else "idle" if unused else None)
    installed = {r[2] for r in results if r[2]} | {app_info(a)[0] for a in apps}
    cont = os.path.join(LIB, "Containers")
    if os.path.isdir(cont):
        for n in os.listdir(cont):
            p = os.path.join(cont, n)
            if p in claimed or n.startswith("com.apple.") or n in installed or "." not in n:
                continue
            if any(n.startswith(b) for b in installed if b):
                continue
            s = sz(p)
            if s > 50 << 20:
                it.add("apps", "Leftover: " + n, s, p, "trash", 2, "app-leftovers",
                       "No installed app matches this container. Goes to the Trash.", last_used=newest_mtime(p, 100))
    for root in (SUPPORT, os.path.join(LIB, "Group Containers")):
        if not os.path.isdir(root):
            continue
        for n in os.listdir(root):
            p = os.path.join(root, n)
            if p in claimed or n in ("Clearwave", "MobileSync"):
                continue
            s = sz(p)
            if s > 300 << 20:
                it.add("apps", "Data: " + n, s, p, None, None, None,
                       "App data that isn't matched to an installed app. Open it in Finder to check what it is.",
                       last_used=newest_mtime(p, 100), tag="view only")
    photos = os.path.join(HOME, "Pictures")
    if os.path.isdir(photos):
        for n in os.listdir(photos):
            if n.endswith(".photoslibrary"):
                p = os.path.join(photos, n)
                it.add("apps", "Photos library", sz(p), p, None, None, None,
                       "To shrink it, turn on Photos > Settings > iCloud > Optimize Mac Storage.", tag="view only")


VIDEO = {".mkv", ".mp4", ".mov", ".avi", ".m4v", ".webm"}
DUMPS = {".sql", ".dump", ".bak", ".sqlite", ".db"}
ARCHIVES = {".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".xz", ".bz2"}
INSTALLERS = {".dmg", ".pkg", ".iso"}


def find_big_files():
    """Runs alongside the main walk: every file over 20 MB outside Library and dependency folders."""
    cmd = ["find", HOME, "-xdev", "(", "-name", "Library", "-o", "-name", "node_modules", "-o", "-name", ".git",
           "-o", "-name", ".Trash", "-o", "-name", "*.photoslibrary", "-o", "-name", "*.app", "-o", "-name", ".nvm",
           "-o", "-name", ".orbstack", "-o", "-name", "vendor", ")", "-prune", "-o", "-type", "f", "-size", "+40960", "-print0"]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=900)
        return [x.decode("utf-8", "replace") for x in p.stdout.split(b"\0") if x]
    except Exception:  # noqa: BLE001
        return []


def d_files(it, paths):
    downloads = os.path.join(HOME, "Downloads")
    for p in paths:
        try:
            st = os.lstat(p)
        except OSError:
            continue
        f = os.path.basename(p)
        ext = os.path.splitext(f)[1].lower()
        if f.endswith(".sql.gz"):
            ext = ".sql"
        size = st.st_blocks * 512
        installer = ext in INSTALLERS
        if size < (20 << 20 if installer and p.startswith(downloads) else 300 << 20):
            continue
        if not in_user_projects(p) and not p.startswith(os.path.join(HOME, "Movies")):
            continue
        last = max(st.st_atime, st.st_mtime)
        age = age_days(last)
        if ext in VIDEO:
            kind, tier, bundle = "Video", 2, "videos"
        elif ext in DUMPS:
            kind, tier, bundle = "Database dump", (1 if age > 60 else None), "old-dumps"
        elif installer:
            kind, tier, bundle = "Installer", (1 if age > 14 else None), "old-installers"
        elif ext in ARCHIVES:
            kind, tier, bundle = "Archive", (2 if age > 90 else None), "old-archives"
        else:
            kind, tier, bundle = "File", None, None
        it.add("files", f, size, p, "trash", tier, bundle, kind + ". Goes to the Trash, so you can still restore it.",
               last_used=last, tag=kind.lower())


def human(b):
    b = float(b)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if b < 1000 or u == "TB":
            return ("%.1f %s" if u in ("GB", "TB") else "%.0f %s") % (b, u)
        b /= 1000


# ---------------------------------------------------------------- scan

def do_scan():
    global ROOTS
    t0 = NOW()
    it = Items()
    try:
        with lock:
            S.update(scanning=True, error=None, pct=0.0, bytes=0, path="", phase="Walking the disk",
                     chips={g[0]: {"status": "pending", "size": 0} for g in GROUPS}, fda=has_full_disk_access())
        expected = None
        try:
            expected = json.load(open(os.path.join(DATA_DIR, "meta.json"))).get("walked")
        except (OSError, ValueError):
            expected = disk_info()["used"] * 0.8
        store = pnpm_store()
        stop_events()
        event_id = current_event_id()       # changes made while scanning are picked up afterwards
        with ThreadPoolExecutor(2) as side:
            big = side.submit(find_big_files)
            roots, sizes, git_dirs, artifacts = walk_disk(store, expected)
            # The temp area is where tools leave cloned copies; measure it without double counting.
            tr = os.path.dirname(TEMP) if TEMP else None
            fixed = real_sizes(tr, KEEP_DEPTH) if tr and tr in sizes else None
            if fixed and fixed.get(tr, 0) < sizes[tr]:
                for k in list(sizes):
                    if k == tr or k.startswith(tr + "/"):
                        sizes[k] = min(sizes[k], fixed[k]) if k in fixed else sizes[k]
            with lock:
                LIVE["gen"] += 1
                SIZES.clear()
                SIZES.update(sizes)
                ROOTS = roots
                build_children()
                DIRTY.clear()
                RETRY.clear()
            set_scan(phase="Looking at what was found", pct=0.9)
            wt_ids = {}

            def group_size(g):
                return sum(i["size"] for i in it.d.values() if i["group"] == g and not i.get("inside"))

            def stage(group, fn, *a):
                chip(group, "running")
                try:
                    r = fn(it, *a)
                except Exception as e:  # noqa: BLE001
                    sys.stderr.write("detector %s failed: %r\n" % (group, e))
                    r = None
                chip(group, "done", group_size(group))
                with lock:
                    S["pct"] = min(0.99, S["pct"] + 0.01)
                return r

            with ThreadPoolExecutor(5) as ex:
                futs = [ex.submit(stage, "system", d_system), ex.submit(stage, "packages", d_packages, store),
                        ex.submit(stage, "editors", d_editors), ex.submit(stage, "ai", lambda i: (d_ai(i), d_agents(i))),
                        ex.submit(stage, "databases", d_databases), ex.submit(stage, "containers", d_containers),
                        ex.submit(stage, "apps", d_apps)]
                wt_ids = stage("worktrees", d_worktrees, git_dirs) or {}
                stage("projects", d_projects, artifacts, wt_ids)
                stage("files", d_files, big.result())
                for f in futs:
                    f.result()
        # Big cache-type findings: never claim more than deleting them frees.
        set_scan(phase="Checking sizes", pct=0.99)
        for i in it.d.values():
            if (i.get("action") == "delete" and i.get("path") and i["size"] >= 1 << 30 and not i.get("parts")
                    and i["group"] in ("system", "packages", "editors", "ai") and os.path.isdir(i["path"])
                    and not os.path.islink(i["path"])):
                r = real_sizes(i["path"], 0, 400000)
                if r and r.get(i["path"], i["size"]) < i["size"] * 0.95:
                    i["size"] = r[i["path"]]
        walked = sum(SIZES.get(r, 0) for r in roots)
        os.makedirs(DATA_DIR, exist_ok=True)
        json.dump({"walked": walked}, open(os.path.join(DATA_DIR, "meta.json"), "w"))
        with lock:
            S["items"] = it.d
            S["rev"] += 1
            S["scanned_at"] = NOW()
            S["disk"] = disk_info()
            S["scan_secs"] = round(NOW() - t0, 1)
        LIVE["event_id"] = event_id
        save_scan()
        start_events(event_id)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        with lock:
            S["error"] = repr(e)
        start_events(LIVE["event_id"])      # keep following the sizes from the last good scan
    finally:
        with lock:
            S.update(scanning=False, phase="", pct=1.0)


CACHE = os.path.join(DATA_DIR, "last-scan.json.gz")
CACHE_MAX_AGE = 24 * 3600


def save_scan():
    """Keep the last scan so reopening the app shows it instead of scanning again."""
    try:
        import gzip
        os.makedirs(DATA_DIR, exist_ok=True)
        with lock:
            data = {"version": os.environ.get("CLEARWAVE_VERSION", ""), "fda": S["fda"], "scanned_at": S["scanned_at"],
                    "scan_secs": S["scan_secs"], "items": S["items"], "sizes": SIZES, "roots": ROOTS,
                    "event_id": LIVE["event_id"]}
            blob = json.dumps(data).encode()
        tmp = CACHE + ".tmp"
        with gzip.open(tmp, "wb", compresslevel=3) as f:
            f.write(blob)
        os.replace(tmp, CACHE)
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("could not save scan: %r\n" % e)


def load_scan():
    """Load the saved scan if it is recent and was made by this version with the same disk access."""
    global ROOTS
    try:
        import gzip
        with gzip.open(CACHE, "rb") as f:
            data = json.loads(f.read().decode())
        if (data["version"] != os.environ.get("CLEARWAVE_VERSION", "") or data["fda"] != S["fda"]
                or NOW() - data["scanned_at"] > CACHE_MAX_AGE):
            return False
        LIVE["event_id"] = data["event_id"]
        SIZES.clear()
        SIZES.update(data["sizes"])
        ROOTS = data["roots"]
        build_children()
        with lock:
            S["items"] = data["items"]
            S["scanned_at"] = data["scanned_at"]
            S["scan_secs"] = data["scan_secs"]
            S["rev"] += 1
        start_events(LIVE["event_id"])      # catches up on what changed while the app was closed
        return True
    except Exception:  # noqa: BLE001  (no saved scan, or one from an older format)
        return False


def start_scan():
    with lock:
        if S["scanning"] or S["cleaning"]:
            return False
        S["scanning"] = True
    threading.Thread(target=do_scan, daemon=True).start()
    return True


# ---------------------------------------------------------------- live sizes
# After a scan, macOS file events say which folders changed. While Explore is open, only the changed
# folders inside the one being viewed are measured again, so sizes stay right without a new scan.

DIRTY = set()        # scanned folders whose size may be out of date
VIEW = {"path": None, "at": 0}
LIVE = {"gen": 0, "event_id": None, "stream": None, "busy": None}
RETRY = {}           # folder -> (seconds the last measurement took, earliest time to measure it again)
_cs = None


def _coreservices():
    global _cs
    if _cs is None:
        c = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
        vp = ctypes.c_void_p
        c.dispatch_queue_create.restype, c.dispatch_queue_create.argtypes = vp, [ctypes.c_char_p, vp]
        c.CFStringCreateWithCString.restype = vp
        c.CFStringCreateWithCString.argtypes = [vp, ctypes.c_char_p, ctypes.c_uint32]
        c.CFArrayCreate.restype, c.CFArrayCreate.argtypes = vp, [vp, ctypes.POINTER(vp), ctypes.c_long, vp]
        c.CFRelease.argtypes = [vp]
        c.FSEventsGetCurrentEventId.restype = ctypes.c_uint64
        c.FSEventStreamCreate.restype = vp
        c.FSEventStreamCreate.argtypes = [vp, _EVENT_CB, vp, vp, ctypes.c_uint64, ctypes.c_double, ctypes.c_uint32]
        c.FSEventStreamSetDispatchQueue.argtypes = [vp, vp]
        c.FSEventStreamStart.restype, c.FSEventStreamStart.argtypes = ctypes.c_ubyte, [vp]
        for f in (c.FSEventStreamStop, c.FSEventStreamInvalidate, c.FSEventStreamRelease):
            f.argtypes = [vp]
        c.queue = c.dispatch_queue_create(b"disk.events", None)
        _cs = c
    return _cs


_EVENT_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_char_p),
                             ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint64))


def kept_folder(path):
    """The deepest scanned folder that is `path` or contains it."""
    while len(path) > 1:
        if path in SIZES:
            return path
        path = os.path.dirname(path)
    return None


@_EVENT_CB
def _on_events(_stream, _info, n, paths, flags, _ids):
    try:
        with lock:
            for i in range(n):
                p = os.fsdecode(paths[i]).rstrip("/")
                k = kept_folder(p)
                if k:
                    DIRTY.add(k)
                if flags[i] & 1:      # events were dropped: anything below may have changed
                    DIRTY.update(x for x in SIZES if x.startswith(p + "/"))
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("file events: %r\n" % e)


def current_event_id():
    try:
        return _coreservices().FSEventsGetCurrentEventId()
    except Exception:  # noqa: BLE001
        return None


def stop_events():
    stream, LIVE["stream"] = LIVE["stream"], None
    if stream:
        c = _coreservices()
        c.FSEventStreamStop(stream)
        c.FSEventStreamInvalidate(stream)
        c.FSEventStreamRelease(stream)


def start_events(since):
    """Follow changes in the scanned folders, including those made since the event id `since`."""
    stop_events()
    if since is None or not ROOTS:
        return
    try:
        c = _coreservices()
        strs = [c.CFStringCreateWithCString(None, os.fsencode(r), 0x08000100) for r in ROOTS]
        arr = c.CFArrayCreate(None, (ctypes.c_void_p * len(strs))(*strs), len(strs),
                              ctypes.addressof(ctypes.c_byte.in_dll(c, "kCFTypeArrayCallBacks")))
        stream = c.FSEventStreamCreate(None, _on_events, None, arr, since, 1.0, 2)
        for ref in strs + [arr]:
            c.CFRelease(ref)
        c.FSEventStreamSetDispatchQueue(stream, c.queue)
        LIVE["stream"] = stream
        if not c.FSEventStreamStart(stream):
            stop_events()
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("file events unavailable: %r\n" % e)


def measure(path):
    """Size of a folder, counted the way the scan counts it."""
    tr = os.path.dirname(TEMP) if TEMP else None
    if tr and path.startswith(tr + "/"):
        r = real_sizes(path, 0, 400000)
        if r and path in r:
            return r[path]
    total, seen, todo = 0, set(), [path]
    try:
        dev = os.lstat(path).st_dev
    except OSError:
        return 0
    while todo:
        d = todo.pop()
        # Files pnpm hard-links into node_modules are counted in its store, not here.
        shared = "/node_modules/" in d + "/"
        try:
            with os.scandir(d) as entries:
                for e in entries:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if st.st_dev == dev:
                            todo.append(e.path)
                    elif st.st_nlink > 1:
                        if not shared and st.st_ino not in seen:
                            seen.add(st.st_ino)
                            total += st.st_blocks * 512
                    else:
                        total += st.st_blocks * 512
        except OSError:
            continue
    return total


def mark_parent(path):
    """Call with the lock held."""
    k = kept_folder(os.path.dirname(path))
    if k:
        DIRTY.add(k)


def refresh_folder(path):
    """Bring one scanned folder up to date. Subfolders the scan kept have their own events, so their
    known sizes are reused; everything else in the folder is measured."""
    gen = LIVE["gen"]
    if not os.path.isdir(path) or os.path.islink(path):
        if os.path.lexists(os.path.dirname(path)) or path not in ROOTS:
            with lock:
                if gen != LIVE["gen"]:
                    return
                for k in [k for k in SIZES if k == path or k.startswith(path + "/")]:
                    del SIZES[k]
                    CHILDREN.pop(k, None)
                    RETRY.pop(k, None)
                    DIRTY.discard(k)
                kids = CHILDREN.get(os.path.dirname(path))
                if kids and path in kids:
                    kids.remove(path)
                mark_parent(path)
        return
    own, seen, known, new = 0, set(), [], {}
    shared = "/node_modules/" in path + "/"
    try:
        dev = os.lstat(path).st_dev
        with os.scandir(path) as entries:
            for e in entries:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if e.is_dir(follow_symlinks=False):
                    if st.st_dev != dev:
                        continue
                    if e.path in SIZES:
                        known.append(e.path)
                    else:
                        new[e.path] = measure(e.path)
                elif st.st_nlink < 2 or (not shared and st.st_ino not in seen):
                    seen.add(st.st_ino)
                    own += st.st_blocks * 512
    except OSError:
        return      # not readable: keep what the scan found
    root = next((r for r in ROOTS if path == r or path.startswith(r + "/")), path)
    with lock:
        if gen != LIVE["gen"] or path not in SIZES:
            return
        kids = CHILDREN.get(path)
        # List new subfolders one by one where the others already are.
        if (path.count("/") - root.count("/") < KEEP_DEPTH and not shared) or (
                kids is not None and (not kids or any(os.path.basename(k) not in KEEP_NAMES for k in kids))):
            kids = CHILDREN.setdefault(path, [])
            for k, v in new.items():
                SIZES[k] = v
                if k not in kids:
                    kids.append(k)
        for k in list(kids or []):
            if k not in new and k not in known:
                DIRTY.add(k)            # gone since the scan: removed on its own turn
        total = own + sum(new.values()) + sum(SIZES.get(k, 0) for k in known)
        delta = total - SIZES[path]
        SIZES[path] = total
        p = path
        while delta and p != root:
            p = os.path.dirname(p)
            if p not in SIZES:
                mark_parent(p)          # folders in between were not kept, so measure from above
                break
            SIZES[p] = max(0, SIZES[p] + delta)


def due_folders():
    """Changed folders inside the one on screen, quickest to measure first. Call with the lock held."""
    path, now = VIEW["path"], NOW()
    if not path or now - VIEW["at"] > 10 or S["scanning"]:
        return []
    due = [k for k in DIRTY if (path == "/" or k == path or k.startswith(path + "/")) and RETRY.get(k, (0, 0))[1] <= now]
    return sorted(due, key=lambda k: (RETRY.get(k, (0, 0))[0], -k.count("/")))


def live_loop():
    while True:
        with lock:
            due = due_folders()
            path = LIVE["busy"] = due[0] if due else None
            if path:
                DIRTY.discard(path)
        if not path:
            time.sleep(0.5)
            continue
        t0 = NOW()
        try:
            refresh_folder(path)
        except Exception as e:  # noqa: BLE001
            sys.stderr.write("could not refresh %s: %r\n" % (path, e))
        # A folder that changes all the time must not keep the disk busy: rest in proportion to its cost.
        took = NOW() - t0
        with lock:
            RETRY[path] = (took, NOW() + min(20 * took, 120))


# ---------------------------------------------------------------- explore

def explore(path):
    # A folder deleted since the scan: show the closest one that still exists.
    while path != "/" and path not in ROOTS and not os.path.isdir(path):
        path = os.path.dirname(path) or "/"
    with lock:
        VIEW.update(path=path, at=NOW())
    out = explore_folder(path)
    with lock:
        out["updating"] = bool(LIVE["busy"] or due_folders())
    return out


def explore_folder(path):
    if path == "/":
        d = disk_info()
        known = 0
        out = []
        labels = {HOME: "Home", "/Applications": "Applications", "/opt/homebrew": "Homebrew", "/usr/local": "/usr/local"}
        for r in ROOTS:
            s = SIZES.get(r, 0)
            if not s:
                continue
            known += s
            out.append({"name": labels.get(r, "Temporary files" if TEMP and TEMP.startswith(r) else r), "path": r,
                        "size": s, "kind": "dir"})
        out.append({"name": "macOS and system data", "path": None, "size": max(d["used"] - known, 0), "kind": "system"})
        out.append({"name": "Free", "path": None, "size": d["free"], "kind": "free"})
        return {"path": "/", "name": "Macintosh HD", "size": d["total"], "children": out}
    if not any(path == r or path.startswith(r + "/") for r in ROOTS):
        return {"error": "outside scanned folders"}
    kids = CHILDREN.get(path)
    if kids is None:
        code, out, _ = run(["du", "-k", "-d", "1", path], timeout=300)
        kids = []
        for line in out.splitlines():
            try:
                kb, p = line.split("\t", 1)
            except ValueError:
                continue
            with lock:
                SIZES.setdefault(p, int(kb) * 1024)
            if p != path:
                kids.append(p)
        with lock:
            CHILDREN[path] = kids
    total = SIZES.get(path, 0)
    children = [{"name": os.path.basename(k), "path": k, "size": SIZES.get(k, 0), "kind": "dir"} for k in list(kids)]
    children = [c for c in children if c["size"] > 0]
    files = total - sum(c["size"] for c in children)
    if files > total * 0.005:
        children.append({"name": "Files in this folder", "path": path, "size": files, "kind": "files"})
    children.sort(key=lambda c: -c["size"])
    name = "Home" if path == HOME else os.path.basename(path)
    return {"path": path, "name": name, "size": total, "children": children}


def contents(item):
    """The largest files and folders directly inside an item, so the user can see what is really there."""
    path = item.get("path")
    if not path or not os.path.isdir(path) or os.path.islink(path):
        return []
    sizes = {}
    code, out, _ = run(["du", "-k", "-d", "1", path], timeout=120)
    for line in out.splitlines():
        try:
            kb, p = line.split("\t", 1)
            sizes[p] = int(kb) * 1024
        except ValueError:
            pass
    rows = []
    try:
        for e in os.scandir(path):
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            is_dir = e.is_dir(follow_symlinks=False)
            rows.append({"name": e.name, "path": e.path, "dir": is_dir, "modified": st.st_mtime,
                         "size": sizes.get(e.path, 0) if is_dir else st.st_blocks * 512})
    except OSError:
        return []
    rows.sort(key=lambda r: -r["size"])
    return {"total": len(rows), "rows": rows[:40]}


# ---------------------------------------------------------------- cleaning

PROTECTED = {HOME, LIB, CACHES, SUPPORT, "/Applications", "/opt/homebrew"} | {
    os.path.join(HOME, d) for d in ("Sites", "Documents", "Desktop", "Downloads", "Pictures", "Movies", "Music")}


def safe_path(p):
    if not p or not os.path.lexists(p):
        return False
    real = os.path.realpath(p)
    if real in PROTECTED:
        return False
    ok_roots = [HOME + "/", "/Applications/"] + ([os.path.dirname(TEMP) + "/"] if TEMP else [])
    return any(real.startswith(r) for r in ok_roots)


def remove_tree(p):
    def onerror(func, path, _exc):
        try:
            os.chmod(os.path.dirname(path), 0o700)
            os.chmod(path, 0o700)
            func(path)
        except OSError:
            pass
    if os.path.islink(p) or os.path.isfile(p):
        os.remove(p)
    elif sys.version_info >= (3, 12):   # onerror was replaced by onexc
        shutil.rmtree(p, onexc=onerror)
    else:
        shutil.rmtree(p, onerror=onerror)


def trash(p):
    dest_dir = os.path.join(HOME, ".Trash")
    base = os.path.basename(p.rstrip("/"))
    dest = os.path.join(dest_dir, base)
    n = 1
    while os.path.lexists(dest):
        stem, ext = os.path.splitext(base)
        dest = os.path.join(dest_dir, "%s %d%s" % (stem, n, ext))
        n += 1
    shutil.move(p, dest)


def clean_one(item):
    a = item["action"]
    if a == "command":
        code, out, err = run(item["cmd"], timeout=1800)
        return code == 0, "Done" if code == 0 else (err or out).strip()[-300:]
    # The scan may be minutes old: never remove something a process has started from since.
    _running["at"] = 0
    if a in ("delete", "delete_parts", "trash_parts") and item.get("path") and in_use(item["path"]) and not item.get("parts"):
        return False, "Skipped: a running process is using it"
    if a in ("delete_parts", "trash_parts"):
        failed = 0
        for part in item.get("parts") or []:
            if not safe_path(part["path"]) or in_use(part["path"]):
                failed += in_use(part["path"])
                continue
            try:
                (trash if a == "trash_parts" else remove_tree)(part["path"])
            except Exception:  # noqa: BLE001
                failed += 1
        return failed == 0, "Done" if not failed else "%d part(s) could not be removed" % failed
    if a == "delete_old":
        cutoff = NOW() - item.get("days", 30) * DAY
        n = 0
        for root, _d, files in os.walk(item["path"]):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    if os.lstat(fp).st_mtime < cutoff:
                        os.remove(fp)
                        n += 1
                except OSError:
                    pass
        return True, "Removed %d files" % n
    if a == "empty_trash":
        t = os.path.join(HOME, ".Trash")
        for n in os.listdir(t):
            try:
                remove_tree(os.path.join(t, n))
            except Exception:  # noqa: BLE001
                pass
        return True, "Emptied"
    if not safe_path(item["path"]):
        return False, "Skipped: protected or missing path"
    if a == "delete":
        remove_tree(item["path"])
        gone = not os.path.lexists(item["path"])
        return gone, "Deleted" if gone else "Partly deleted (some files were locked)"
    if a == "trash":
        trash(item["path"])
        return True, "Moved to Trash"
    return False, "Nothing to do"


def do_clean(ids):
    with lock:
        items = [S["items"][i] for i in ids if i in S["items"] and S["items"][i].get("action")]
        S["clean"] = {"log": [], "total": len(items), "freed": 0, "done": False, "current": ""}
    before = disk_info()["free"]
    names = []
    for item in items:
        with lock:
            S["clean"]["current"] = item["name"]
        try:
            ok, msg = clean_one(item)
        except Exception as e:  # noqa: BLE001
            ok, msg = False, str(e)[:300]
        free = disk_info()["free"]
        with lock:
            S["clean"]["log"].append({"id": item["id"], "name": item["name"], "ok": ok, "msg": msg, "size": item["size"]})
            S["clean"]["freed"] = max(free - before, 0)
            if ok:
                S["items"].pop(item["id"], None)
                for other in list(S["items"].values()):
                    if other.get("inside") == item["id"]:
                        S["items"].pop(other["id"], None)
                names.append(item["name"])
    after = disk_info()
    freed = max(after["free"] - before, 0)
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        hp = os.path.join(DATA_DIR, "history.json")
        hist = json.load(open(hp)) if os.path.exists(hp) else []
        hist.append({"at": NOW(), "freed": freed, "items": names})
        json.dump(hist[-200:], open(hp, "w"))
    except Exception:  # noqa: BLE001
        pass
    with lock:
        S["disk"] = after
        S["clean"]["freed"] = freed
        S["clean"]["done"] = True
        S["cleaning"] = False
        S["rev"] += 1
    save_scan()


def history():
    try:
        return json.load(open(os.path.join(DATA_DIR, "history.json")))
    except (OSError, ValueError):
        return []


# ---------------------------------------------------------------- http

MIME = {".html": "text/html; charset=utf-8", ".svg": "image/svg+xml", ".js": "text/javascript", ".css": "text/css"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _host_ok(self):
        return (self.headers.get("Host") or "").split(":")[0] in ("127.0.0.1", "localhost")

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def _authed(self):
        return self._host_ok() and self.headers.get("X-Token") == TOKEN

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            # Only the Clearwave app window knows the launch key, so a browser can't open the interface.
            if self.headers.get("X-Clearwave-Key") != APP_KEY:
                return self._send(403, b"Clearwave is a Mac app. Open Clearwave from your Applications folder.", "text/plain")
            html = open(os.path.join(WEB, "index.html"), encoding="utf-8").read()
            return self._send(200, html.replace("__TOKEN__", TOKEN).encode(), MIME[".html"])
        if u.path == "/logo.svg":
            return self._send(200, open(os.path.join(WEB, "logo.svg"), "rb").read(), MIME[".svg"])
        if u.path == "/api/ping":
            return self._send(200, {"ok": True, "app": "clearwave"})
        if not self._authed():
            return self._send(403, {"error": "forbidden"})
        if u.path == "/api/state":
            have = int((q.get("rev") or ["-1"])[0])
            if not S["fda"] and not S["scanning"]:
                S["fda"] = has_full_disk_access()
            disk = disk_info()
            with lock:
                if not S["scanning"] and not S["cleaning"]:
                    S["disk"] = disk
                out = {k: S[k] for k in ("scanning", "cleaning", "phase", "path", "pct", "bytes", "chips", "rev",
                                         "scanned_at", "disk", "error", "clean", "fda", "scan_secs")}
                out["skip_setup"] = bool(prefs().get("skip_setup"))
                out["version"] = os.environ.get("CLEARWAVE_VERSION", "")
                if have != S["rev"]:
                    out["items"] = list(S["items"].values())
            if "items" in out:
                out["groups"] = [{"key": k, "title": t, "desc": d} for k, t, d in GROUPS]
                out["bundles"] = {k: {"title": v[0], "why": v[1], "mark": v[2]} for k, v in BUNDLES.items()}
                out["home"] = HOME
            return self._send(200, out)
        if u.path == "/api/explore":
            return self._send(200, explore((q.get("path") or ["/"])[0]))
        if u.path == "/api/contents":
            with lock:
                item = S["items"].get((q.get("id") or [""])[0])
            return self._send(200, contents(item) if item else {"total": 0, "rows": []})
        if u.path == "/api/history":
            return self._send(200, history())
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._authed():
            return self._send(403, {"error": "forbidden"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        except ValueError:
            body = {}
        if self.path == "/api/scan":
            if body.get("skip_setup"):
                save_pref("skip_setup", True)
            return self._send(200, {"started": start_scan()})
        if self.path == "/api/relaunch":
            app = os.path.dirname(os.path.dirname(HERE))
            if not app.endswith(".app"):
                return self._send(400, {"error": "not running from the app"})
            subprocess.Popen(["/bin/sh", "-c", 'sleep 1; open -n "$0"', app], start_new_session=True)
            self._send(200, {"ok": True})
            os.kill(os.getppid(), 15)
            return None
        if self.path == "/api/clean":
            ids = [i for i in body.get("ids") or [] if isinstance(i, str)]
            with lock:
                if S["scanning"] or S["cleaning"]:
                    return self._send(409, {"error": "busy"})
                S["cleaning"] = True
            threading.Thread(target=do_clean, args=(ids,), daemon=True).start()
            return self._send(200, {"started": True})
        if self.path == "/api/reveal":
            p = body.get("path")
            with lock:
                item = S["items"].get(body.get("id"))
            if item:
                inside = p and item.get("path") and os.path.dirname(os.path.realpath(p)) == os.path.realpath(item["path"])
                p = p if p and (inside or any(p == x["path"] for x in item.get("parts") or [])) else item.get("path")
            elif not (p and (p in SIZES or os.path.dirname(p) in SIZES)):
                p = None
            if p and os.path.lexists(p):
                subprocess.Popen(["open", "-R", p])
                return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})
        if self.path == "/api/open-folder":
            with lock:
                item = S["items"].get(body.get("id"))
            p = item and item.get("path")
            if p and os.path.isdir(p):
                subprocess.Popen(["open", p])
                return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})
        if self.path == "/api/open-privacy":
            subprocess.Popen(["open", "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"])
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})


def parent_watch():
    """Exit when the app that started us goes away."""
    parent = os.getppid()
    while True:
        time.sleep(2)
        if os.getppid() != parent:
            os._exit(0)


def main():
    if not APP_KEY:
        sys.exit("Clearwave is a Mac app: open Clearwave from your Applications folder.")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=parent_watch, daemon=True).start()
    threading.Thread(target=live_loop, daemon=True).start()
    print("CLEARWAVE %d" % server.server_address[1], flush=True)
    # Without Full Disk Access macOS would ask about folders one by one, so wait for the one-time setup.
    # A recent scan is shown as it was; "Scan again" refreshes it.
    if not load_scan() and (S["fda"] or prefs().get("skip_setup")):
        start_scan()
    server.serve_forever()


if __name__ == "__main__":
    main()
