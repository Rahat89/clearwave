#!/usr/bin/env python3
"""Clearwave: a developer-aware disk usage viewer and cleaner for macOS.

Runs a small local server (127.0.0.1 only) that scans the disk in the
background and serves a UI. Nothing is removed unless you select it in the UI
and confirm. Only items found by the scan can be cleaned: the API never
accepts arbitrary paths.
"""
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = os.path.expanduser("~")
HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("CLEARWAVE_PORT", "47821"))
TOKEN = secrets.token_hex(16)
DATA_VOLUME = "/System/Volumes/Data" if os.path.exists("/System/Volumes/Data") else "/"
DAY = 86400

# Folders searched for projects (node_modules, vendor, build output, worktrees).
PROJECT_ROOTS = [os.path.join(HOME, d) for d in (
    "Sites", "sandbox", "Study", "conductor", "Projects", "Code", "code",
    "dev", "Developer", "work", "src", "repos", "go/src")]

# Dependency / build folders that can always be rebuilt from the project.
ARTIFACT_DIRS = {
    "node_modules": "npm/pnpm/yarn dependencies. Run install again to restore.",
    ".next": "Next.js build output.",
    ".nuxt": "Nuxt build output.",
    ".turbo": "Turborepo cache.",
    ".parcel-cache": "Parcel cache.",
    ".angular": "Angular cache.",
    ".svelte-kit": "SvelteKit build output.",
    ".vite": "Vite cache.",
}
# Only counted when the marker file sits next to the folder.
CONDITIONAL_DIRS = {
    "vendor": ("composer.json", "Composer dependencies. Run composer install to restore."),
    "target": ("Cargo.toml", "Rust build output. Run cargo build to restore."),
    ".venv": ("pyproject.toml", "Python virtualenv."),
    "venv": ("requirements.txt", "Python virtualenv."),
}
SKIP_WALK = {".git", "uploads", ".Trash", "Library", ".cache"}

BIG_FILE_MB = 300
INSTALLER_MB = 20

state_lock = threading.Lock()
state = {
    "scanning": False, "phase": "", "progress": 0.0, "scanned_at": None,
    "items": {}, "categories": [], "overview": [], "disk": {},
    "cleaning": False, "clean_log": [], "error": None,
}
last_ping = time.time()


# ---------------------------------------------------------------- helpers

def run(cmd, timeout=600):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env=tool_env())
        return p.returncode, p.stdout, p.stderr
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


_env = None


def tool_env():
    """PATH that includes Homebrew, nvm and Go, since a .app starts with a bare PATH."""
    global _env
    if _env is None:
        env = dict(os.environ)
        extra = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/local/go/bin",
                 os.path.join(HOME, "go/bin"), os.path.join(HOME, ".local/bin"),
                 os.path.join(HOME, "Library/pnpm"),
                 os.path.join(HOME, ".orbstack/bin")]
        nvm_default = nvm_default_version()
        if nvm_default:
            extra.append(os.path.join(HOME, ".nvm/versions/node", nvm_default, "bin"))
        env["PATH"] = ":".join(extra + [env.get("PATH", "/usr/bin:/bin")])
        _env = env
    return _env


def which(name):
    return shutil.which(name, path=tool_env()["PATH"])


def du(path):
    """Size on disk in bytes (du -sk), 0 if unreadable."""
    try:
        p = subprocess.run(["du", "-sk", path], capture_output=True, text=True, timeout=900)
        first = p.stdout.strip().split("\t", 1)[0]
        return int(first) * 1024 if first.isdigit() else 0
    except Exception:  # noqa: BLE001
        return 0


def parse_docker_size(s):
    m = re.match(r"([\d.]+)\s*([kKMGT]?B)", s or "")
    if not m:
        return 0
    mult = {"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[m.group(2)]
    return int(float(m.group(1)) * mult)


def disk_info():
    u = shutil.disk_usage(DATA_VOLUME)
    return {"total": u.total, "used": u.used, "free": u.free}


def set_phase(phase, progress=None):
    with state_lock:
        state["phase"] = phase
        if progress is not None:
            state["progress"] = progress


def nvm_default_version():
    try:
        alias = open(os.path.join(HOME, ".nvm/alias/default")).read().strip()
    except OSError:
        return None
    versions = sorted(os.listdir(os.path.join(HOME, ".nvm/versions/node"))) if os.path.isdir(
        os.path.join(HOME, ".nvm/versions/node")) else []
    if alias.startswith("v") and alias in versions:
        return alias
    matches = [v for v in versions if v.lstrip("v").split(".")[0] == alias.lstrip("v").split(".")[0]]
    return matches[-1] if matches else None


def project_activity(project):
    """Newest of: last git commit, newest source file (artifact dirs skipped)."""
    newest = 0
    code, out, _ = run(["git", "-C", project, "log", "-1", "--format=%ct"], timeout=20)
    if code == 0 and out.strip().isdigit():
        newest = int(out.strip())
    count = 0
    skip = set(ARTIFACT_DIRS) | set(CONDITIONAL_DIRS) | SKIP_WALK | {"dist", "build"}
    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            try:
                m = os.lstat(os.path.join(root, f)).st_mtime
            except OSError:
                continue
            if m > newest:
                newest = m
            count += 1
        if count > 25000:
            break
    return newest or None


# ---------------------------------------------------------------- scanners
# Every item: id, cat, name, path, size, action ("delete" | "trash" | "command" | None),
# cmd, risk ("safe" | "rebuild" | "review" | "info"), note, last_used, stale, preselect

def scan_overview():
    entries = []
    for name in os.listdir(HOME):
        p = os.path.join(HOME, name)
        if os.path.islink(p) or name in (".Trash",):
            continue
        entries.append(p)
    # Library is huge, so split it one level so the overview is useful.
    lib = os.path.join(HOME, "Library")
    if lib in entries:
        entries.remove(lib)
    lib_children = [os.path.join(lib, n) for n in os.listdir(lib)] if os.path.isdir(lib) else []
    with ThreadPoolExecutor(8) as ex:
        sizes = dict(zip(entries, ex.map(du, entries)))
        lib_sizes = dict(zip(lib_children, ex.map(du, lib_children)))
    trash = du(os.path.join(HOME, ".Trash"))
    out = []
    small = 0
    for p, s in sizes.items():
        if s >= 1 << 30:
            out.append({"name": "~/" + os.path.basename(p), "path": p, "size": s})
        else:
            small += s
    for p, s in lib_sizes.items():
        if s >= 1 << 30:
            out.append({"name": "~/Library/" + os.path.basename(p), "path": p, "size": s})
        else:
            small += s
    if trash:
        out.append({"name": "Trash", "path": os.path.join(HOME, ".Trash"), "size": trash})
    out.append({"name": "Other home files", "path": HOME, "size": small})
    out.sort(key=lambda e: -e["size"])
    return out


def scan_caches(add):
    roots = [os.path.join(HOME, "Library/Caches"), os.path.join(HOME, ".cache")]
    paths = []
    for r in roots:
        if os.path.isdir(r):
            paths += [os.path.join(r, n) for n in os.listdir(r)]
    with ThreadPoolExecutor(8) as ex:
        sizes = list(ex.map(du, paths))
    for p, s in zip(paths, sizes):
        if s < 1 << 20:
            continue
        name = os.path.basename(p)
        add(cat="caches", name=name, path=p, size=s, action="delete", risk="safe",
            note="App or tool cache. It is rebuilt when needed.", preselect=s > 50 << 20)


def scan_tool_caches(add):
    npm = os.path.join(HOME, ".npm/_cacache")
    if os.path.isdir(npm):
        add(cat="tools", name="npm cache", path=npm, size=du(npm), action="delete", risk="safe",
            note="Downloaded npm packages. npm downloads them again when needed.", preselect=True)
    if which("pnpm"):
        code, out, _ = run(["pnpm", "store", "path"], timeout=30)
        store = out.strip()
        if code == 0 and os.path.isdir(store):
            add(cat="tools", name="pnpm store (prune unused)", path=store, size=du(store),
                action="command", cmd=["pnpm", "store", "prune"], risk="safe", size_is_max=True,
                note="Shared pnpm package store. Prune removes only packages no project uses, "
                     "so it frees less than the size shown.", preselect=True)
    if which("go"):
        code, out, _ = run(["go", "env", "GOMODCACHE"], timeout=30)
        mod = out.strip()
        if code == 0 and os.path.isdir(mod):
            add(cat="tools", name="Go module cache", path=mod, size=du(mod), action="command",
                cmd=["go", "clean", "-modcache"], risk="safe",
                note="Downloaded Go modules. Go downloads them again on the next build.")
    for name, rel, note in [
        ("Composer cache", ".composer/cache", "Downloaded Composer packages."),
        ("Yarn cache", ".yarn/berry/cache", "Downloaded Yarn packages."),
        ("Gradle caches", ".gradle/caches", "Gradle dependency cache."),
        ("Maven repository", ".m2/repository", "Maven dependency cache."),
        ("Cargo registry", ".cargo/registry", "Downloaded Rust crates."),
        ("Xcode DerivedData", "Library/Developer/Xcode/DerivedData", "Xcode build output."),
        ("Xcode archives", "Library/Developer/Xcode/Archives", "Old Xcode build archives."),
        ("iOS device support", "Library/Developer/Xcode/iOS DeviceSupport", "Debug symbols for old iOS versions."),
        ("WP-CLI cache", ".wp-cli/cache", "Downloaded WordPress core/plugin zips."),
    ]:
        p = os.path.join(HOME, rel)
        if os.path.isdir(p):
            s = du(p)
            if s > 1 << 20:
                add(cat="tools", name=name, path=p, size=s, action="delete", risk="safe", note=note)
    if which("brew"):
        code, out, _ = run(["brew", "--cache"], timeout=30)
        # brew cache already shows under Library/Caches; offer the full cleanup command too.
        add(cat="tools", name="Homebrew old versions", path=out.strip() or None, size=0,
            action="command", cmd=["brew", "cleanup", "-s", "--prune=all"], risk="safe",
            size_unknown=True, note="Removes old versions of Homebrew packages and their downloads.")

    nvm_dir = os.path.join(HOME, ".nvm/versions/node")
    if os.path.isdir(nvm_dir):
        default = nvm_default_version()
        for v in sorted(os.listdir(nvm_dir)):
            p = os.path.join(nvm_dir, v)
            is_default = v == default
            add(cat="tools", name="Node " + v + (" (default)" if is_default else ""), path=p,
                size=du(p), action=None if is_default else "delete",
                risk="info" if is_default else "review",
                note="Your default nvm Node version. Kept." if is_default else
                "Installed with nvm. Reinstall with `nvm install " + v + "` if a project needs it.")


def find_project_artifacts():
    found = []

    def walk(d, depth):
        if depth > 7:
            return
        try:
            entries = list(os.scandir(d))
        except OSError:
            return
        names = {e.name for e in entries}
        for e in entries:
            if not e.is_dir(follow_symlinks=False):
                continue
            n = e.name
            if n in ARTIFACT_DIRS:
                found.append((e.path, ARTIFACT_DIRS[n]))
                continue
            if n in CONDITIONAL_DIRS and CONDITIONAL_DIRS[n][0] in names:
                found.append((e.path, CONDITIONAL_DIRS[n][1]))
                continue
            if n in SKIP_WALK or n.endswith(".photoslibrary"):
                continue
            walk(e.path, depth + 1)

    for root in PROJECT_ROOTS:
        if os.path.isdir(root):
            walk(root, 0)
    return found


def scan_projects(add, stale_days):
    found = find_project_artifacts()
    total = max(len(found), 1)
    done = [0]

    def measure(entry):
        path, note = entry
        project = os.path.dirname(path)
        size = du(path)
        last = project_activity(project)
        done[0] += 1
        set_phase("Checking projects (%d/%d)" % (done[0], total))
        return path, note, project, size, last

    with ThreadPoolExecutor(6) as ex:
        results = list(ex.map(measure, found))
    now = time.time()
    for path, note, project, size, last in results:
        if size < 1 << 20:
            continue
        age = (now - last) / DAY if last else None
        stale = age is None or age > stale_days
        extra = ""
        if os.path.basename(path) == "node_modules" and os.path.isdir(os.path.join(path, ".pnpm")):
            extra = " pnpm project: files are shared with the pnpm store, so less space may be freed."
        add(cat="projects", name=os.path.relpath(project, HOME) + "/" + os.path.basename(path),
            path=path, size=size, action="delete", risk="rebuild", note=note + extra,
            last_used=last, stale=stale, preselect=stale, project=project)


def scan_worktrees(add):
    seen = set()
    for root in PROJECT_ROOTS:
        if not os.path.isdir(root):
            continue
        for dirpath, dirs, files in os.walk(root):
            depth = dirpath[len(root):].count(os.sep)
            dirs[:] = [d for d in dirs if d not in ARTIFACT_DIRS and d not in SKIP_WALK
                       and d not in ("vendor", "wp-content")]
            if depth > 4:
                dirs[:] = []
            if ".git" in files:
                gitfile = os.path.join(dirpath, ".git")
                try:
                    head = open(gitfile).read(300)
                except OSError:
                    continue
                if "/worktrees/" not in head or dirpath in seen:
                    continue
                seen.add(dirpath)
                m = re.search(r"gitdir:\s*(.+?)/\.git/worktrees/", head)
                main_repo = m.group(1) if m else dirpath
                dirs[:] = []
                _, branch, _ = run(["git", "-C", dirpath, "branch", "--show-current"], timeout=20)
                _, status, _ = run(["git", "-C", dirpath, "status", "--porcelain"], timeout=60)
                _, unpushed, _ = run(["git", "-C", dirpath, "log", "--oneline", "@{u}.."], timeout=20)
                code_up, _, _ = run(["git", "-C", dirpath, "rev-parse", "@{u}"], timeout=20)
                _, ct, _ = run(["git", "-C", dirpath, "log", "-1", "--format=%ct"], timeout=20)
                dirty = bool(status.strip())
                ahead = bool(unpushed.strip()) or code_up != 0
                problems = []
                if dirty:
                    problems.append("has uncommitted changes")
                if ahead:
                    problems.append("has commits not pushed" if code_up == 0 else "branch has no upstream")
                last = int(ct.strip()) if ct.strip().isdigit() else None
                add(cat="worktrees", name=os.path.relpath(dirpath, HOME) + "  [" + (branch.strip() or "detached") + "]",
                    path=dirpath, size=du(dirpath),
                    action=None if dirty else "command",
                    cmd=["git", "-C", main_repo, "worktree", "remove", dirpath],
                    risk="info" if dirty else "review", last_used=last,
                    note=("Can't remove: " + ", ".join(problems) + ".") if dirty else
                    ("Git worktree. Removing deletes the folder; the branch stays in the main repo."
                     + (" Warning: " + ", ".join(problems) + "." if problems else "")))


def scan_docker(add):
    if not which("docker"):
        return
    code, out, _ = run(["docker", "system", "df", "-v", "--format", "json"], timeout=120)
    if code != 0:
        return
    try:
        d = json.loads(out)
    except ValueError:
        return
    cache = sum(parse_docker_size(b.get("Size")) for b in d.get("BuildCache") or []
                if b.get("InUse") != "true")
    if cache:
        add(cat="docker", name="Build cache (unused)", path=None, size=cache, action="command",
            cmd=["docker", "builder", "prune", "-af"], risk="safe", preselect=True,
            note="Layers cached from docker build. Builds will be slower the first time.")
    dangling = [i for i in d.get("Images") or [] if i.get("Containers") == "0"]
    if dangling:
        size = sum(parse_docker_size(i.get("UniqueSize")) for i in dangling)
        names = ", ".join(sorted({(i.get("Repository") or "<none>") for i in dangling})[:8])
        add(cat="docker", name="Images not used by any container (%d)" % len(dangling), path=None,
            size=size, action="command", cmd=["docker", "image", "prune", "-af"], risk="rebuild",
            note="Will be pulled or built again when needed: " + names)
    stopped = [c for c in d.get("Containers") or [] if c.get("State") != "running"]
    if stopped:
        add(cat="docker", name="Stopped containers (%d)" % len(stopped), path=None,
            size=sum(parse_docker_size(c.get("Size")) for c in stopped), action="command",
            cmd=["docker", "container", "prune", "-f"], risk="review",
            note=", ".join(c.get("Names", "") for c in stopped[:8]))
    for v in d.get("Volumes") or []:
        if v.get("Links") != "0":
            continue
        labels = v.get("Labels") or ""
        anon = "com.docker.volume.anonymous" in labels
        proj = re.search(r"com.docker.compose.project=([^,]+)", labels)
        name = v.get("Name", "")
        note = "Unused volume" + (" from compose project " + proj.group(1) if proj else "")
        if re.search(r"db|mysql|mariadb|postgres|mongo|redis", name, re.I):
            note += ". Looks like database data: check before removing."
        add(cat="docker", name=(name[:12] + "… (anonymous)") if anon else name, path=None,
            size=parse_docker_size(v.get("Size")), action="command",
            cmd=["docker", "volume", "rm", name], risk="safe" if anon else "review",
            note=note + ".", preselect=False)


VIDEO = {".mkv", ".mp4", ".mov", ".avi", ".m4v", ".webm"}
DUMPS = {".sql", ".dump", ".bak", ".sqlite", ".db"}
ARCHIVES = {".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".xz", ".bz2"}
INSTALLERS = {".dmg", ".pkg", ".iso"}


def scan_big_files(add):
    skip_dirs = {"Library", ".Trash", "node_modules", ".git", ".nvm", ".npm", ".cache", "go",
                 ".orbstack", ".docker", "vendor"}
    downloads = os.path.join(HOME, "Downloads")
    for root, dirs, files in os.walk(HOME):
        dirs[:] = [d for d in dirs if d not in skip_dirs and not d.endswith(
            (".photoslibrary", ".app", ".fcpbundle", ".imovielibrary", ".logicx"))]
        for f in files:
            p = os.path.join(root, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            ext = os.path.splitext(f)[1].lower()
            if f.endswith(".sql.gz"):
                ext = ".sql"
            limit = INSTALLER_MB if ext in INSTALLERS and p.startswith(downloads) else BIG_FILE_MB
            if st.st_size < limit << 20:
                continue
            kind = ("Video" if ext in VIDEO else "Database dump" if ext in DUMPS
                    else "Installer" if ext in INSTALLERS else "Archive" if ext in ARCHIVES else "File")
            add(cat="files", name=f, path=p, size=st.st_blocks * 512, action="trash",
                risk="review", last_used=max(st.st_atime, st.st_mtime), kind=kind,
                note=kind + ". Moved to the Trash, so you can still restore it.")


KNOWN_APP_DATA = {
    "Claude": "Claude desktop app data. vm_bundles holds the VM image for Claude's sandbox.",
    "HUAQ24HBR6.dev.orbstack": "OrbStack's Docker disk. Shrink it from the Docker section.",
    "Google": "Chrome profiles and data.",
    "Slack": "Slack cache and downloads. Clear from Slack: Help > Troubleshooting > Clear cache.",
    "group.net.whatsapp.WhatsApp.shared": "WhatsApp media. Manage in WhatsApp: Settings > Storage.",
    "Photos": "Photos library.",
}


def scan_app_data(add):
    paths = []
    for rel in ("Library/Application Support", "Library/Group Containers", "Library/Containers"):
        r = os.path.join(HOME, rel)
        if os.path.isdir(r):
            paths += [os.path.join(r, n) for n in os.listdir(r)]
    with ThreadPoolExecutor(8) as ex:
        sizes = list(ex.map(du, paths))
    for p, s in zip(paths, sizes):
        if s < 500 << 20:
            continue
        name = os.path.basename(p)
        add(cat="apps", name=os.path.relpath(p, HOME), path=p, size=s, action=None, risk="info",
            note=KNOWN_APP_DATA.get(name, "App data. Clean it from inside the app, or uninstall the app."))
    photos = os.path.join(HOME, "Pictures")
    if os.path.isdir(photos):
        for n in os.listdir(photos):
            if n.endswith(".photoslibrary") or n == "Photos":
                p = os.path.join(photos, n)
                add(cat="apps", name="Pictures/" + n, path=p, size=du(p), action=None, risk="info",
                    note="Photos library. To save space: Photos > Settings > iCloud > Optimize Mac Storage.")


CATEGORIES = [
    ("caches", "App & system caches", "Rebuilt automatically when apps need them.", scan_caches),
    ("tools", "Developer tool caches", "Package caches, toolchains and old Node versions.", scan_tool_caches),
    ("projects", "Project dependencies & builds",
     "node_modules, vendor and build output. Projects not touched recently are pre-selected.", None),
    ("docker", "Docker (OrbStack)", "Build cache, unused images and volumes.", scan_docker),
    ("worktrees", "Git worktrees", "Extra checkouts. Worktrees with uncommitted changes can't be removed.", scan_worktrees),
    ("files", "Large files", "Videos, database dumps, archives and installers. They go to the Trash.", scan_big_files),
    ("apps", "App data (view only)", "Large app folders. Clean these from inside each app.", scan_app_data),
]


def do_scan(stale_days):
    items = {}
    lock = threading.Lock()
    counter = [0]

    def add(**kw):
        with lock:
            counter[0] += 1
            kw["id"] = "i%d" % counter[0]
            kw.setdefault("cmd", None)
            kw.setdefault("last_used", None)
            kw.setdefault("stale", False)
            kw.setdefault("preselect", False)
            items[kw["id"]] = kw

    try:
        with state_lock:
            state.update(scanning=True, error=None, progress=0.0)
        set_phase("Measuring disk", 0.02)
        with state_lock:
            state["disk"] = disk_info()
        steps = len(CATEGORIES) + 1
        for i, (key, title, _desc, fn) in enumerate(CATEGORIES):
            set_phase("Scanning " + title.lower(), (i + 0.5) / steps)
            if key == "projects":
                scan_projects(add, stale_days)
            else:
                fn(add)
        set_phase("Measuring home folders", (steps - 0.5) / steps)
        overview = scan_overview()
        with state_lock:
            state["items"] = items
            state["overview"] = overview
            state["disk"] = disk_info()
            state["scanned_at"] = time.time()
            state["stale_days"] = stale_days
    except Exception as e:  # noqa: BLE001
        with state_lock:
            state["error"] = repr(e)
    finally:
        with state_lock:
            state.update(scanning=False, phase="", progress=1.0)


def start_scan(stale_days=30):
    with state_lock:
        if state["scanning"] or state["cleaning"]:
            return False
        state["scanning"] = True
    threading.Thread(target=do_scan, args=(stale_days,), daemon=True).start()
    return True


# ---------------------------------------------------------------- cleaning

PROTECTED = {HOME, os.path.join(HOME, "Library"), os.path.join(HOME, "Sites"),
             os.path.join(HOME, "Documents"), os.path.join(HOME, "Desktop"),
             os.path.join(HOME, "Downloads"), os.path.join(HOME, "Pictures"),
             os.path.join(HOME, "Movies"), os.path.join(HOME, "Library/Caches")}


def safe_path(p):
    if not p:
        return False
    real = os.path.realpath(p)
    return real.startswith(HOME + os.sep) and real not in PROTECTED and os.path.lexists(p)


def remove_tree(p):
    def onerror(func, path, _exc):
        try:
            os.chmod(path, 0o700)
            os.chmod(os.path.dirname(path), 0o700)
            func(path)
        except OSError:
            pass
    if os.path.islink(p) or os.path.isfile(p):
        os.remove(p)
    else:
        shutil.rmtree(p, onerror=onerror)


def trash(p):
    dest_dir = os.path.join(HOME, ".Trash")
    base = os.path.basename(p)
    dest = os.path.join(dest_dir, base)
    n = 1
    while os.path.lexists(dest):
        stem, ext = os.path.splitext(base)
        dest = os.path.join(dest_dir, "%s %d%s" % (stem, n, ext))
        n += 1
    shutil.move(p, dest)


def do_clean(ids):
    log = []
    with state_lock:
        items = dict(state["items"])
        state["clean_log"] = log
    before = disk_info()["free"]
    for n, i in enumerate(ids):
        it = items.get(i)
        if not it or not it.get("action"):
            continue
        set_phase("Cleaning %d/%d: %s" % (n + 1, len(ids), it["name"]), n / max(len(ids), 1))
        entry = {"id": i, "name": it["name"], "ok": False, "msg": ""}
        try:
            if it["action"] == "command":
                code, out, err = run(it["cmd"], timeout=1800)
                entry["ok"] = code == 0
                entry["msg"] = (err or out).strip()[-400:] if code else "Done"
            elif not safe_path(it["path"]):
                entry["msg"] = "Skipped: path is outside your home folder or protected."
            elif it["action"] == "delete":
                remove_tree(it["path"])
                entry["ok"] = not os.path.lexists(it["path"])
                entry["msg"] = "Deleted" if entry["ok"] else "Partly deleted (some files were locked)"
            elif it["action"] == "trash":
                trash(it["path"])
                entry["ok"] = True
                entry["msg"] = "Moved to Trash"
        except Exception as e:  # noqa: BLE001
            entry["msg"] = str(e)[:400]
        if entry["ok"]:
            with state_lock:
                state["items"].pop(i, None)
        with state_lock:
            log.append(entry)
    after = disk_info()
    with state_lock:
        state["disk"] = after
        state["last_freed"] = after["free"] - before
        state["cleaning"] = False
        state["phase"] = ""
        state["progress"] = 1.0


# ---------------------------------------------------------------- http

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authed(self):
        return self._host_ok() and self.headers.get("X-Token") == TOKEN

    def do_GET(self):
        global last_ping
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        if self.path in ("/", "/index.html"):
            html = open(os.path.join(HERE, "index.html"), encoding="utf-8").read()
            return self._send(200, html.replace("__TOKEN__", TOKEN).encode(), "text/html; charset=utf-8")
        if self.path == "/logo.svg":
            return self._send(200, open(os.path.join(HERE, "logo.svg"), "rb").read(), "image/svg+xml")
        if self.path == "/api/ping":
            last_ping = time.time()
            return self._send(200, {"ok": True, "app": "clearwave"})
        if not self._authed():
            return self._send(403, {"error": "forbidden"})
        if self.path == "/api/state":
            last_ping = time.time()
            with state_lock:
                s = {k: state.get(k) for k in ("scanning", "cleaning", "phase", "progress",
                                               "scanned_at", "overview", "disk", "error",
                                               "clean_log", "last_freed", "stale_days")}
                s["items"] = list(state["items"].values())
            s["categories"] = [{"key": k, "title": t, "desc": d} for k, t, d, _ in CATEGORIES]
            s["home"] = HOME
            return self._send(200, s)
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._authed():
            return self._send(403, {"error": "forbidden"})
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            body = {}
        if self.path == "/api/scan":
            return self._send(200, {"started": start_scan(int(body.get("stale_days") or 30))})
        if self.path == "/api/clean":
            ids = [i for i in body.get("ids") or [] if isinstance(i, str)]
            with state_lock:
                if state["scanning"] or state["cleaning"]:
                    return self._send(409, {"error": "busy"})
                state["cleaning"] = True
            threading.Thread(target=do_clean, args=(ids,), daemon=True).start()
            return self._send(200, {"started": True})
        if self.path == "/api/reveal":
            with state_lock:
                it = state["items"].get(body.get("id"))
            if it and it.get("path") and os.path.lexists(it["path"]):
                subprocess.Popen(["open", "-R", it["path"]])
                return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})
        if self.path == "/api/quit":
            self._send(200, {"ok": True})
            threading.Thread(target=lambda: (time.sleep(0.3), os._exit(0)), daemon=True).start()
            return None
        return self._send(404, {"error": "not found"})


def watchdog():
    """Exit when the window has been closed for a while, so nothing lingers."""
    while True:
        time.sleep(60)
        with state_lock:
            busy = state["scanning"] or state["cleaning"]
        if not busy and time.time() - last_ping > 15 * 60:
            os._exit(0)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=watchdog, daemon=True).start()
    start_scan()
    print("Clearwave running at http://127.0.0.1:%d" % PORT, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
