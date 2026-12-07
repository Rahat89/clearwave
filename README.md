# Clearwave

A disk usage viewer and cleaner for macOS, made for developers. It scans your Mac, shows where the
space went, and recommends what is safe to remove: Docker data, `node_modules`, git worktrees, editor
and package caches, database logs, old tool versions, unused apps and large files.

Nothing is removed until you select it and confirm.

## Install

You need a Mac (macOS 12 or later) with the Xcode command line tools. If you don't have them:

```sh
xcode-select --install
```

Then clone and build:

```sh
git clone git@github.com:Rahat89/clearwave.git
cd clearwave
./build.sh
```

`build.sh` compiles the app and installs it to `~/Applications/Clearwave.app`. Open it from there or
from Spotlight. There is nothing else to install: no npm, no pip, no Homebrew packages.

## First run

Clearwave opens on a one-time setup screen asking for **Full Disk Access**. Without it, macOS asks
about folders one at a time and some folders read as empty.

1. Click **Open settings**.
2. Turn on **Clearwave** in the Full Disk Access list (press + and pick it from Applications if it
   isn't listed).
3. Click **Reopen now**.

You have to repeat this after every rebuild, because the app is signed locally and macOS treats each
build as a new app.

## Using it

A scan starts when the app opens and takes about two minutes. Then you get three ways to look at the result.

**Recommended** is the home screen. Findings are ranked in three tiers:

| Tier | Meaning |
|---|---|
| No downside | Rebuilt or re-downloaded automatically. Selected by default. |
| Worth it | Easy to get back, but needs a command or a re-download. |
| Your call | Your own files or data. Check each one. |

Click any row to open it. You see what it is, what cleaning it does, where it lives and when it was
last used. **Show in Finder**, **Open folder** and **See what's inside** let you look at the actual
files before deciding.

**Explore disk** is a block map of the whole disk. Click a block to select it, click again to go
inside. Green blocks contain something from Recommended.

**By tool** lists everything per category (Projects, Worktrees, Containers & VMs, Editors & IDEs,
Package caches, Databases, AI tools, Apps, Large files, System & caches), including items that are
view only. Each list has a filter box and Select all / Deselect all.

To clean, tick what you want and press **Clean** in the right panel. A confirmation shows how many
items are deleted, moved to the Trash or handled by a cleanup command. **History** keeps a log of
every cleanup.

## What it will and won't do

- Files you made (videos, dumps, archives, apps) go to the **Trash**, so you can restore them.
  Caches and build output are deleted, because they can be rebuilt.
- Anything a running process was started from is never recommended, and is skipped at clean time.
- Git worktrees with uncommitted changes can't be removed. Worktrees holding files that aren't in
  git (such as `.env`) are flagged with a warning.
- Dependency folders that are committed to git are left alone.
- It only reads sizes and file names. Nothing is sent anywhere: the scanner listens on `127.0.0.1` only.

Treat it as a new tool: the first time, clean one small item and check the result before cleaning in bulk.

## What it's built with

| Part | Language | File |
|---|---|---|
| Native window | Swift (AppKit + WebKit) | `macos/main.swift` |
| Scanner, detectors, cleaner | Python 3, standard library only | `server.py` |
| Interface | HTML, CSS and plain JavaScript, no framework | `web/index.html` |
| Build | Bash | `build.sh` |

The Swift app starts the Python scanner as a child process and shows the interface in a web view.
The scanner uses the Python that ships with the Xcode command line tools, so it is written for Python 3.9.

## Working on it

```sh
CLEARWAVE_PORT=47900 python3 -B server.py    # run the scanner alone, then open http://127.0.0.1:47900
./build.sh --no-install                      # build without installing
```

`CLAUDE.md` describes how a scan works and the rules every finding has to follow.
