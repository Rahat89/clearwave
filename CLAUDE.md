# Clearwave

A developer-aware disk usage viewer and cleaner for macOS. It scans the disk, groups what it finds
(projects, worktrees, containers, editors, package caches, databases, AI tools, apps, large files,
system caches) and recommends what is safe to remove.

## Layout

- `server.py`: the scanner, detectors and cleaner. Python 3.9 standard library only (it runs on the
  `/usr/bin/python3` that ships with the Xcode command line tools, so no `match`, no `X | None`).
- `web/index.html`: the whole UI in one file, plain JavaScript, no build step.
- `macos/main.swift`: the native window. It starts `server.py` as a child process and loads the UI.
- `build.sh`: compiles the Swift shell (universal binary), assembles `build/Clearwave.app` and installs it to `/Applications`.
- `release.sh`: builds, zips and publishes a GitHub release. `VERSION` holds the version number.
- `signing-setup.sh`: one-time creation of the release signing certificate (release machine only).
- `install.sh`: what users run to install or update from the latest release. No build tools needed.
- `assets/AppIcon.icns`, `web/logo.svg`: the icon and logo.

## Commands

```sh
./build.sh                                   # build and install the app
./build.sh --no-install                      # build only
python3 -m py_compile server.py              # quick syntax check
```

There are no automated tests. To check a detector, import `server` and call it with an `Items()`:

```python
import server as s
it = s.Items(); s.d_databases(it)
for i in it.d.values(): print(i["name"], s.human(i["size"]), i["action"], i["tier"])
```

Detectors that read sizes work without a full scan (`sz()` falls back to `du`), just slower.

## How a scan works

1. `walk_disk` streams one `du -k` over the home folder, Homebrew, `/Applications` and the user temp
   folder. It keeps sizes for shallow folders, dependency folders and `.git` folders. The pnpm store is
   passed first so hard-linked files are counted there; each `node_modules` then reports only what
   deleting it would really free.
2. Detectors (`d_*` functions) turn those sizes into items. Each item has a `group` (the "By tool"
   screen it appears on), an `action`, and optionally a `tier` and `bundle` for the Recommended screen.
3. The UI polls `/api/state` and renders from the item list.
4. The result is saved to `last-scan.json.gz` in the app's data folder. Reopening the app within 24
   hours shows that scan instead of running a new one (same version and disk access only).
5. Explore stays live after that. macOS file events mark changed folders as `DIRTY`, and `live_loop`
   measures only the ones inside the folder on screen (`refresh_folder`), then corrects the parents.
   The event id is saved with the scan, so changes made while the app was closed are caught up too.
   Items on the other screens still show their sizes from the scan.

## Rules for findings

These exist because a wrong finding deletes someone's work. Keep them when adding detectors.

- **Tiers mean what they say.** 0 "no downside": rebuilt or re-downloaded automatically with no
  manual step. 1 "worth it": needs a command or a re-download to get back. 2 "your call": the user's
  own files or data. If restoring needs a manual step, it is not tier 0.
- **Never recommend something that is running.** Use `in_use(path)` and `app_running(name)`.
  `clean_one` checks again at clean time because the scan may be minutes old.
- **User files go to the Trash** (`trash`, `trash_parts`). Only caches and build output are deleted.
- **Git is the judge for worktrees.** Removal uses `git worktree remove` without `--force`, so git
  refuses dirty trees. Worktrees holding ignored files that are not rebuildable (`.env`, `storage/`)
  are flagged and moved to tier 2.
- **A dependency folder tracked in git is source**, not build output: skip it.
- **Sizes must be what cleaning frees.** Docker layers shared with an image and pnpm files shared
  with the store do not come back, so they are not counted.
- **`du` counts APFS clones at full size each**, so a folder of cloned copies can look bigger than
  the disk. `real_sizes()` counts each clone set once; the scan uses it for the temp area and for
  cache findings of 1 GB or more. Home, Applications and Homebrew are still plain `du`.
- **Only clean what the scan found.** The API takes item ids, never paths, and `safe_path` rejects
  anything outside the home folder, `/Applications` and the temp folder.
- Say what is uncertain in the item's `note` (for example, app last-used dates are a best guess).

## Writing for the UI

Notes and bundle descriptions are read by people deciding whether to delete something. State what the
thing is, what removing it does, and how to get it back, in plain words.

## Releasing

Bump `VERSION`, commit, then `./release.sh "notes"`. The asset must stay named `Clearwave.zip`:
`install.sh` downloads it by that name. Users have no build tools, so anything the app needs at run
time must be in the bundle or already on a stock Mac with the command line tools.

## macOS permissions

The app needs Full Disk Access to see every folder; without it macOS prompts per folder and some
folders read as empty. macOS ties the permission to the app's signature. Releases are signed with a
self-signed certificate ("Clearwave Signing", in `~/Library/Keychains/clearwave-signing.keychain-db`
on the release machine, created by `signing-setup.sh`), so updates keep the permission. Never
publish a release signed any other way, and never commit the keychain. Builds on other machines are
ad hoc signed and lose the permission on every rebuild.

## Mac app only

There is no browser mode. `server.py` refuses to start without the launch key the app passes in
`CLEARWAVE_KEY`, and only serves the interface to requests carrying it. Don't add a way around this.
To test a detector, import `server` as shown above.
