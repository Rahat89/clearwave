# Clearwave

A developer-aware disk usage viewer and cleaner for macOS.

Clearwave scans your disk and groups what's using space: app caches, developer tool caches,
project dependencies (`node_modules`, `vendor`, build output), Docker/OrbStack data, git
worktrees, large files and app data. You see everything first; nothing is removed until you
select it and confirm.

- Projects you haven't touched recently (last commit or file change) are marked stale and pre-selected.
- Worktrees with uncommitted changes can't be removed.
- Large files go to the Trash instead of being deleted.
- The server listens on 127.0.0.1 only and accepts only items from its own scan.

## Run

Double-click `Clearwave.app` (copy `app/Clearwave.app` to `~/Applications`), or:

```sh
python3 server.py   # then open http://127.0.0.1:47821
```

Uses only the Python 3 standard library. The server exits 15 minutes after the window closes.
