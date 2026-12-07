# Clearwave

A developer-aware disk usage viewer and cleaner for macOS.

Clearwave walks the disk once, then shows what's using space and what is safe to remove:

- **Recommended**: ranked findings in three tiers (no downside, worth it, your call). Every finding opens into its individual items.
- **Explore disk**: a block map of the whole disk you can drill into.
- **By tool**: projects (`node_modules`, `vendor`, build output), git worktrees in every repo, containers and VMs,
  editors and IDEs, package caches, databases, AI tools, apps with their data, large files, system caches.

Nothing is removed until you select it and confirm. Files you made go to the Trash. Worktrees with
uncommitted changes can't be removed. The scanner listens on 127.0.0.1 only and cleans only items from its own scan.

## Build

```sh
./build.sh          # builds build/Clearwave.app and installs it to ~/Applications
```

Needs the Xcode command line tools (`swiftc`, `python3`). Give Clearwave Full Disk Access in
System Settings > Privacy & Security so it can see every folder. The app is signed ad hoc, so macOS asks again after each rebuild.

## Layout

- `macos/main.swift`: the native window, which runs the scanner as a child process
- `server.py`: scanner, detectors and cleaner (Python standard library only)
- `web/index.html`: the UI

For UI work without rebuilding: `CLEARWAVE_PORT=47900 python3 server.py`, then open http://127.0.0.1:47900.
