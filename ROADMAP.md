# Roadmap

What is planned for Clearwave, roughly in order. Nothing here is scheduled; items move as decisions are made.

## Before a public launch

- [ ] **Pick a final name.** "Clearwave" collides with clearwave.app (an audio tool) and doesn't say what the app does. Renaming after launch breaks links and resets everyone's Full Disk Access, so this comes first.
- [ ] **Add a license.** Undecided: MIT (fully open) or a license that keeps commercial rights, depending on whether a paid version follows.
- [ ] **Mark it as a beta** in the README. It has run on only a few Macs and it deletes files.
- [ ] **Add screenshots and a short demo clip** to the README.
- [ ] **Confirm the oversized temp-files fix (0.3.3)** on the Mac that reported 395 GB on a 245 GB disk.
- [ ] **Close issue #1** once the reporter confirms the prebuilt app works.

## Distribution

- [ ] **Apple Developer account ($99 a year)** to sign and notarize the app. Without it, a copy downloaded in a browser is blocked by macOS; only the Terminal install command works.
- [ ] **Homebrew cask**, after signing.
- [ ] **In-app update check**, so people don't have to re-run the install command.
- [ ] **Launch posts:** Hacker News (Show HN), r/macapps, AI coding tool communities, Product Hunt, a dev.to write-up, GitHub topics and awesome-mac lists.

The Mac App Store is not planned: its sandbox rules block the Full Disk Access the scanner depends on.

## Accuracy and safety

- [ ] **Count cloned files once everywhere.** Today only the temp area and large cache findings do; Home, Applications and Homebrew can still be overstated.
- [ ] **Automated tests** for detectors and for the cleaning rules.
- [ ] **Test on more Macs**, including Intel, which is built but untested.
- [ ] **Bundle Python** or remove the dependency, so the app doesn't need Apple's developer tools.

## Features under consideration

These are also the candidates for a paid version. The idea is to keep scanning and basic cleaning free and charge for automation.

- [ ] Scheduled scans with a "you can free X GB" notification
- [ ] Auto-clean rules, such as "remove `node_modules` in projects idle for 60 days"
- [ ] Menu bar monitor with low-disk warnings
- [ ] Disk growth over time: what grew this week
- [ ] Command line version for scripts and CI machines
- [ ] Team licenses and shared rules

Undecided: price (rivals range from free to about $49 once), which features are paid, and whether the repo stays public.

## Other platforms

- [ ] **Linux**, then **Windows**. The interface and the findings model carry over; the window shell, disk measuring, app detection and trash handling are rewritten per system. Every "safe to remove" rule has to be verified again on each system before the app deletes anything there.
- [ ] Replace the Swift window with a shell that runs on all three systems (Tauri is the likely choice) before starting either port.
