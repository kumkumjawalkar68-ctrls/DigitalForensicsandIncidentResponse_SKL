# Case 01 — Patient Zero lab evidence

Synthetic Windows-origin artefacts for offline analysis on macOS or Kali.

Contents:

- `Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History` — Chromium History SQLite with urls, visits, downloads, and downloads_url_chains
- `Users/jdoe/Downloads/Invoice_88421.lnk` — placeholder shortcut bytes (not a real LNK payload; used to exercise metadata fallback when parsing fails)
- `exports/*.json` — additional laboratory JSON exports
- `sysmon/sysmon_events.json` — **synthetic** Sysmon-shaped events for process-tree tests (not binary EVTX, not real malware telemetry)

Production analyses should include exported `.evtx` files from the Windows 11 lab VM.

Do not execute downloaded or linked targets. Patient Zero only reads metadata.
