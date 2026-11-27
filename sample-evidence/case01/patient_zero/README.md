# Case 01 — Patient Zero lab evidence

Synthetic Windows-origin artefacts for offline analysis on macOS or Kali.

Contents:

- `Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History` — Chromium History SQLite with urls, visits, downloads, and downloads_url_chains
- `Users/jdoe/Downloads/Invoice_88421.lnk` — minimal valid Shell Link (target `C:\Users\jdoe\Downloads\Invoice_88421.pdf`) for LnkParse3 tests
- `Users/jdoe/Downloads/invalid_placeholder.lnk` — deliberate non-LNK bytes to exercise metadata-only fallback
- `exports/*.json` — additional laboratory JSON exports
- `sysmon/sysmon_events.json` — **synthetic** Sysmon-shaped events for process-tree tests (not binary EVTX, not real malware telemetry)

Production analyses should include exported `.evtx` files from the Windows 11 lab VM.

Do not execute downloaded or linked targets. Patient Zero only reads metadata.
