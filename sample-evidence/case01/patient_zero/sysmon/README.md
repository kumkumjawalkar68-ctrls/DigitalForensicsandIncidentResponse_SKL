# Synthetic Sysmon event fixture

`sysmon_events.json` is a **laboratory / synthetic** event bundle.

It is **not** a binary Windows EVTX file and **not** genuine malware telemetry.

It exists so Patient Zero process-tree and behaviour correlation can be tested
offline on macOS/Kali without fabricating a successful binary EVTX parse.

## Production workflow

1. On Windows 11 lab VM: enable Sysmon, run the controlled test sample.
2. Export `Microsoft-Windows-Sysmon/Operational.evtx` (and Security.evtx if needed).
3. Copy the EVTX files to Kali / analysis host under the case evidence directory.
4. Run:

```bash
python -m modules.patient_zero \
  --evidence-dir /path/to/evidence \
  --output-dir /path/to/reports \
  --case-id CASE01
```

Binary `.evtx` files are parsed with `python-evtx` (`Evtx.Evtx.Evtx`).
