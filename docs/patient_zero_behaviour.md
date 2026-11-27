# Patient Zero — Windows malware behaviour analysis

Offline reconstruction of process trees and endpoint behaviour from exported
Windows event logs. Designed for analysis on **macOS or Kali** against evidence
collected from a **Windows 11** lab VM.

## Workflow

1. Windows 11 lab: Sysmon records activity for a controlled test sample.
2. Analyst exports Sysmon Operational (and optionally Security) EVTX files.
3. Copy EVTX evidence to Kali / analysis host.
4. Run Patient Zero against the evidence directory.

```bash
python -m modules.patient_zero \
  --evidence-dir sample-evidence/case01/patient_zero \
  --output-dir reports/case01/patient_zero \
  --case-id CASE01 \
  --verbose
```

No live connection to Windows is required for offline analysis.

## EVTX library

Binary EVTX parsing uses **python-evtx**:

- `from Evtx.Evtx import Evtx`
- `with Evtx(path) as log:`
- `for record in log.records(): record.xml()` / `record.record_num()`

Verified against the installed package API before integration.

## Outputs

In addition to existing Patient Zero reports:

- `process_tree.json`
- `process_inventory.csv`
- `behaviour_findings.json`
- Extended `summary.md` with process trees and endpoint activity

## Evidence classes

- **Directly observed** — fields taken from an event record
- **Correlated** — linked across artefacts (e.g. download path ≈ process image)
- **Hypothesis / review rule** — explainable behavioural pattern for analyst validation

Absence of an event type is never treated as proof that activity did not occur.

## Synthetic fixtures

`sample-evidence/case01/patient_zero/sysmon/sysmon_events.json` is synthetic lab
data for automated tests. It is not genuine malware telemetry and is not a
binary EVTX file.
