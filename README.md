# Windows Incident Investigation Suite (`pz`)

Modular, offline, read-only Digital Forensics and Incident Response (DFIR) CLI
for authorised investigations using forensic evidence files and controlled
laboratory samples.

Evidence files are hashed and parsed. They are **never launched**. Suspicious
binaries, attachments, and shortcut targets are treated as metadata only.

## Modules

| Module | Status | Purpose |
|--------|--------|---------|
| **Patient Zero** (`patient_zero`) | Implemented | Phishing and initial-access reconstruction |
| **Timeline Constructor** (`timeline_constructor`) | Implemented | Forensic event correlation and UTC timeline reconstruction |
| **Evidence integrity** | Implemented | Re-hash registered evidence |
| **RAM to STIX** | Reserved | Future memory forensics / IOC → STIX |
| **USB Auditor** | Reserved | Future USB activity / exfiltration review |
| **Report** | Implemented | Offline markdown narrative |

Reserved modules keep stable names and CLI entry points so they can be added
later without redesigning the case store, schemas, or application shell.

## Requirements

- Python 3.12+
- macOS or Windows

## Install

```bash
cd DigitalForensicsandIncidentResponse_SKL
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Quick start (phishing lab sample)

```bash
pz version
pz modules

pz case init --name phishing-lab --out ./cases/phishing-lab \
  --description "Synthetic initial-access chain"

pz evidence add ./cases/phishing-lab ./samples/phishing_initial_access.json
pz evidence verify ./cases/phishing-lab

pz timeline build ./cases/phishing-lab
pz timeline show ./cases/phishing-lab
pz timeline correlate ./cases/phishing-lab

pz patient-zero analyze ./cases/phishing-lab --indicator update_client.exe
pz patient-zero reconstruct ./cases/phishing-lab --indicator update_client.exe

pz report generate ./cases/phishing-lab
```

## Architecture

```
src/pz/
  models/schemas.py     shared Case / Evidence / Timeline / Finding models
  core/                 hashing, UTC timestamps, SQLite case store, IDs
  parsers/              read-only EVTX / LNK / lab JSON parsers
  modules/              patient_zero, timeline_constructor, reserved stubs
  reports/              offline narrative generator
  cli.py                Typer entry point (`pz`)
```

New modules should:

1. Register a `ModuleSpec` in `modules/registry.py`
2. Read/write only through the shared schemas and case store
3. Open evidence with the existing read-only parsers (never execute targets)

## Safety boundaries

- No live malware execution
- No launching of attachments, LNK targets, or process images under investigation
- No credential collection beyond redacting obvious secrets already present in logs
- No automatic remediation
- No cloud upload of case data in this version (`pz report upload` always refuses)

## Tests

```bash
pytest
```

## Sample data

- `samples/execution_demo.json` — short process-start lab log
- `samples/phishing_initial_access.json` — email → attachment → LNK → execution chain
