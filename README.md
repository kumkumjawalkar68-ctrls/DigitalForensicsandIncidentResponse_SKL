# Digital Forensics and Incident Response Toolkit (`pz`)

Modular, offline, read-only DFIR toolkit for authorised investigations using
forensic evidence files and controlled laboratory samples.

Evidence is hashed and parsed. Suspicious files are **never executed**.

## Workspace check

- Root folder: `DigitalForensicsandIncidentResponse_SKL`
- Existing `src/pz/` CLI and modules are preserved
- Shared architecture packages live at the repository root (`common/`, `modules/`)

## Module status

| Module | Status | Package |
|--------|--------|---------|
| Patient Zero | Implemented | `modules/patient_zero/` |
| Timeline Constructor | Implemented | `modules/timeline_constructor/` |
| RAM to STIX | Reserved | `modules/ram_to_stix/` |
| USB Auditor | Reserved | `modules/usb_auditor/` |

## Install

```bash
cd DigitalForensicsandIncidentResponse_SKL
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Architecture packages

```bash
# Patient Zero (browser / downloads / LNK / Sysmon EVTX — read-only)
python -m modules.patient_zero \
  --evidence-dir sample-evidence/case01/patient_zero \
  --output-dir reports/case01/patient_zero \
  --case-id CASE01 \
  --verbose

# Timeline Constructor
pz-timeline \
  samples/phishing_initial_access.json \
  sample-evidence/browser_visits.json \
  sample-evidence/downloads.json \
  --report reports/timeline.md
```

Endpoint behaviour docs: `docs/patient_zero_behaviour.md`.

## Preserved case CLI (`pz`)

```bash
pz case init --name phishing-lab --out ./cases/phishing-lab
pz evidence add ./cases/phishing-lab ./samples/phishing_initial_access.json
pz timeline build ./cases/phishing-lab
pz patient-zero reconstruct ./cases/phishing-lab --indicator update_client.exe
pz report generate ./cases/phishing-lab
```

## Documentation

- `docs/architecture.md`
- `docs/evidence_handling.md`
- `docs/patient_zero.md`
- `docs/timeline_constructor.md`

## Safety boundaries

- No live malware execution
- No launching of attachments, LNK targets, or process images under investigation
- No automatic remediation
- Offline reports by default

## Tests

```bash
pytest
```
