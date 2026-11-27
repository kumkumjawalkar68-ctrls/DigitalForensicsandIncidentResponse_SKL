# Windows Incident Investigation Suite (`pz`)

Offline, read-only CLI for defensive Windows incident investigation.

Evidence files are hashed and parsed. They are **never launched**. Cloud upload
is blocked unless an explicit future command enables it (this version always
refuses network transfer).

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

## Quick start

```bash
pz version
pz modules
pz case init --name demo --out ./cases/demo
pz evidence add ./cases/demo ./samples/execution_demo.json
pz evidence verify ./cases/demo
pz timeline build ./cases/demo
pz patient-zero analyze ./cases/demo --indicator demo.exe
pz report generate ./cases/demo
```

## Feature: evidence integrity verify

`pz evidence verify <case_dir>` re-reads every registered evidence path and
compares the live SHA-256 (and size) to the values stored in the case database.

| Status   | Meaning                                      |
|----------|----------------------------------------------|
| `ok`     | Hash and size still match                    |
| `changed`| File exists but digest or size differs       |
| `missing`| Path is gone or is not a regular file        |
| `unsafe` | Symlink or other safety refusal              |

Problems become findings under the `evidence_integrity` module. A clean run
clears those findings so an old mismatch is not left behind after you restore
the file.

Exit code `2` means at least one problem was found.

## Safety boundaries

- No live malware execution
- No credential collection
- No automatic remediation
- No cloud upload of case data in this version

## Tests

```bash
pytest
```
