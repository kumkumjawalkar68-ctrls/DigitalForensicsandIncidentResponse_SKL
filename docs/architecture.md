# Architecture

## Goals

- Modular DFIR toolkit for authorised investigations
- Shared schemas and evidence guards for every module
- Read-only parsers that never execute suspicious files
- Reserved packages for future RAM to STIX and USB Auditor work

## Layout

| Path | Role |
|------|------|
| `common/` | Hashing, evidence handles, UTC timestamps, timeline schemas, logging |
| `modules/patient_zero/` | Browser, download, LNK parsing + access-chain correlation |
| `modules/timeline_constructor/` | Ingestion, normalization, cross-source correlation |
| `modules/ram_to_stix/` | Reserved stub |
| `modules/usb_auditor/` | Reserved stub |
| `src/pz/` | Existing Typer CLI and SQLite case workflow (preserved) |
| `tests/` | Unit tests for shared and module logic |
| `sample-evidence/` | Guidance for placing lab evidence |
| `reports/` | Local report output directory |
| `diagrams/` | Architecture / flow diagrams |

## Extension rule

Add a new module by creating `modules/<name>/`, registering documentation under
`docs/`, and reusing `common` schemas. Do not invent a parallel evidence model.
