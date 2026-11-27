# Evidence handling

## Rules

1. Evidence paths must be regular files. Symlinks are refused.
2. Files are opened for reading only. Originals are never modified.
3. SHA-256 is the primary integrity algorithm (not MD5/SHA-1).
4. Use `common.evidence` for recursive discovery and evidence manifests.
5. Use `common.hashing` for directory hashing, JSON/CSV hash manifests, and re-verification.
6. Shortcut targets, download paths, and URLs are treated as text metadata.
7. Parsers must not launch browsers, shells, or named payloads.
8. Timestamps keep explicit timezone status; naive values are not silently treated as UTC.
9. Reports stay on the local machine unless a future explicit upload command exists.

## Shared helpers

```python
from common.evidence import build_evidence_manifest, write_evidence_manifest
from common.hashing import hash_directory, write_hash_manifest, verify_against_manifest

manifest = build_evidence_manifest("./sample-evidence", case_id="CASE-1")
write_evidence_manifest(manifest, "./reports/evidence_manifest.json")

records = hash_directory("./sample-evidence")
write_hash_manifest(records, "./reports/hashes.json")
verify_against_manifest(records)
```

## Supported lab formats (this foundation)

- Browser visits JSON (`{"visits": [...]}`)
- Downloads JSON (`{"downloads": [...]}`)
- Windows `.lnk` shortcuts (metadata only)
- Execution / phishing lab JSON (`{"records": [...]}`)
- Chromium History SQLite opened with `mode=ro` when tables are present

## Existing CLI case store

The preserved `pz` package under `src/pz/` continues to manage SQLite cases,
EVTX/LNK/execution JSON evidence kinds, and offline report generation.
