# Patient Zero

Reconstructs **potential** phishing / initial-access sequences from browser
history, download history, and Windows shortcut metadata. Runs on macOS and
Kali against Windows-origin forensic exports.

## Commands

```bash
python -m modules.patient_zero --help

python -m modules.patient_zero \
  --evidence-dir sample-evidence/case01/patient_zero \
  --output-dir reports/case01/patient_zero \
  --case-id CASE01 \
  --verbose
```

Outputs written under `--output-dir`:

- `events.json` / `events.csv`
- `findings.json`
- `evidence_manifest.json`
- `summary.md`

## Pipeline

1. Discover Chromium History DBs (Chrome/Edge) and `.lnk` files recursively
2. `browser_parser` → visit events (Chromium timestamps → UTC)
3. `download_parser` → download events + URL chains + explainable suspicion flags
4. `lnk_parser` → LnkParse3 metadata (or hash/fs fallback with warnings)
5. `correlation` → visit → download → LNK sequences for analyst validation
6. `reporting` → offline report bundle

## Safety

- Original SQLite DBs are hashed and opened read-only (working copies only when WAL/locks require it)
- Attachments and LNK targets are never launched
- No external network requests
- Findings use language such as “Potential initial-access sequence requiring analyst validation”
