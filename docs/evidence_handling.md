# Evidence handling

## Rules

1. Evidence paths must be regular files. Symlinks are refused.
2. Files are opened for reading only.
3. SHA-256 is computed before or during registration/parsing.
4. Shortcut targets, download paths, and URLs are treated as text metadata.
5. Parsers must not launch browsers, shells, or named payloads.
6. Reports stay on the local machine unless a future explicit upload command exists.

## Supported lab formats (this foundation)

- Browser visits JSON (`{"visits": [...]}`)
- Downloads JSON (`{"downloads": [...]}`)
- Windows `.lnk` shortcuts (metadata only)
- Execution / phishing lab JSON (`{"records": [...]}`)
- Chromium History SQLite opened with `mode=ro` when tables are present

## Existing CLI case store

The preserved `pz` package under `src/pz/` continues to manage SQLite cases,
EVTX/LNK/execution JSON evidence kinds, and offline report generation.
