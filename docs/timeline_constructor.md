# Timeline Constructor

Builds a unified UTC timeline from heterogeneous forensic evidence and
correlates related events.

## Commands

```bash
pz-timeline \
  samples/phishing_initial_access.json \
  sample-evidence/browser_visits.json \
  sample-evidence/downloads.json \
  --report reports/timeline.md
```

## Pipeline

1. `ingestion` — dispatch each path to a read-only parser
2. `normalizer` — deduplicate and sort by UTC
3. `correlation` — parent/child PIDs, shared hashes, download-to-use links
4. `reporting` — local markdown

## Integration

The existing `pz timeline` commands under `src/pz/` remain available for case
database workflows. This module package is the standalone architecture entry
point described in the project layout.
