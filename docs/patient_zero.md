# Patient Zero

Reconstructs phishing and initial-access paths from browser history, download
history, and shortcut metadata.

## Commands

```bash
pz-patient-zero \
  --indicator Invoice_88421.lnk \
  --browser-history sample-evidence/browser_visits.json \
  --downloads sample-evidence/downloads.json \
  --shortcut sample-evidence/Invoice_88421.lnk \
  --report reports/patient_zero.md
```

## Pipeline

1. `browser_parser` → `url_visited` events
2. `download_parser` → `file_downloaded` events
3. `lnk_parser` → `shortcut_opened` events (target not executed)
4. `correlation` → ordered access chain around an indicator
5. `reporting` → local markdown

## Safety

Attachments and LNK targets are never launched. Only the evidence files the
investigator supplies are read.
