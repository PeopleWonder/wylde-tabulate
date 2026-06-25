# Sample inputs — SYNTHETIC DATA ONLY

Every file here is **hand-authored, fully synthetic** chiropractic-style data —
invented names, DOBs, phone numbers, diagnoses and amounts that mimic the
*structure* of a practice export. **No real patient data — no PHI — ever.**

They exist so the Tabulate panel can be feel-tested immediately: pick one, hit
**Probe** to see its structure, then **Extract** to turn it into a spreadsheet.

| File | Format | Shape |
|---|---|---|
| `patient_intake.csv` | CSV | 7 columns × 5 patient rows (name, DOB, phone, diagnosis, visit count, last visit, active) |
| `appointments.json` | JSON array-of-objects | ragged keys (copay vs insurer) — exercises the column-union extractor |
| `billing.xlsx` | XLSX | one `Billing` sheet, 6 columns × 5 invoice rows |

All three are the deterministic **structured** tier, so Extract runs fully
locally with no model and no network.
