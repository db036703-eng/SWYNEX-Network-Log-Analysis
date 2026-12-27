# Task 2 — Analyze Supplied Network Logs

**SWYNEX Technologies Security Analyst Internship — Curriculum V2 / Task 02**

This is a **standalone, separate project** for Task 2 (*Analyze supplied network logs*). It does not reference, reuse, or modify Task 1.

> **Important:** All supplied data is fictional/synthetic practice material. No real client, customer, user, or production data is included.

---

## Objective

Group sample alerts in `practice-data.csv` by `asset` and apply transparent, documented review-candidate triage rules — **without fabricating confirmed false-positive, benign, or malicious verdicts**.

> **Important:** Heuristic triage flags are **not confirmed security verdicts**. In particular, `severity=low AND decision=allow` **does not establish that an event is a false positive**.

---

## Tools & Requirements

- **Python:** `3.12.10` (tested; compatible with Python 3.9+)
- **Dependencies:** **Python standard library only** (`argparse`, `collections`, `contextlib`, `csv`, `datetime`, `hashlib`, `io`, `os`, `pathlib`, `platform`, `re`, `shutil`, `sys`, `tempfile`, `typing`) — zero external packages required.
- **Environment:** Local/offline execution only.

---

## Folder Structure

```text
Task-02-Network-Log-Analysis/
├── task 2.zip                           # Untouched original supplied archive
├── data/
│   ├── raw/                             # Exact unmodified extracted copies of supplied files
│   │   ├── task-brief.pdf               # Official brief (1 page)
│   │   ├── submission-checklist.pdf     # Official submission checklist (1 page)
│   │   ├── practice-data.csv            # Primary input (24 synthetic rows, 6 fields)
│   │   ├── data-dictionary.csv          # Schema definitions (6 fields)
│   │   ├── data-dictionary (1).csv      # Preserved; byte-identical duplicate of data-dictionary.csv
│   │   └── validation-template.csv      # Supplied validation template (T01–T03)
│   └── synthetic_test_inputs/           # Clearly labeled synthetic edge-case fixtures (T02/T03)
│       ├── T02_empty_header_only.csv
│       ├── T03_missing_column.csv
│       ├── T03_duplicate_event_id.csv
│       ├── T03_blank_event_id.csv
│       └── T03_invalid_categorical.csv
├── src/
│   ├── analyze_logs.py                  # Main analysis & triage pipeline (stdlib only)
│   └── run_validations.py               # Automated T01–T06 validation runner (stdlib only)
├── outputs/
│   ├── alerts_by_asset_detail.csv       # All 24 rows (original 6 fields verbatim + triage columns)
│   ├── summary_by_asset.csv             # Asset-grouped counts, breakdowns, flag totals & TOTAL row
│   ├── summary_distributions.csv        # Single-field distributions (count & %)
│   ├── cross_tabs.csv                   # 10 key cross-tabulations (long format)
│   ├── data_quality_report.csv          # 11 data quality checks (DQ-01–DQ-11)
│   └── validation_results.csv           # Populated validation table (T01–T06)
├── evidence/
│   ├── input_hashes_before.txt          # Pre-run SHA-256 baseline manifest (7 files)
│   ├── input_hashes_after.txt           # Post-run SHA-256 verification (0 differences)
│   ├── analysis_run.log                 # Console execution log from analyze_logs.py
│   └── validation_run.log               # Detailed execution log from run_validations.py
├── docs/
│   ├── ANALYSIS_REPORT.md               # Full findings, rules, limitations & conclusions
│   └── WORKFLOW.md                      # Original-to-output workflow diagram & lineage table
└── README.md
```

---

## How to Reproduce

Run both commands from the project root (`Task-02-Network-Log-Analysis/`):

```powershell
python src/analyze_logs.py
python src/run_validations.py
```

Optional CLI flags for `src/analyze_logs.py`:
- `--input <path>` (default: `data/raw/practice-data.csv`)
- `--dictionary <path>` (default: `data/raw/data-dictionary.csv`)
- `--output-dir <dir>` (default: `outputs`)
- `--log-file <path>` (default: `evidence/analysis_run.log`)
- `--no-strict-domains` (disables checking categorical values against the observed `practice-data.csv` domains)

---

## Summary of Results

- **Records processed:** `24` (`EVENT-0001`–`EVENT-0024`), grouped by asset:
  - `LAB-01`: `8` (`33.33%`)
  - `LAB-02`: `10` (`41.67%`)
  - `LAB-03`: `6` (`25.00%`)
- **Heuristic triage flags (not confirmed security verdicts):**
  - `low_severity_allowed_review_candidate`: `3` flags (`EVENT-0001`, `EVENT-0010`, `EVENT-0015` — `severity=low AND decision=allow`; review candidate only, **does not establish a false positive**)
  - `data_anomaly_candidate`: `6` flags (`EVENT-0001`, `EVENT-0024` as `access_denied + allow` data anomaly / investigation candidates; `EVENT-0004`, `EVENT-0022` as `high + allow` priority review candidates; `EVENT-0019`, `EVENT-0023` as identical non-ID attribute candidates, **not confirmed duplicates**)
  - Unique flagged records: `8` (`EVENT-0001` carries both flags); unverified-only records: `16` (`8 + 16 = 24`)
  - **Confirmed false positives:** `0` (all `24` records preserve `confirmed_fp_status = unverified_insufficient_context`)
- **Data quality warning:** `DUP-01` (`EVENT-0019`, `EVENT-0023`) share identical non-ID attributes; both records are preserved and flagged as candidates only (not confirmed duplicates).
- **Validation suite:** `6 / 6 PASS` (`T01`–`T06`). Original file immutability verified (`7` files checked, `0` SHA-256 differences).

---

## Key Assumptions & Limitations

1. **No ground-truth or telemetry context:** Timestamps, IPs, ports, protocols, users, rule IDs, change tickets, and confirmed benign/malicious labels are absent from `practice-data.csv`, so no alert can be declared a confirmed false positive.
2. **Observed categorical domain check:** `src/analyze_logs.py` validates values against the domains observed in `practice-data.csv` (`data-dictionary.csv` does not enumerate allowed value lists).
3. **Missing learning guide PDF:** Not included in `task 2.zip`.
4. **Duplicate source file:** `data-dictionary (1).csv` is byte-identical to `data-dictionary.csv` and preserved untouched.

See [docs/ANALYSIS_REPORT.md](docs/ANALYSIS_REPORT.md) and [docs/WORKFLOW.md](docs/WORKFLOW.md) for full details.

---

## Hygiene & Integrity Notes

- Synthetic/fictional practice inputs only; zero credentials, API keys, PII, or confidential records.
- No Task 1 files referenced or modified.
- All original supplied files preserved unchanged (SHA-256 verified before and after execution).
- Synthetic validation fixtures stored separately under `data/synthetic_test_inputs/`.
- No test is marked `PASS` without observed runtime evidence.
