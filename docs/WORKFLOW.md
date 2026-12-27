# Task 2 — Original-to-Output Workflow

This document traces the exact, reproducible data lineage from the untouched source archive `task 2.zip` to every analysis deliverable and validation artifact.

## Workflow Diagram

```mermaid
flowchart TD
    A["task 2.zip (untouched original archive)"] --> B["data/raw/* (exact byte extraction)"]
    B --> C["evidence/input_hashes_before.txt (baseline SHA-256)"]
    B --> D["data/raw/practice-data.csv (24 rows, 6 fields)"]
    B --> E["data/raw/data-dictionary.csv (6 field defs)"]
    B -. "byte-identical duplicate (preserved)" .-> E2["data/raw/data-dictionary (1).csv"]
    D --> F["src/analyze_logs.py (Python stdlib only)"]
    E --> F
    F --> G["Schema, emptiness & constraint validation"]
    G --> H["Data quality & non-ID duplicate detection"]
    H --> I["Transparent heuristic triage flags (LR-01, AN-01..03; not verdicts)"]
    I --> J1["outputs/alerts_by_asset_detail.csv (24 rows)"]
    I --> J2["outputs/summary_by_asset.csv"]
    I --> J3["outputs/summary_distributions.csv"]
    I --> J4["outputs/cross_tabs.csv"]
    I --> J5["outputs/data_quality_report.csv"]
    I --> J6["evidence/analysis_run.log"]
    S["data/synthetic_test_inputs/* (T02 & T03 fixtures)"] --> V["src/run_validations.py (T01-T06)"]
    J1 --> V
    J2 --> V
    J3 --> V
    J4 --> V
    C --> V
    B --> V
    V --> K1["outputs/validation_results.csv"]
    V --> K2["evidence/validation_run.log"]
    V --> K3["evidence/input_hashes_after.txt (0 diffs)"]
```

## Stage-by-Stage Lineage

| Stage | Inputs | Process / Script | Outputs | Integrity Check |
|---|---|---|---|---|
| **1. Preserve & Hash** | `task 2.zip` | Extract verbatim bytes into `data/raw/`; compute SHA-256 hashes | `data/raw/*`, `evidence/input_hashes_before.txt` | Confirms `data-dictionary (1).csv` == `data-dictionary.csv` byte-for-byte |
| **2. Validate & Load** | `data/raw/practice-data.csv`, `data/raw/data-dictionary.csv` | `src/analyze_logs.py` (`load_expected_fields`, `load_and_validate_csv`) | In-memory text records (`dtype=str`, no NA coercion) | Fails with exit code `2` on missing, empty, schema mismatch, or constraint violation |
| **3. Quality & Candidates** | Validated records (24) | Exact full-row check + identical non-ID attribute grouping + ID pattern/sequence check | `outputs/data_quality_report.csv` | Flags `DUP-01` (`EVENT-0019`, `EVENT-0023`) as identical non-ID attribute candidates (not confirmed duplicates) without dropping rows |
| **4. Triage & Group** | Validated records + `DUP-01` mapping | `classify_record()` (`LR-01`, `AN-01`–`AN-03`) + asset grouping & cross-tabulation | `alerts_by_asset_detail.csv`, `summary_by_asset.csv`, `summary_distributions.csv`, `cross_tabs.csv`, `evidence/analysis_run.log` | Original 6 fields preserved verbatim; heuristic flags are not verdicts; `confirmed_fp_status` remains `unverified_insufficient_context` for all 24 rows |
| **5. Automated Validation** | `data/raw/*`, `data/synthetic_test_inputs/*`, `outputs/*`, baseline manifest | `src/run_validations.py` (`T01`–`T06`) | `outputs/validation_results.csv`, `evidence/validation_run.log`, `evidence/input_hashes_after.txt` | Independent recount (`0` mismatches) + `7/7` original SHA-256 hashes unchanged |
| **6. Documentation** | Outputs, logs, manifests | Manual review & Markdown authoring | `README.md`, `docs/ANALYSIS_REPORT.md`, `docs/WORKFLOW.md` | Every reported number matches verified CSV/log evidence |

## Synthetic Data Separation

All negative/edge-case test CSVs (`T02_empty_header_only.csv`, `T03_missing_column.csv`, `T03_duplicate_event_id.csv`, `T03_blank_event_id.csv`, `T03_invalid_categorical.csv`) are stored exclusively under `data/synthetic_test_inputs/` using `SYNTH-` record prefixes and are **never mixed** with `data/raw/practice-data.csv`.
