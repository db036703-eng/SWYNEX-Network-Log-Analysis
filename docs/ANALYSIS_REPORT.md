# Task 2 — Network Log Analysis Report

**Program:** SWYNEX Technologies — Security Analyst Internship (Curriculum V2 / Task 02)  
**Assignment:** Analyze supplied network logs — *Group sample alerts by asset and identify false positives*  
**Input Dataset:** `data/raw/practice-data.csv` (fictional, synthetic practice dataset — `24` records, `6` fields)  
**Analysis Tooling:** Python `3.12.10` (standard library only; zero third-party dependencies)  
**Date Generated:** 2026-12-27

---

## 1. Executive Summary

- All **24 supplied records** (`EVENT-0001` through `EVENT-0024`) were validated, preserved verbatim with `event_id` kept as text, and grouped by `asset` (`LAB-01`: 8, `LAB-02`: 10, `LAB-03`: 6).
- **Confirmed false positives:** **`0`**. Because the supplied dataset contains no ground-truth label, timestamps, source/destination IPs, users, ports, protocols, rule IDs, or change-ticket context, **no alert can be confirmed as a false positive (or confirmed malicious/benign)** from the supplied data alone. Every record retains `confirmed_fp_status = unverified_insufficient_context`.
- **Transparent heuristic triage flags (NOT confirmed security verdicts):**
  - **`3` `low_severity_allowed_review_candidate` flags** (`EVENT-0001`, `EVENT-0010`, `EVENT-0015` — all on `LAB-02`, matching `severity=low` AND `decision=allow`). Importantly, **`severity=low AND decision=allow` does not establish that an event is a false positive**; it only identifies records for contextual review.
  - **`6` `data_anomaly_candidate` flags**:
    - `2` contradictory `access_denied` + `allow` data anomaly / investigation candidates (`EVENT-0001`, `EVENT-0024`)
    - `2` `high` severity + `allow` priority review candidates (`EVENT-0004`, `EVENT-0022`)
    - `2` identical non-ID attribute candidates, **not confirmed duplicates** (`DUP-01`: `EVENT-0019`, `EVENT-0023`)
  - **`8` unique flagged records** (`EVENT-0001` triggers both `low_severity_allowed_review_candidate` and `data_anomaly_candidate`) and **`16` unverified-only records** (`8 + 16 = 24`).
- **Validation:** All **6 automated validation tests (`T01`–`T06`) passed** with captured evidence logs and **0 SHA-256 hash differences** across `task 2.zip` and all 6 extracted files in `data/raw/`.

---

## 2. Source Files & Integrity

| File | Size (bytes) | SHA-256 | Notes |
|---|---:|---|---|
| `task 2.zip` | 207,772 | `21FF9170489EAF0B5BD383FD980F18453B25578BEC8D49C753FBF4A5BE91EA9D` | Original archive (untouched) |
| `data/raw/task-brief.pdf` | 121,259 | `605E0A9B07DA2FF9CE9EBAB9BA9C20A1DB8A4AB259DB2404FAA21BF7FEE64693` | Official 1-page brief |
| `data/raw/submission-checklist.pdf` | 121,074 | `A458992BAC7FC75E91E56233EB5464036683EFBCA7B2A4EE0E399EF91821B6DF` | Official 1-page checklist |
| `data/raw/practice-data.csv` | 1,421 | `91B91B6D21903E30157F15B1BF9D56B18D138896828DA7430A3E1BE3B749F61E` | Primary synthetic practice input (24 rows) |
| `data/raw/data-dictionary.csv` | 356 | `B743808F77BADC9906BE1045E3C344709AAB7A58878C8952A5EABF5837D2EA38` | Schema definition (6 fields) |
| `data/raw/data-dictionary (1).csv` | 356 | `B743808F77BADC9906BE1045E3C344709AAB7A58878C8952A5EABF5837D2EA38` | **Byte-identical duplicate** of `data-dictionary.csv` (preserved, not deleted) |
| `data/raw/validation-template.csv` | 140 | `559469C6637A84F024CAB3552F16CF0371316E75826635384AA369FCBCAE8F7E` | Supplied 3-row template (`T01`–`T03`) |

> Note: No separate learning guide PDF was included in `task 2.zip`.

---

## 3. Dataset Summary Grouped by Asset

Full CSV: `outputs/summary_by_asset.csv`

| Asset | Total Alerts | Share | High | Medium | Low | `access_denied` | `configuration_change` | `login` | `allow` | `deny` | `review` | `Consultation` | `Installation` | `Repair` | `low_severity_allowed_review_candidate` Flags* | `data_anomaly_candidate` Flags* | Unique Flagged | Unverified Only | Identical Non-ID Candidate Rows | Confirmed FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `LAB-01` | 8 | 33.33% | 3 | 3 | 2 | 3 | 4 | 1 | 1 | 2 | 5 | 6 | 2 | 0 | 0 | 3 | 3 | 5 | 2 | 0 |
| `LAB-02` | 10 | 41.67% | 4 | 0 | 6 | 4 | 3 | 3 | 5 | 1 | 4 | 2 | 5 | 3 | 3 | 3 | 5 | 5 | 0 | 0 |
| `LAB-03` | 6 | 25.00% | 3 | 1 | 2 | 1 | 4 | 1 | 1 | 2 | 3 | 0 | 2 | 4 | 0 | 0 | 0 | 6 | 0 | 0 |
| **TOTAL** | **24** | **100.00%** | **10** | **4** | **10** | **8** | **11** | **5** | **7** | **5** | **12** | **8** | **9** | **7** | **3** | **6** | **8** | **16** | **2** | **0** |

\*Flag columns are **non-mutually-exclusive**: `EVENT-0001` (`LAB-02`, `Installation`, `low`, `access_denied`, `allow`) carries **both** `low_severity_allowed_review_candidate` and `data_anomaly_candidate`. `Unique Flagged + Unverified Only = Total Alerts` reconciles exactly for every asset and total (`8 + 16 = 24`).

### Key Structural Observations
- **`LAB-02`** accounts for the largest alert volume (`10/24`, `41.67%`), the highest `allow` count (`5/7`), all `3` `low` + `allow` review-candidate events, both `high` + `allow` events (`EVENT-0004`, `EVENT-0022`), and `0` `medium`-severity events.
- **`LAB-01`** has `8/24` alerts (`33.33%`), the highest `review` count (`5/12`), `0` `Repair` events, and the only pair of records sharing identical non-ID attributes (`DUP-01`: `EVENT-0019` and `EVENT-0023` — candidate only, not confirmed duplicates).
- **`LAB-03`** has `6/24` alerts (`25.00%`), `0` `Consultation` events, and no heuristic candidate flags triggered (`6/6` remain `unverified_insufficient_context`).
- Across the dataset, **`50.00%` (`12/24`)** of decisions are `review`, **`45.83%` (`11/24`)** of event types are `configuration_change`, and `high` (`10`) and `low` (`10`) severities occur equally often.

---

## 4. Heuristic Triage Methodology & Flagged Candidates

> **Important analytical principle:** **Heuristic flags are not confirmed security verdicts.** Specifically:
> - The combination `severity=low AND decision=allow` **does not establish that an event is a false positive** — it only marks an event for contextual review (`low_severity_allowed_review_candidate`).
> - `EVENT-0001` and `EVENT-0024` (`access_denied + allow`) are **data anomaly / investigation candidates**, not confirmed misconfigurations or attacks.
> - `EVENT-0019` and `EVENT-0023` (`DUP-01`) are **identical non-ID attribute candidates, not confirmed duplicates**, because no timestamps, user IDs, or IP addresses exist to confirm whether they were repeated logging or two distinct occurrences.
> - All **24 records** preserve `confirmed_fp_status = unverified_insufficient_context`.

Because `data-dictionary.csv` and `task-brief.pdf` do **not** define a formal false-positive rule or ground-truth label, `src/analyze_logs.py` applies these transparent, deterministic candidate rules:

| Rule ID | Condition | Assigned Label | Meaning / Rationale | Matched Events |
|---|---|---|---|---|
| `LR-01` | `severity == 'low' AND decision == 'allow'` | `low_severity_allowed_review_candidate` | Low-severity allowed events flagged for review only — does **not** establish a false positive without corroborating evidence. | `EVENT-0001`, `EVENT-0010`, `EVENT-0015` (3) |
| `AN-01` | `event_type == 'access_denied' AND decision == 'allow'` | `data_anomaly_candidate` | Data anomaly / investigation candidate due to semantically contradictory event type and decision. | `EVENT-0001`, `EVENT-0024` (2) |
| `AN-02` | `severity == 'high' AND decision == 'allow'` | `data_anomaly_candidate` | High-severity allowed activity requiring priority verification of authorization and telemetry. | `EVENT-0004`, `EVENT-0022` (2) |
| `AN-03` | Identical values across all 5 non-ID fields | `data_anomaly_candidate` | Identical non-ID attribute candidate (not a confirmed duplicate); timestamps/users/IPs are required to confirm. | `EVENT-0019`, `EVENT-0023` (`DUP-01`, 2) |
| Default | No rule above matched | `unverified_insufficient_context` | Retained for manual triage with contextual observation (`decision=review`, `decision=deny`, or `medium+allow`). | 16 records |

Full per-record output (sorted by `asset`, `event_id`): `outputs/alerts_by_asset_detail.csv`.

---

## 5. Data Quality Findings

Full CSV: `outputs/data_quality_report.csv`

- **Clean checks (`PASS`):** `6` dictionary-matched columns, `0` missing/blank cells, `0` leading/trailing whitespace issues, `24` unique text `event_id` values matching `^EVENT-\d{4}$` in strict sequential order `EVENT-0001`–`EVENT-0024`, and `0` exact full-row duplicates.
- **Warnings (`WARN`):**
  - `DQ-09`: `1` identical non-ID attribute candidate group (`DUP-01`: `EVENT-0019` and `EVENT-0023`, both `LAB-01`, `Consultation`, `medium`, `configuration_change`, `review`). Not confirmed duplicates; both rows were **preserved**.
  - `DQ-10`: `2` contradictory `access_denied` + `allow` data anomaly / investigation candidates (`EVENT-0001`, `EVENT-0024`).
- **Analytical boundary (`INFO`):** `DQ-11` confirms `0` determinable confirmed false positives without external corroborating context.

---

## 6. What Can and Cannot Be Concluded

### Can be concluded
- Exact alert counts, shares, and cross-tabulations across `asset`, `service`, `severity`, `event_type`, and `decision`.
- Exact structural data-quality properties (completeness, whitespace cleanliness, ID uniqueness, sequential formatting, exact vs. non-ID duplicates).
- Which specific records warrant prioritized analyst triage under the explicitly documented heuristic rules above.

### Cannot be concluded
- Whether any record is a **confirmed false positive**, **true positive**, **benign**, or **malicious**.
- Who initiated any event, from which IP address, port, protocol, or host, or whether activity was internal or external.
- Exact timestamps, chronological order, burst behavior, or whether `EVENT-0019` and `EVENT-0023` were duplicate log entries vs. two separate events.
- Whether `configuration_change` or `login` events were approved by change management.
- Real-world security posture or compromise status of `LAB-01`, `LAB-02`, or `LAB-03`.

---

## 7. Assumptions & Limitations

1. **Synthetic practice case:** All data represents fictional SWYNEX practice values, not real network or customer records.
2. **Observed domain validation assumption:** Because `data-dictionary.csv` does not enumerate full allowed value sets, `src/analyze_logs.py` validates categorical fields against the domains observed in `practice-data.csv` by default (`--no-strict-domains` disables this if future legitimate inputs introduce new values).
3. **Missing learning guide PDF:** Not supplied in `task 2.zip`.
4. **Duplicate dictionary file:** `data-dictionary (1).csv` is byte-identical to `data-dictionary.csv`; both originals are preserved untouched.
5. **Missing telemetry & ground truth:** No timestamps, IPs, users, ports, protocols, rule IDs, change tickets, asset criticality, or confirmed disposition labels are provided.
6. **Small sample size (`n = 24`):** Insufficient for statistical inference or machine-learning false-positive modeling.

---

## 8. Validation Summary (`T01`–`T06`)

All 6 validation tests were executed via `python src/run_validations.py`. Full results: `outputs/validation_results.csv` and `evidence/validation_run.log`.

| Test ID | Test Case | Result | Key Observed Evidence |
|---|---|---|---|
| `T01` | Normal input | **PASS** | Exit code `0`; `24` rows preserved; `LAB-01=8`, `LAB-02=10`, `LAB-03=6`; all `6` original fields present; all `24` rows `unverified_insufficient_context`; `low_severity_allowed_review_candidate` = `3`; `0` unexpected tokens. |
| `T02` | Missing or empty input | **PASS** | Missing file exit `2` (`MISSING_INPUT`, no output dir); header-only CSV exit `2` (`EMPTY_DATA`, no output dir). |
| `T03` | Constraint violation | **PASS** | All `4` synthetic invalid fixtures (`missing_column`, `duplicate_event_id`, `blank_event_id`, `invalid_categorical`) rejected with exit `2` and zero output dirs. |
| `T04` | Identical non-ID attribute candidate detection | **PASS** | `EVENT-0019` and `EVENT-0023` retained (`24` total), tagged `is_non_id_duplicate=True`, `DUP-01`, `data_anomaly_candidate`, and explicitly marked not confirmed duplicates. |
| `T05` | Exact count and summary reconciliation | **PASS** | Independent recount matched `summary_by_asset.csv`, `7` fields in `summary_distributions.csv`, and `10` tables in `cross_tabs.csv` (`0` mismatches). |
| `T06` | Text ID preservation and original file hash immutability | **PASS** | Exact text IDs `EVENT-0001`–`EVENT-0024`; all `6` original fields match verbatim; `7/7` original files verified with `0` SHA-256 differences. |

> **Audit note:** On the initial execution of `src/run_validations.py`, `T06` caught a whitespace-splitting bug in `parse_baseline_hashes()` that truncated filenames containing spaces (`task 2.zip` and `data-dictionary (1).csv`). The parser was fixed to use a regex match and `T01`–`T06` were re-executed cleanly (`6/6 PASS`).
