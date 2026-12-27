#!/usr/bin/env python3
"""
Task 2 - Analyze Supplied Network Logs (SWYNEX Technologies Security Analyst Internship)

Standard-library-only, reproducible analysis pipeline for the fictional practice
dataset `data/raw/practice-data.csv`.

CRITICAL ANALYTICAL PRINCIPLE:
- Original fields are preserved verbatim; `event_id` is strictly kept as text.
- No benign/malicious or confirmed false-positive labels are fabricated.
- Heuristic rules only emit transparent triage candidate flags (NOT confirmed
  security verdicts):
    - `low_severity_allowed_review_candidate` (note: `severity=low AND decision=allow`
      does NOT establish a false positive; it only marks records for review)
    - `data_anomaly_candidate` (e.g., `access_denied + allow`, `high + allow`, or
      identical non-ID attribute candidate tuples — not confirmed duplicates)
    - `unverified_insufficient_context`
- `confirmed_fp_status` is explicitly `unverified_insufficient_context` for every
  supplied record because external corroborating context (timestamps, IPs, users,
  change tickets, ground-truth labels) is absent.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import os
import platform
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# Observed categorical domains derived from the supplied `practice-data.csv`.
# Note: `data-dictionary.csv` marks these as "fictional practice value" without
# enumerating allowed domains; enforcing these observed domains is documented as
# an explicit assumption in README.md and docs/ANALYSIS_REPORT.md.
OBSERVED_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "asset": ("LAB-01", "LAB-02", "LAB-03"),
    "service": ("Consultation", "Installation", "Repair"),
    "severity": ("high", "medium", "low"),
    "event_type": ("access_denied", "configuration_change", "login"),
    "decision": ("allow", "deny", "review"),
}

REQUIRED_FALLBACK_FIELDS: Tuple[str, ...] = (
    "event_id",
    "asset",
    "service",
    "severity",
    "event_type",
    "decision",
)

EVENT_ID_PATTERN = re.compile(r"^EVENT-\d{4}$")


class ValidationError(Exception):
    """Raised when an input dataset fails schema, emptiness, or integrity checks."""

    def __init__(self, code: str, message: str, details: Optional[List[str]] = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or []


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def load_expected_fields(dictionary_path: Path) -> List[str]:
    if not dictionary_path.exists():
        raise ValidationError("MISSING_DICTIONARY", f"Data dictionary not found: {dictionary_path}")
    with dictionary_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "field" not in reader.fieldnames:
            raise ValidationError(
                "INVALID_DICTIONARY",
                f"Data dictionary missing required 'field' column: {dictionary_path}",
            )
        fields = [row["field"].strip() for row in reader if row.get("field", "").strip()]
    if not fields:
        raise ValidationError("EMPTY_DICTIONARY", f"Data dictionary contains no field definitions: {dictionary_path}")
    return fields


def load_and_validate_csv(
    input_path: Path,
    expected_fields: Sequence[str],
    strict_domains: bool = True,
) -> Tuple[List[Dict[str, str]], List[str]]:
    """Load CSV preserving every value as text; fail explicitly on constraint violations."""
    if not input_path.exists():
        raise ValidationError("MISSING_INPUT", f"Input file does not exist: {input_path}")
    if input_path.is_dir():
        raise ValidationError("INVALID_INPUT_PATH", f"Input path is a directory, not a file: {input_path}")
    if input_path.stat().st_size == 0:
        raise ValidationError("EMPTY_INPUT", f"Input file is 0 bytes (empty): {input_path}")

    with input_path.open("r", encoding="utf-8-sig", newline="") as f:
        raw_rows = list(csv.reader(f))

    if not raw_rows:
        raise ValidationError("EMPTY_INPUT", f"Input file contains no rows: {input_path}")

    header = raw_rows[0]
    if header == [] or all(cell.strip() == "" for cell in header):
        raise ValidationError("MISSING_HEADER", f"Input file has an empty header row: {input_path}")

    # Check header schema strictly against data dictionary
    expected_list = list(expected_fields)
    missing_cols = [c for c in expected_list if c not in header]
    extra_cols = [c for c in header if c not in expected_list]
    dup_header_cols = [c for c, cnt in Counter(header).items() if cnt > 1]
    if missing_cols or extra_cols or dup_header_cols:
        details = []
        if missing_cols:
            details.append(f"missing_columns={missing_cols}")
        if extra_cols:
            details.append(f"unexpected_columns={extra_cols}")
        if dup_header_cols:
            details.append(f"duplicate_columns={dup_header_cols}")
        raise ValidationError(
            "SCHEMA_MISMATCH",
            f"Header mismatch against data dictionary: {'; '.join(details)}",
            details,
        )

    data_rows = raw_rows[1:]
    if not data_rows:
        raise ValidationError(
            "EMPTY_DATA",
            f"Input file contains header row only and 0 data rows: {input_path}",
        )

    records: List[Dict[str, str]] = []
    violations: List[str] = []
    seen_ids: Dict[str, int] = {}

    for idx, row in enumerate(data_rows, start=2):  # 1-based file line number
        if len(row) != len(header):
            violations.append(
                f"line {idx}: expected {len(header)} fields, found {len(row)}"
            )
            continue

        rec = {col: row[pos] for pos, col in enumerate(header)}

        # Blank or whitespace checks
        for col in expected_list:
            val = rec[col]
            if val == "" or val.strip() == "":
                violations.append(f"line {idx}: blank/empty value in required field '{col}'")
            elif val != val.strip():
                violations.append(
                    f"line {idx}: leading/trailing whitespace in field '{col}' ({val!r})"
                )

        # Unique event_id check
        eid = rec["event_id"]
        if eid.strip() != "":
            if eid in seen_ids:
                violations.append(
                    f"line {idx}: duplicate event_id '{eid}' (first seen on line {seen_ids[eid]})"
                )
            else:
                seen_ids[eid] = idx

        # Domain checks (if enabled)
        if strict_domains:
            for col, allowed in OBSERVED_DOMAINS.items():
                val = rec[col]
                if val.strip() != "" and val not in allowed:
                    violations.append(
                        f"line {idx}: invalid value '{val}' in '{col}' (allowed: {list(allowed)})"
                    )

        records.append(rec)

    if violations:
        raise ValidationError(
            "CONSTRAINT_VIOLATION",
            f"Found {len(violations)} constraint violation(s) in {input_path}",
            violations,
        )

    return records, header


def identify_non_id_duplicates(
    records: Sequence[Dict[str, str]],
    non_id_fields: Sequence[str],
) -> Tuple[Dict[str, str], List[Tuple[str, List[str], Tuple[str, ...]]]]:
    """Return mapping event_id -> duplicate_group and group summaries (non-ID identical rows)."""
    groups: Dict[Tuple[str, ...], List[str]] = defaultdict(list)
    for rec in records:
        key = tuple(rec[c] for c in non_id_fields)
        groups[key].append(rec["event_id"])

    id_to_group: Dict[str, str] = {}
    group_summaries: List[Tuple[str, List[str], Tuple[str, ...]]] = []
    grp_num = 1
    for key, eids in sorted(groups.items(), key=lambda kv: sorted(kv[1])[0]):
        if len(eids) > 1:
            glabel = f"DUP-{grp_num:02d}"
            grp_num += 1
            sorted_eids = sorted(eids)
            for eid in sorted_eids:
                id_to_group[eid] = glabel
            group_summaries.append((glabel, sorted_eids, key))
    return id_to_group, group_summaries


def classify_record(rec: Dict[str, str], duplicate_group: str) -> Dict[str, str]:
    """
    Apply transparent, documented heuristic triage rules WITHOUT fabricating
    confirmed false-positive, benign, or malicious verdicts.
    """
    labels: List[str] = []
    reasons: List[str] = []
    next_steps: List[str] = []

    sev = rec["severity"]
    evt = rec["event_type"]
    dec = rec["decision"]

    # Rule LR-01: Low severity paired with allow decision -> review candidate only
    # (does NOT establish a false positive without corroborating evidence)
    if sev == "low" and dec == "allow":
        labels.append("low_severity_allowed_review_candidate")
        reasons.append("rule_LR01_low_severity_with_allow")
        next_steps.append(
            "Review context for low-severity allowed event (does not establish false positive without corroborating evidence)"
        )

    # Rule AN-01: access_denied event paired with allow decision -> data anomaly / investigation candidate
    if evt == "access_denied" and dec == "allow":
        labels.append("data_anomaly_candidate")
        reasons.append("rule_AN01_access_denied_with_allow")
        next_steps.append("Investigate raw access control logs and policy rule order for access_denied + allow data anomaly")

    # Rule AN-02: high severity paired with allow decision -> data anomaly / priority review candidate
    if sev == "high" and dec == "allow":
        labels.append("data_anomaly_candidate")
        reasons.append("rule_AN02_high_severity_with_allow")
        next_steps.append("Confirm authorization/change ticket and inspect source/user telemetry for high-severity allow event")

    # Rule AN-03: identical non-ID attribute tuple -> candidate only, NOT confirmed duplicate
    if duplicate_group:
        labels.append("data_anomaly_candidate")
        reasons.append(f"rule_AN03_identical_non_id_attributes_candidate_{duplicate_group}")
        next_steps.append(
            "Correlate timestamps, user IDs, and source IPs to determine whether identical non-ID attributes reflect separate events or duplicate logging (not a confirmed duplicate)"
        )

    # Contextual notes (non-verdict observations)
    if dec == "review":
        reasons.append("context_decision_is_review")
        if not next_steps:
            next_steps.append("Gather missing context (timestamp, user, IP, ticket) to complete pending manual review")
    elif dec == "deny":
        reasons.append("context_decision_is_deny")
        if not next_steps:
            next_steps.append("Confirm whether denied action was expected policy enforcement or unauthorized attempt")
    elif not reasons:
        reasons.append(f"context_{sev}_severity_with_{dec}")
        next_steps.append("Collect corroborating telemetry before classifying event disposition")

    # Deduplicate labels preserving order
    unique_labels: List[str] = []
    for lbl in labels:
        if lbl not in unique_labels:
            unique_labels.append(lbl)

    triage_label = "|".join(unique_labels) if unique_labels else "unverified_insufficient_context"

    return {
        "triage_label": triage_label,
        "triage_reasons": "; ".join(reasons),
        "confirmed_fp_status": "unverified_insufficient_context",
        "recommended_next_step": "; ".join(next_steps),
    }


def write_csv(path: Path, fieldnames: Sequence[str], rows: Sequence[Dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def run_analysis(
    input_path: Path,
    dictionary_path: Path,
    output_dir: Path,
    log_file: Optional[Path] = None,
    strict_domains: bool = True,
) -> Dict[str, object]:
    log_lines: List[str] = []

    def log(msg: str) -> None:
        log_lines.append(msg)
        print(msg)

    timestamp = datetime.datetime.now().isoformat(timespec="seconds")
    log("============================================================")
    log("TASK 2 - NETWORK LOG ANALYSIS EXECUTION LOG")
    log("============================================================")
    log(f"Timestamp (local): {timestamp}")
    log(f"Python version   : {platform.python_version()} (standard library only)")
    log(f"Input file       : {input_path.as_posix()}")
    log(f"Dictionary file  : {dictionary_path.as_posix()}")
    log(f"Output directory : {output_dir.as_posix()}")
    log(f"Strict domains   : {strict_domains}")

    expected_fields = load_expected_fields(dictionary_path)
    non_id_fields = [c for c in expected_fields if c != "event_id"]

    input_sha = sha256_file(input_path) if input_path.exists() and input_path.is_file() else "N/A"
    dict_sha = sha256_file(dictionary_path) if dictionary_path.exists() and dictionary_path.is_file() else "N/A"
    log(f"Input SHA-256    : {input_sha}")
    log(f"Dict SHA-256     : {dict_sha}")
    log(f"Expected fields  : {expected_fields}")

    records, _ = load_and_validate_csv(input_path, expected_fields, strict_domains=strict_domains)
    total = len(records)
    log(f"Records loaded   : {total} (all passed schema & constraint checks)")

    # Duplicate checks
    full_row_tuples = [tuple(rec[c] for c in expected_fields) for rec in records]
    exact_full_dups = total - len(set(full_row_tuples))
    id_to_group, dup_groups = identify_non_id_duplicates(records, non_id_fields)
    non_id_dup_extra_rows = sum(len(eids) - 1 for _, eids, _ in dup_groups)
    non_id_dup_affected_rows = sum(len(eids) for _, eids, _ in dup_groups)

    # Event ID format and sequence check (informational quality check)
    eid_list = [r["event_id"] for r in records]
    eid_pattern_ok = all(EVENT_ID_PATTERN.match(e) for e in eid_list)
    expected_seq = [f"EVENT-{i:04d}" for i in range(1, total + 1)]
    eid_sequential_ok = eid_list == expected_seq

    # Enrich records with transparent triage labels (never modifying original field values)
    detail_rows: List[Dict[str, str]] = []
    for rec in sorted(records, key=lambda r: (r["asset"], r["event_id"])):
        grp = id_to_group.get(rec["event_id"], "")
        triage = classify_record(rec, grp)
        out_row: Dict[str, str] = {c: rec[c] for c in expected_fields}
        out_row.update(
            {
                "is_non_id_duplicate": "True" if grp else "False",
                "duplicate_group": grp,
                "triage_label": triage["triage_label"],
                "triage_reasons": triage["triage_reasons"],
                "confirmed_fp_status": triage["confirmed_fp_status"],
                "recommended_next_step": triage["recommended_next_step"],
            }
        )
        detail_rows.append(out_row)

    detail_fields = list(expected_fields) + [
        "is_non_id_duplicate",
        "duplicate_group",
        "triage_label",
        "triage_reasons",
        "confirmed_fp_status",
        "recommended_next_step",
    ]
    write_csv(output_dir / "alerts_by_asset_detail.csv", detail_fields, detail_rows)

    # Group by asset summary
    assets = sorted({r["asset"] for r in detail_rows})
    asset_summary_rows: List[Dict[str, object]] = []

    def build_summary_row(label: str, subset: Sequence[Dict[str, str]]) -> Dict[str, object]:
        n = len(subset)
        low_sev_allowed = sum(
            1 for r in subset if "low_severity_allowed_review_candidate" in r["triage_label"].split("|")
        )
        data_anom = sum(1 for r in subset if "data_anomaly_candidate" in r["triage_label"].split("|"))
        flagged_unique = sum(1 for r in subset if r["triage_label"] != "unverified_insufficient_context")
        unver_only = sum(1 for r in subset if r["triage_label"] == "unverified_insufficient_context")
        non_id_dup_cnt = sum(1 for r in subset if r["is_non_id_duplicate"] == "True")
        conf_fp = sum(1 for r in subset if r["confirmed_fp_status"] == "confirmed_false_positive")
        return {
            "asset": label,
            "total_alerts": n,
            "pct_of_total": f"{(n / total * 100):.2f}",
            "sev_high": sum(1 for r in subset if r["severity"] == "high"),
            "sev_medium": sum(1 for r in subset if r["severity"] == "medium"),
            "sev_low": sum(1 for r in subset if r["severity"] == "low"),
            "evt_access_denied": sum(1 for r in subset if r["event_type"] == "access_denied"),
            "evt_configuration_change": sum(1 for r in subset if r["event_type"] == "configuration_change"),
            "evt_login": sum(1 for r in subset if r["event_type"] == "login"),
            "dec_allow": sum(1 for r in subset if r["decision"] == "allow"),
            "dec_deny": sum(1 for r in subset if r["decision"] == "deny"),
            "dec_review": sum(1 for r in subset if r["decision"] == "review"),
            "svc_consultation": sum(1 for r in subset if r["service"] == "Consultation"),
            "svc_installation": sum(1 for r in subset if r["service"] == "Installation"),
            "svc_repair": sum(1 for r in subset if r["service"] == "Repair"),
            "low_severity_allowed_review_candidate_flags": low_sev_allowed,
            "data_anomaly_candidate_flags": data_anom,
            "flagged_unique_records": flagged_unique,
            "unverified_only_records": unver_only,
            "identical_non_id_candidate_records": non_id_dup_cnt,
            "confirmed_fp_count": conf_fp,
        }

    for asset in assets:
        subset = [r for r in detail_rows if r["asset"] == asset]
        asset_summary_rows.append(build_summary_row(asset, subset))
    asset_summary_rows.append(build_summary_row("TOTAL", detail_rows))

    asset_summary_fields = list(asset_summary_rows[0].keys())
    write_csv(output_dir / "summary_by_asset.csv", asset_summary_fields, asset_summary_rows)

    # Single-field distributions
    dist_rows: List[Dict[str, object]] = []
    for col in ("asset", "service", "severity", "event_type", "decision", "triage_label", "confirmed_fp_status"):
        cnt = Counter(r[col] for r in detail_rows)
        for val, count in sorted(cnt.items()):
            dist_rows.append(
                {
                    "field": col,
                    "value": val,
                    "count": count,
                    "pct_of_total": f"{(count / total * 100):.2f}",
                }
            )
    write_csv(output_dir / "summary_distributions.csv", ("field", "value", "count", "pct_of_total"), dist_rows)

    # Cross-tabulations
    cross_pairs = [
        ("asset", "severity"),
        ("asset", "event_type"),
        ("asset", "decision"),
        ("asset", "service"),
        ("severity", "decision"),
        ("event_type", "decision"),
        ("service", "decision"),
        ("severity", "event_type"),
        ("service", "severity"),
        ("service", "event_type"),
    ]
    cross_rows: List[Dict[str, object]] = []
    for rf, cf in cross_pairs:
        rvals = sorted({r[rf] for r in detail_rows})
        cvals = sorted({r[cf] for r in detail_rows})
        cnt = Counter((r[rf], r[cf]) for r in detail_rows)
        for rv in rvals:
            for cv in cvals:
                c = cnt[(rv, cv)]
                cross_rows.append(
                    {
                        "table": f"{rf}_x_{cf}",
                        "row_field": rf,
                        "row_value": rv,
                        "col_field": cf,
                        "col_value": cv,
                        "count": c,
                        "pct_of_total": f"{(c / total * 100):.2f}",
                    }
                )
    write_csv(
        output_dir / "cross_tabs.csv",
        ("table", "row_field", "row_value", "col_field", "col_value", "count", "pct_of_total"),
        cross_rows,
    )

    # Data quality report
    dup_desc = (
        "; ".join(f"{g}: {','.join(eids)} {dict(zip(non_id_fields, key))}" for g, eids, key in dup_groups)
        if dup_groups
        else "None"
    )
    dq_rows: List[Dict[str, object]] = [
        {"check_id": "DQ-01", "check_name": "Record count", "status": "INFO", "count_or_value": total, "details": "Total valid data rows read (excluding header)"},
        {"check_id": "DQ-02", "check_name": "Column count matches dictionary", "status": "PASS", "count_or_value": len(expected_fields), "details": f"Fields: {', '.join(expected_fields)}"},
        {"check_id": "DQ-03", "check_name": "Missing or blank cells", "status": "PASS", "count_or_value": 0, "details": "Zero blank/empty values across all rows and columns"},
        {"check_id": "DQ-04", "check_name": "Leading/trailing whitespace issues", "status": "PASS", "count_or_value": 0, "details": "Zero whitespace-padded values across all rows and columns"},
        {"check_id": "DQ-05", "check_name": "Unique event_id integrity", "status": "PASS", "count_or_value": len(set(eid_list)), "details": "All event_id values are unique and preserved as text"},
        {"check_id": "DQ-06", "check_name": "event_id format (EVENT-####)", "status": "PASS" if eid_pattern_ok else "WARN", "count_or_value": str(eid_pattern_ok), "details": f"All event_id values match ^EVENT-\\d{{4}}$: {eid_pattern_ok}"},
        {"check_id": "DQ-07", "check_name": "event_id sequential order", "status": "PASS" if eid_sequential_ok else "WARN", "count_or_value": str(eid_sequential_ok), "details": f"Matches EVENT-0001..EVENT-{total:04d} in input order: {eid_sequential_ok}"},
        {"check_id": "DQ-08", "check_name": "Exact full-row duplicates", "status": "PASS" if exact_full_dups == 0 else "WARN", "count_or_value": exact_full_dups, "details": "Duplicate rows across all 6 fields including event_id"},
        {"check_id": "DQ-09", "check_name": "Identical non-ID attribute candidates (not confirmed duplicates)", "status": "WARN" if dup_groups else "PASS", "count_or_value": f"{len(dup_groups)} group(s) / {non_id_dup_affected_rows} rows ({non_id_dup_extra_rows} extra)", "details": f"Candidate only (not confirmed duplicate; timestamps/users/IPs absent): {dup_desc}"},
        {"check_id": "DQ-10", "check_name": "Contradictory access_denied + allow (data anomaly / investigation candidates)", "status": "WARN", "count_or_value": sum(1 for r in detail_rows if r["event_type"] == "access_denied" and r["decision"] == "allow"), "details": "Events: " + (", ".join(r["event_id"] for r in detail_rows if r["event_type"] == "access_denied" and r["decision"] == "allow") or "None")},
        {"check_id": "DQ-11", "check_name": "Confirmed false positives determinable", "status": "INFO", "count_or_value": 0, "details": "No ground truth, IP, timestamp, user, or change-ticket context supplied; all 24 records remain unverified_insufficient_context"},
    ]
    write_csv(
        output_dir / "data_quality_report.csv",
        ("check_id", "check_name", "status", "count_or_value", "details"),
        dq_rows,
    )

    # Reconciliation summary in log
    total_row = asset_summary_rows[-1]
    log("")
    log("SUMMARY BY ASSET:")
    for row in asset_summary_rows:
        log(
            f"  {row['asset']:>6}: total={row['total_alerts']:>2} ({row['pct_of_total']:>6}%), "
            f"sev[H/M/L]={row['sev_high']}/{row['sev_medium']}/{row['sev_low']}, "
            f"evt[AD/CC/LG]={row['evt_access_denied']}/{row['evt_configuration_change']}/{row['evt_login']}, "
            f"dec[A/D/R]={row['dec_allow']}/{row['dec_deny']}/{row['dec_review']}, "
            f"flags[LSA={row['low_severity_allowed_review_candidate_flags']},AN={row['data_anomaly_candidate_flags']},Uniq={row['flagged_unique_records']},UnvOnly={row['unverified_only_records']},ConfFP={row['confirmed_fp_count']}]"
        )
    log("")
    log(f"IDENTICAL NON-ID CANDIDATES (NOT CONFIRMED DUPLICATES): {dup_desc}")
    log(f"RECONCILIATION   : sum(asset totals)={sum(int(r['total_alerts']) for r in asset_summary_rows[:-1])} == {total_row['total_alerts']} == input rows ({total})")
    log("OUTPUT FILES WRITTEN:")
    for fname in (
        "alerts_by_asset_detail.csv",
        "summary_by_asset.csv",
        "summary_distributions.csv",
        "cross_tabs.csv",
        "data_quality_report.csv",
    ):
        fpath = output_dir / fname
        log(f"  - {fpath.as_posix()} ({fpath.stat().st_size} bytes)")
    log("STATUS: COMPLETED SUCCESSFULLY")

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with log_file.open("w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(log_lines) + "\n")

    return {
        "total_records": total,
        "assets": assets,
        "asset_summary": asset_summary_rows,
        "dup_groups": dup_groups,
        "detail_rows": detail_rows,
        "input_sha256": input_sha,
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Task 2 - Analyze supplied network logs (stdlib only).")
    parser.add_argument("--input", default="data/raw/practice-data.csv", help="Path to input CSV.")
    parser.add_argument("--dictionary", default="data/raw/data-dictionary.csv", help="Path to data dictionary CSV.")
    parser.add_argument("--output-dir", default="outputs", help="Directory for output CSVs.")
    parser.add_argument("--log-file", default="evidence/analysis_run.log", help="Path to write execution log.")
    parser.add_argument(
        "--no-strict-domains",
        action="store_true",
        help="Disable validation against the observed categorical domains.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        run_analysis(
            input_path=Path(args.input),
            dictionary_path=Path(args.dictionary),
            output_dir=Path(args.output_dir),
            log_file=Path(args.log_file) if args.log_file else None,
            strict_domains=not args.no_strict_domains,
        )
        return 0
    except ValidationError as exc:
        err_lines = [
            "============================================================",
            "TASK 2 - NETWORK LOG ANALYSIS VALIDATION FAILURE",
            "============================================================",
            f"Error code : {exc.code}",
            f"Message    : {exc.message}",
        ]
        for d in exc.details:
            err_lines.append(f"  - {d}")
        msg = "\n".join(err_lines)
        print(msg, file=sys.stderr)
        if args.log_file:
            log_path = Path(args.log_file)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("w", encoding="utf-8", newline="\n") as f:
                f.write(msg + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
