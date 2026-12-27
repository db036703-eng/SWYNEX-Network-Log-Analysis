#!/usr/bin/env python3
"""
Task 2 - Validation Suite Runner (T01-T06)

Standard-library-only test runner that executes all six validation tests against
`src/analyze_logs.py` and the generated outputs, writes readable execution logs
to `evidence/validation_run.log`, and populates `outputs/validation_results.csv`
strictly from observed runtime results.

No test is marked PASS unless the observed runtime checks actually succeed.
"""

from __future__ import annotations

import csv
import datetime
import hashlib
import io
import platform
import re
import shutil
import sys
import tempfile
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Dict, List, Tuple

# Ensure src/ is importable regardless of invocation directory
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import analyze_logs  # noqa: E402

RAW_DIR = ROOT / "data" / "raw"
SYNTH_DIR = ROOT / "data" / "synthetic_test_inputs"
OUTPUTS_DIR = ROOT / "outputs"
EVIDENCE_DIR = ROOT / "evidence"
BASELINE_HASH_FILE = EVIDENCE_DIR / "input_hashes_before.txt"
AFTER_HASH_FILE = EVIDENCE_DIR / "input_hashes_after.txt"
VALIDATION_TEMPLATE = RAW_DIR / "validation-template.csv"
VALIDATION_RESULTS = OUTPUTS_DIR / "validation_results.csv"
VALIDATION_LOG = EVIDENCE_DIR / "validation_run.log"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def parse_baseline_hashes(manifest_path: Path) -> Dict[str, str]:
    hashes: Dict[str, str] = {}
    pattern = re.compile(r"^([0-9A-Fa-f]{64})\s+\d+\s+(.+)$")
    with manifest_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            match = pattern.match(line)
            if match:
                hashes[match.group(2).strip()] = match.group(1).upper()
    return hashes


def run_cli_capture(args: List[str]) -> Tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = analyze_logs.main(args)
    return rc, out_buf.getvalue().strip(), err_buf.getvalue().strip()


def read_csv_dicts(path: Path) -> List[Dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def main() -> int:
    log_lines: List[str] = []

    def log(msg: str) -> None:
        log_lines.append(msg)
        print(msg)

    log("============================================================")
    log("TASK 2 - VALIDATION SUITE EXECUTION LOG (T01-T06)")
    log("============================================================")
    log(f"Timestamp (local): {datetime.datetime.now().isoformat(timespec='seconds')}")
    log(f"Python version   : {platform.python_version()} (standard library only)")
    log(f"Project root     : {ROOT.as_posix()}")
    log("")

    # Read template titles for T01-T03 verbatim
    template_rows = read_csv_dicts(VALIDATION_TEMPLATE)
    template_names = {r["test_id"]: r["test_case"] for r in template_rows}

    results: List[Dict[str, str]] = []
    tmp_root = Path(tempfile.mkdtemp(prefix="task2_validation_"))
    try:
        # ------------------------------------------------------------------
        # T01 - Normal input (supplied practice-data.csv)
        # ------------------------------------------------------------------
        t01_expected = (
            "Exit code 0; 24 input rows preserved in outputs; asset counts "
            "LAB-01=8, LAB-02=10, LAB-03=6 (sum=24); all 6 original fields intact; "
            "all 24 rows have confirmed_fp_status=unverified_insufficient_context "
            "(confirmed_fp_count=0); low_severity_allowed_review_candidate count=3; "
            "every triage_label token belongs strictly to the approved label set."
        )
        t01_out_dir = tmp_root / "t01_out"
        rc1, stdout1, stderr1 = run_cli_capture(
            [
                "--input", str(RAW_DIR / "practice-data.csv"),
                "--dictionary", str(RAW_DIR / "data-dictionary.csv"),
                "--output-dir", str(t01_out_dir),
                "--log-file", str(tmp_root / "t01.log"),
            ]
        )
        t01_detail = read_csv_dicts(t01_out_dir / "alerts_by_asset_detail.csv") if rc1 == 0 else []
        t01_summary = read_csv_dicts(t01_out_dir / "summary_by_asset.csv") if rc1 == 0 else []
        asset_map = {r["asset"]: int(r["total_alerts"]) for r in t01_summary if r["asset"] != "TOTAL"}
        conf_fp_total = sum(1 for r in t01_detail if r["confirmed_fp_status"] == "confirmed_false_positive")
        unverified_status_all = len(t01_detail) == 24 and all(
            r["confirmed_fp_status"] == "unverified_insufficient_context" for r in t01_detail
        )
        lsa_ids = sorted(
            r["event_id"] for r in t01_detail if "low_severity_allowed_review_candidate" in r["triage_label"].split("|")
        )
        allowed_tokens = {
            "low_severity_allowed_review_candidate",
            "data_anomaly_candidate",
            "unverified_insufficient_context",
        }
        unexpected_tokens = sorted(
            {tok for r in t01_detail for tok in r["triage_label"].split("|") if tok not in allowed_tokens}
        )
        expected_cols = ["event_id", "asset", "service", "severity", "event_type", "decision"]
        cols_present = bool(t01_detail) and all(c in t01_detail[0] for c in expected_cols)
        t01_pass = (
            rc1 == 0
            and len(t01_detail) == 24
            and asset_map == {"LAB-01": 8, "LAB-02": 10, "LAB-03": 6}
            and sum(asset_map.values()) == 24
            and cols_present
            and conf_fp_total == 0
            and unverified_status_all
            and lsa_ids == ["EVENT-0001", "EVENT-0010", "EVENT-0015"]
            and len(unexpected_tokens) == 0
        )
        t01_observed = (
            f"Exit code={rc1}; output_rows={len(t01_detail)}; assets={asset_map}; "
            f"asset_sum={sum(asset_map.values())}; orig_6_cols_present={cols_present}; "
            f"all_confirmed_fp_status_unverified={unverified_status_all}; "
            f"confirmed_fp_count={conf_fp_total}; lsa_ids={lsa_ids}; unexpected_tokens={unexpected_tokens}."
        )
        t01_evidence = (
            "evidence/validation_run.log [T01]; evidence/analysis_run.log; "
            "outputs/alerts_by_asset_detail.csv; outputs/summary_by_asset.csv"
        )
        results.append(
            {
                "test_id": "T01",
                "test_case": template_names.get("T01", "Normal input"),
                "expected": t01_expected,
                "observed": t01_observed,
                "pass_fail": "PASS" if t01_pass else "FAIL",
                "evidence": t01_evidence,
            }
        )
        log("[T01] " + ("PASS" if t01_pass else "FAIL") + " - " + template_names.get("T01", "Normal input"))
        log(f"  Expected: {t01_expected}")
        log(f"  Observed: {t01_observed}")
        if stderr1:
            log(f"  Stderr  : {stderr1}")
        log("")

        # ------------------------------------------------------------------
        # T02 - Missing or empty input (missing path + header-only CSV)
        # ------------------------------------------------------------------
        t02_expected = (
            "Non-zero exit code (2) and explicit MISSING_INPUT error for non-existent file; "
            "non-zero exit code (2) and explicit EMPTY_DATA error for header-only synthetic CSV; "
            "no fabricated output rows."
        )
        missing_path = SYNTH_DIR / "DOES_NOT_EXIST_T02.csv"
        empty_path = SYNTH_DIR / "T02_empty_header_only.csv"
        t02a_out = tmp_root / "t02a_out"
        t02b_out = tmp_root / "t02b_out"
        rc2a, _, err2a = run_cli_capture(
            ["--input", str(missing_path), "--dictionary", str(RAW_DIR / "data-dictionary.csv"), "--output-dir", str(t02a_out), "--log-file", str(tmp_root / "t02a.log")]
        )
        rc2b, _, err2b = run_cli_capture(
            ["--input", str(empty_path), "--dictionary", str(RAW_DIR / "data-dictionary.csv"), "--output-dir", str(t02b_out), "--log-file", str(tmp_root / "t02b.log")]
        )
        t02_pass = (
            rc2a == 2 and "MISSING_INPUT" in err2a and not t02a_out.exists()
            and rc2b == 2 and "EMPTY_DATA" in err2b and not t02b_out.exists()
        )
        t02_observed = (
            f"Missing file: exit={rc2a}, has_MISSING_INPUT={'MISSING_INPUT' in err2a}, output_created={t02a_out.exists()}; "
            f"Header-only CSV: exit={rc2b}, has_EMPTY_DATA={'EMPTY_DATA' in err2b}, output_created={t02b_out.exists()}."
        )
        results.append(
            {
                "test_id": "T02",
                "test_case": template_names.get("T02", "Missing or empty input"),
                "expected": t02_expected,
                "observed": t02_observed,
                "pass_fail": "PASS" if t02_pass else "FAIL",
                "evidence": "evidence/validation_run.log [T02]; data/synthetic_test_inputs/T02_empty_header_only.csv",
            }
        )
        log("[T02] " + ("PASS" if t02_pass else "FAIL") + " - " + template_names.get("T02", "Missing or empty input"))
        log(f"  Expected: {t02_expected}")
        log(f"  Observed: {t02_observed}")
        log(f"  Case 2a stderr: {err2a.replace(chr(10), ' | ')}")
        log(f"  Case 2b stderr: {err2b.replace(chr(10), ' | ')}")
        log("")

        # ------------------------------------------------------------------
        # T03 - Constraint violation (missing col, dup ID, blank ID, bad domain)
        # ------------------------------------------------------------------
        t03_expected = (
            "All 4 synthetic invalid fixtures rejected with exit code 2, explicit error code "
            "(SCHEMA_MISMATCH / CONSTRAINT_VIOLATION), and zero output files generated."
        )
        t03_cases = [
            ("missing_column", SYNTH_DIR / "T03_missing_column.csv", "SCHEMA_MISMATCH", "decision"),
            ("duplicate_event_id", SYNTH_DIR / "T03_duplicate_event_id.csv", "CONSTRAINT_VIOLATION", "duplicate event_id"),
            ("blank_event_id", SYNTH_DIR / "T03_blank_event_id.csv", "CONSTRAINT_VIOLATION", "blank/empty value"),
            ("invalid_categorical", SYNTH_DIR / "T03_invalid_categorical.csv", "CONSTRAINT_VIOLATION", "invalid value"),
        ]
        t03_all_ok = True
        t03_obs_parts: List[str] = []
        t03_sublogs: List[str] = []
        for label, fpath, exp_code, exp_substr in t03_cases:
            sub_out = tmp_root / f"t03_{label}"
            rc, _, err = run_cli_capture(
                ["--input", str(fpath), "--dictionary", str(RAW_DIR / "data-dictionary.csv"), "--output-dir", str(sub_out), "--log-file", str(tmp_root / f"t03_{label}.log")]
            )
            ok = (rc == 2) and (exp_code in err) and (exp_substr in err) and (not sub_out.exists())
            if not ok:
                t03_all_ok = False
            t03_obs_parts.append(f"{label}(exit={rc},code_match={exp_code in err},msg_match={exp_substr in err},out={sub_out.exists()})")
            t03_sublogs.append(f"    {label}: {err.replace(chr(10), ' | ')}")
        t03_observed = "; ".join(t03_obs_parts)
        results.append(
            {
                "test_id": "T03",
                "test_case": template_names.get("T03", "Constraint violation"),
                "expected": t03_expected,
                "observed": t03_observed,
                "pass_fail": "PASS" if t03_all_ok else "FAIL",
                "evidence": (
                    "evidence/validation_run.log [T03]; data/synthetic_test_inputs/T03_*.csv "
                    "(missing_column, duplicate_event_id, blank_event_id, invalid_categorical)"
                ),
            }
        )
        log("[T03] " + ("PASS" if t03_all_ok else "FAIL") + " - " + template_names.get("T03", "Constraint violation"))
        log(f"  Expected: {t03_expected}")
        log(f"  Observed: {t03_observed}")
        for sl in t03_sublogs:
            log(sl)
        log("")

        # ------------------------------------------------------------------
        # T04 - Identical non-ID attribute candidate detection (EVENT-0019 & EVENT-0023)
        # ------------------------------------------------------------------
        t04_expected = (
            "EVENT-0019 and EVENT-0023 both retained (not dropped), flagged as identical "
            "non-ID attribute candidates (is_non_id_duplicate=True, duplicate_group=DUP-01, "
            "data_anomaly_candidate, NOT confirmed duplicates); no other rows flagged."
        )
        detail_main = read_csv_dicts(OUTPUTS_DIR / "alerts_by_asset_detail.csv")
        dup_rows = [r for r in detail_main if r["is_non_id_duplicate"] == "True"]
        dup_ids = sorted(r["event_id"] for r in dup_rows)
        dup_groups = sorted({r["duplicate_group"] for r in dup_rows})
        dup_labeled = all("data_anomaly_candidate" in r["triage_label"].split("|") for r in dup_rows)
        dup_not_confirmed = all("not a confirmed duplicate" in r["recommended_next_step"].lower() for r in dup_rows)
        t04_pass = (
            dup_ids == ["EVENT-0019", "EVENT-0023"]
            and dup_groups == ["DUP-01"]
            and dup_labeled
            and dup_not_confirmed
            and len(detail_main) == 24
        )
        t04_observed = (
            f"total_rows={len(detail_main)}; candidate_ids={dup_ids}; groups={dup_groups}; "
            f"all_tagged_data_anomaly_candidate={dup_labeled}; marked_not_confirmed_duplicate={dup_not_confirmed}."
        )
        results.append(
            {
                "test_id": "T04",
                "test_case": "Identical non-ID attribute candidate detection",
                "expected": t04_expected,
                "observed": t04_observed,
                "pass_fail": "PASS" if t04_pass else "FAIL",
                "evidence": "evidence/validation_run.log [T04]; outputs/alerts_by_asset_detail.csv; outputs/data_quality_report.csv [DQ-09]",
            }
        )
        log("[T04] " + ("PASS" if t04_pass else "FAIL") + " - Identical non-ID attribute candidate detection")
        log(f"  Expected: {t04_expected}")
        log(f"  Observed: {t04_observed}")
        log("")

        # ------------------------------------------------------------------
        # T05 - Exact reconciliation across summaries, distributions, cross-tabs
        # ------------------------------------------------------------------
        t05_expected = (
            "Independent recount directly from data/raw/practice-data.csv matches "
            "summary_by_asset.csv (TOTAL and per-asset), summary_distributions.csv "
            "(every field sums to 24), and cross_tabs.csv (every table sums to 24), "
            "and flagged_unique + unverified_only == total_alerts per asset."
        )
        raw_rows = read_csv_dicts(RAW_DIR / "practice-data.csv")
        summary_main = read_csv_dicts(OUTPUTS_DIR / "summary_by_asset.csv")
        dist_main = read_csv_dicts(OUTPUTS_DIR / "summary_distributions.csv")
        cross_main = read_csv_dicts(OUTPUTS_DIR / "cross_tabs.csv")

        mismatches: List[str] = []
        # Check summary_by_asset per-asset and TOTAL against raw_rows
        for srow in summary_main:
            a = srow["asset"]
            sub = raw_rows if a == "TOTAL" else [r for r in raw_rows if r["asset"] == a]
            checks = {
                "total_alerts": len(sub),
                "sev_high": sum(1 for r in sub if r["severity"] == "high"),
                "sev_medium": sum(1 for r in sub if r["severity"] == "medium"),
                "sev_low": sum(1 for r in sub if r["severity"] == "low"),
                "evt_access_denied": sum(1 for r in sub if r["event_type"] == "access_denied"),
                "evt_configuration_change": sum(1 for r in sub if r["event_type"] == "configuration_change"),
                "evt_login": sum(1 for r in sub if r["event_type"] == "login"),
                "dec_allow": sum(1 for r in sub if r["decision"] == "allow"),
                "dec_deny": sum(1 for r in sub if r["decision"] == "deny"),
                "dec_review": sum(1 for r in sub if r["decision"] == "review"),
                "svc_consultation": sum(1 for r in sub if r["service"] == "Consultation"),
                "svc_installation": sum(1 for r in sub if r["service"] == "Installation"),
                "svc_repair": sum(1 for r in sub if r["service"] == "Repair"),
            }
            for k, exp_v in checks.items():
                if int(srow[k]) != exp_v:
                    mismatches.append(f"summary_by_asset[{a}].{k}: got {srow[k]}, expected {exp_v}")
            if int(srow["flagged_unique_records"]) + int(srow["unverified_only_records"]) != int(srow["total_alerts"]):
                mismatches.append(f"summary_by_asset[{a}]: flagged_unique + unverified_only != total_alerts")
            if int(srow["confirmed_fp_count"]) != 0:
                mismatches.append(f"summary_by_asset[{a}]: confirmed_fp_count != 0")

        # Check summary_distributions sums & raw counts
        dist_fields_seen = sorted({r["field"] for r in dist_main})
        for f_name in dist_fields_seen:
            f_rows = [r for r in dist_main if r["field"] == f_name]
            f_sum = sum(int(r["count"]) for r in f_rows)
            if f_sum != len(raw_rows):
                mismatches.append(f"summary_distributions[{f_name}]: sum={f_sum} != {len(raw_rows)}")
            if f_name in ("asset", "service", "severity", "event_type", "decision"):
                raw_cnt = Counter(r[f_name] for r in raw_rows)
                out_cnt = {r["value"]: int(r["count"]) for r in f_rows}
                if out_cnt != dict(raw_cnt):
                    mismatches.append(f"summary_distributions[{f_name}]: {out_cnt} != {dict(raw_cnt)}")

        # Check cross_tabs table sums & exact counts
        tables_seen = sorted({r["table"] for r in cross_main})
        for tname in tables_seen:
            t_rows = [r for r in cross_main if r["table"] == tname]
            t_sum = sum(int(r["count"]) for r in t_rows)
            if t_sum != len(raw_rows):
                mismatches.append(f"cross_tabs[{tname}]: sum={t_sum} != {len(raw_rows)}")
            rf, cf = t_rows[0]["row_field"], t_rows[0]["col_field"]
            raw_pair = Counter((r[rf], r[cf]) for r in raw_rows)
            for tr in t_rows:
                if int(tr["count"]) != raw_pair[(tr["row_value"], tr["col_value"])]:
                    mismatches.append(f"cross_tabs[{tname}][{tr['row_value']},{tr['col_value']}]: mismatch")

        t05_pass = len(mismatches) == 0 and len(tables_seen) == 10 and len(dist_fields_seen) == 7
        t05_observed = (
            f"raw_rows={len(raw_rows)}; dist_fields_checked={len(dist_fields_seen)} (all sum to 24); "
            f"cross_tab_tables_checked={len(tables_seen)} (all sum to 24); mismatches={len(mismatches)}."
            + (f" Details: {mismatches}" if mismatches else "")
        )
        results.append(
            {
                "test_id": "T05",
                "test_case": "Exact count and summary reconciliation",
                "expected": t05_expected,
                "observed": t05_observed,
                "pass_fail": "PASS" if t05_pass else "FAIL",
                "evidence": (
                    "evidence/validation_run.log [T05]; outputs/summary_by_asset.csv; "
                    "outputs/summary_distributions.csv; outputs/cross_tabs.csv"
                ),
            }
        )
        log("[T05] " + ("PASS" if t05_pass else "FAIL") + " - Exact count and summary reconciliation")
        log(f"  Expected: {t05_expected}")
        log(f"  Observed: {t05_observed}")
        log("")

        # ------------------------------------------------------------------
        # T06 - event_id preserved as text & original file SHA-256 immutability
        # ------------------------------------------------------------------
        t06_expected = (
            "All 24 event_id values remain exact strings EVENT-0001..EVENT-0024; "
            "original 6 fields match practice-data.csv verbatim for every row; "
            "SHA-256 hashes of task 2.zip and all 6 data/raw/* files match pre-run baseline."
        )
        raw_by_id = {r["event_id"]: r for r in raw_rows}
        out_by_id = {r["event_id"]: r for r in detail_main}
        expected_ids = [f"EVENT-{i:04d}" for i in range(1, 25)]
        ids_exact = sorted(out_by_id.keys()) == expected_ids
        verbatim_match = all(
            out_by_id.get(eid, {}).get(c) == raw_by_id[eid][c]
            for eid in raw_by_id
            for c in ("event_id", "asset", "service", "severity", "event_type", "decision")
        )

        baseline_hashes = parse_baseline_hashes(BASELINE_HASH_FILE)
        after_lines = [
            "POST-EXECUTION INPUT SHA-256 MANIFEST (AFTER EXECUTION)",
            f"Generated (local): {datetime.datetime.now().isoformat(timespec='seconds')}",
            "",
        ]
        hash_diffs: List[str] = []
        for rel_path, base_sha in sorted(baseline_hashes.items()):
            full_p = ROOT / rel_path
            if not full_p.exists():
                hash_diffs.append(f"MISSING: {rel_path}")
                after_lines.append(f"MISSING                                                           -  {rel_path}")
            else:
                cur_sha = sha256_file(full_p)
                status_tag = "OK" if cur_sha == base_sha else "MODIFIED"
                if cur_sha != base_sha:
                    hash_diffs.append(f"MODIFIED: {rel_path}")
                after_lines.append(f"{cur_sha}  {full_p.stat().st_size:>10}  {rel_path}  [{status_tag}]")

        after_lines.append("")
        after_lines.append(f"FILES VERIFIED: {len(baseline_hashes)} | DIFFERENCES: {len(hash_diffs)}")
        AFTER_HASH_FILE.parent.mkdir(parents=True, exist_ok=True)
        with AFTER_HASH_FILE.open("w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(after_lines) + "\n")

        t06_pass = ids_exact and verbatim_match and len(baseline_hashes) == 7 and len(hash_diffs) == 0
        t06_observed = (
            f"ids_exact_EVENT-0001_to_0024={ids_exact}; all_6_orig_fields_verbatim={verbatim_match}; "
            f"files_hashed={len(baseline_hashes)}; hash_differences={len(hash_diffs)}."
            + (f" Diffs: {hash_diffs}" if hash_diffs else "")
        )
        results.append(
            {
                "test_id": "T06",
                "test_case": "Text ID preservation and original file hash immutability",
                "expected": t06_expected,
                "observed": t06_observed,
                "pass_fail": "PASS" if t06_pass else "FAIL",
                "evidence": (
                    "evidence/validation_run.log [T06]; evidence/input_hashes_before.txt; "
                    "evidence/input_hashes_after.txt; outputs/alerts_by_asset_detail.csv"
                ),
            }
        )
        log("[T06] " + ("PASS" if t06_pass else "FAIL") + " - Text ID preservation and original file hash immutability")
        log(f"  Expected: {t06_expected}")
        log(f"  Observed: {t06_observed}")
        log("")

    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    # Write populated validation_results.csv (exact template columns)
    OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    with VALIDATION_RESULTS.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=("test_id", "test_case", "expected", "observed", "pass_fail", "evidence")
        )
        writer.writeheader()
        for row in results:
            writer.writerow(row)

    passed = sum(1 for r in results if r["pass_fail"] == "PASS")
    failed = len(results) - passed
    log("============================================================")
    log(f"TOTAL TESTS: {len(results)} | PASSED: {passed} | FAILED: {failed}")
    log(f"RESULTS CSV: {VALIDATION_RESULTS.relative_to(ROOT).as_posix()}")
    log("============================================================")

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    with VALIDATION_LOG.open("w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(log_lines) + "\n")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
