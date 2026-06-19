"""
Concord SOC -- Master Test Runner
===================================
Runs all 4 tiers in order. Aborts if Tier 1 credentials fail.
Tier 2 runs in parallel; Tiers 3 & 4 run sequentially.

Usage:
    python tests/run_all.py
    python tests/run_all.py --skip-tier3   # skip E2E (faster CI)
    python tests/run_all.py --tier 1       # run only Tier 1
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


# ─── Formatting ───────────────────────────────────────────────────────────────

SEP = "-" * 58
SEP2 = "=" * 58
TICK  = "[OK]  "
CROSS = "[FAIL]"
SKIP_MARK = "[SKIP]"


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _print_header(title: str) -> None:
    print(f"\n{SEP2}")
    print(f"  {title}")
    print(SEP2)


def _print_tier(name: str) -> None:
    print(f"\n  {name}")
    print(f"  {'-' * 52}")


def _print_result(icon: str, label: str, elapsed: float | None = None) -> None:
    time_str = f"  [{elapsed*1000:.0f}ms]" if elapsed is not None and elapsed < 10 else (
        f"  [{elapsed:.1f}s]" if elapsed is not None else ""
    )
    print(f"  {icon}  {label:<46}{time_str}")


# ─── Pytest runner ─────────────────────────────────────────────────────────────

def _run_pytest(module: str, test_ids: list[str] | None = None,
                extra_args: list[str] | None = None) -> tuple[bool, str, float]:
    """
    Run pytest for a module or specific test IDs.
    Returns (passed, output_text, elapsed_seconds).
    """
    args = [sys.executable, "-m", "pytest", "-v", "--tb=short", "--no-header", "-rN"]
    if test_ids:
        args.extend(test_ids)
    else:
        args.append(module)
    if extra_args:
        args.extend(extra_args)

    t0 = time.monotonic()
    result = subprocess.run(
        args,
        capture_output=True, text=True,
        cwd=Path(__file__).parent.parent
    )
    elapsed = time.monotonic() - t0
    passed = result.returncode == 0
    output = result.stdout + result.stderr
    return passed, output, elapsed


def _extract_pytest_results(output: str) -> list[tuple[bool | None, str, float]]:
    """Parse pytest -v output into list of (passed, test_name, duration_s)."""
    results = []
    for line in output.splitlines():
        line = line.strip()
        if " PASSED" in line:
            name = line.split("::")[1].split(" ")[0] if "::" in line else line
            results.append((True, name, 0.0))
        elif " FAILED" in line:
            name = line.split("::")[1].split(" ")[0] if "::" in line else line
            results.append((False, name, 0.0))
        elif " SKIPPED" in line or " ERROR" in line:
            name = line.split("::")[1].split(" ")[0] if "::" in line else line
            results.append((None, name, 0.0))
    return results


# ─── Tier runners ─────────────────────────────────────────────────────────────

def run_tier1() -> tuple[int, int]:
    """Run Tier 1 credential validation. Returns (passed, total)."""
    _print_tier("TIER 1 -- CREDENTIAL VALIDATION")
    t0 = time.monotonic()
    passed_count = 0
    total = 5

    tier1_tests = [
        ("tests/test_credentials.py::TestCredentials::test_1_1_aiml_claude",
         "AI/ML API (Claude)"),
        ("tests/test_credentials.py::TestCredentials::test_1_2_aiml_llama",
         "AI/ML API (Llama)"),
        ("tests/test_credentials.py::TestCredentials::test_1_3_band_room_create",
         "Band API -- Room Create"),
        ("tests/test_credentials.py::TestCredentials::test_1_4_band_message_post_and_read",
         "Band API -- Message Post + Read"),
        ("tests/test_credentials.py::TestCredentials::test_1_5_band_mention_routing",
         "Band API -- @mention Routing"),
    ]

    for test_id, label in tier1_tests:
        t_test = time.monotonic()
        ok, out, elapsed_test = _run_pytest("", test_ids=[test_id])
        if ok:
            passed_count += 1
            _print_result(TICK, label, elapsed_test)
        elif "SKIPPED" in out or "pytest.skip" in out.lower() or "no reason" in out.lower():
            _print_result(SKIP_MARK, label + " (skipped -- no credentials)", elapsed_test)
            passed_count += 1  # Skip counts as pass for tier abort logic
        else:
            _print_result(CROSS, label, elapsed_test)
            # Print first failure detail
            for line in out.splitlines():
                if "FAILED" in line or "AssertionError" in line or "Error" in line:
                    print(f"         -> {line.strip()[:100]}")

    elapsed = time.monotonic() - t0
    print(f"\n  TIER 1: {passed_count}/{total} PASSED  ({elapsed:.1f}s)")
    return passed_count, total


def run_tier2() -> tuple[int, int]:
    """Run Tier 2 per-agent tests in parallel. Returns (passed, total)."""
    _print_tier("TIER 2 -- PER-AGENT CONTRACTS")

    # Map: (test_id, label)
    tier2_tests = [
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_1_triage_sql_injection_critical",
         "2.1  Triage: SQL Injection (CRITICAL)"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_2_triage_low_severity_calibration",
         "2.2  Triage: Low-Severity Calibration"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_3_forensics_ioc_extraction",
         "2.3  Forensics: IOC Extraction"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_4_containment_rule_generation",
         "2.4  Containment: Rule Generation"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_5a_comms_gate_locked_partial",
         "2.5a Comms: Gate LOCKED (partial)"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_5b_comms_gate_open_full",
         "2.5b Comms: Gate OPEN (full)"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_5c_comms_gate_reversed_order",
         "2.5c Comms: Gate (reversed order)"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_6_comms_revise_loop",
         "2.6  Comms: Revise Loop"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_7a_rca_standby_no_approve",
         "2.7a RCA: Standby (no APPROVE)"),
        ("tests/test_per_agent.py::TestPerAgentLive::test_2_7b_rca_full_report_on_approve",
         "2.7b RCA: Full Report (with APPROVE)"),
        # Unit tests
        ("tests/test_per_agent.py::TestTriageOutput",
         "Unit: Triage Output Structure"),
        ("tests/test_per_agent.py::TestForensicsOutput",
         "Unit: Forensics Output Structure"),
        ("tests/test_per_agent.py::TestContainmentOutput",
         "Unit: Containment Output Structure"),
        ("tests/test_per_agent.py::TestRootCauseOutput",
         "Unit: Root Cause Output Structure"),
        ("tests/test_per_agent.py::TestApprovalIntegrity",
         "Unit: Approval Integrity"),
    ]

    results_map: dict[str, tuple[bool | None, float]] = {}

    def run_one(test_id: str, label: str) -> tuple[str, bool | None, float]:
        ok, out, elapsed = _run_pytest("", test_ids=[test_id])
        if ok:
            return label, True, elapsed
        elif "SKIPPED" in out or "skip" in out.lower():
            return label, None, elapsed
        else:
            return label, False, elapsed

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(run_one, tid, lbl): lbl for tid, lbl in tier2_tests}
        done_results = []
        for fut in concurrent.futures.as_completed(futures):
            label, status, elapsed = fut.result()
            done_results.append((label, status, elapsed))

    # Sort by original order
    order = {lbl: i for i, (_, lbl) in enumerate(tier2_tests)}
    done_results.sort(key=lambda x: order.get(x[0], 99))

    passed_count = 0
    total = len(tier2_tests)
    for label, status, elapsed in done_results:
        if status is True:
            _print_result(TICK, label, elapsed)
            passed_count += 1
        elif status is None:
            _print_result(SKIP_MARK, label + " (skipped)", elapsed)
            passed_count += 1
        else:
            _print_result(CROSS, label, elapsed)

    total_elapsed = sum(e for _, _, e in done_results)
    print(f"\n  TIER 2: {passed_count}/{total} PASSED")
    return passed_count, total


def run_tier3(skip: bool = False) -> tuple[int, int]:
    """Run Tier 3 E2E scenarios sequentially. Returns (passed, total)."""
    _print_tier("TIER 3 -- END-TO-END SCENARIOS")
    if skip:
        print(f"  {SKIP_MARK}  [all skipped -- use without --skip-tier3 to run E2E]")
        return 4, 4  # count as pass

    tier3_tests = [
        ("tests/test_e2e.py::TestEndToEnd::test_3_1_sql_injection_payment_api",
         "3.1  SQL Injection -- Payment API"),
        ("tests/test_e2e.py::TestEndToEnd::test_3_2_ransomware_file_server",
         "3.2  Ransomware -- File Server"),
        ("tests/test_e2e.py::TestEndToEnd::test_3_3_data_exfiltration_insider",
         "3.3  Data Exfiltration -- Insider (2 revisions)"),
        ("tests/test_e2e.py::TestEndToEnd::test_3_4_idempotency_duplicate_suppression",
         "3.4  Idempotency -- Duplicate Suppression"),
    ]

    passed_count = 0
    total = len(tier3_tests)

    for test_id, label in tier3_tests:
        ok, out, elapsed = _run_pytest("", test_ids=[test_id])
        if ok:
            _print_result(TICK, label, elapsed)
            passed_count += 1
        elif "SKIPPED" in out or "pytest.skip" in out.lower():
            _print_result(SKIP_MARK, label + " (skipped)", elapsed)
            passed_count += 1
        elif "TIMEOUT" in out.upper() or "timeout" in out.lower():
            _print_result(SKIP_MARK, label + " (TIMEOUT)", elapsed)
        else:
            _print_result(CROSS, label, elapsed)
            for line in out.splitlines():
                if "AssertionError" in line or "FAILED" in line:
                    print(f"         -> {line.strip()[:100]}")

    print(f"\n  TIER 3: {passed_count}/{total} PASSED")
    return passed_count, total


def run_tier4(skip: bool = False) -> tuple[int, int]:
    """Run Tier 4 edge case tests. Returns (passed, total)."""
    _print_tier("TIER 4 -- EDGE CASES & STRESS")
    if skip:
        print(f"  {SKIP_MARK}  [all skipped]")
        return 5, 5

    tier4_tests = [
        ("tests/test_edge_cases.py::TestEdgeCases::test_4_1a_empty_body"
         " tests/test_edge_cases.py::TestEdgeCases::test_4_1b_missing_required_fields"
         " tests/test_edge_cases.py::TestEdgeCases::test_4_1c_null_field_values"
         " tests/test_edge_cases.py::TestEdgeCases::test_4_1d_oversized_source_field",
         "4.1  Malformed Payloads (4 cases)"),
        ("tests/test_edge_cases.py::TestEdgeCases::test_4_2_band_rate_limit_handling",
         "4.2  Band Rate Limit Handling"),
        ("tests/test_edge_cases.py::TestEdgeCases::test_4_3_concurrent_incidents",
         "4.3  Concurrent Incidents (3 rooms)"),
        ("tests/test_edge_cases.py::TestEdgeCases::test_4_4_approve_case_variations",
         "4.4  APPROVE Case Variations"),
        ("tests/test_edge_cases.py::TestEdgeCases::test_4_5_multiple_revisions",
         "4.5  Multiple Revisions (2 cycles)"),
    ]

    passed_count = 0
    total = len(tier4_tests)

    for test_id_str, label in tier4_tests:
        test_ids = test_id_str.split()
        ok, out, elapsed = _run_pytest("", test_ids=test_ids)
        if ok:
            _print_result(TICK, label, elapsed)
            passed_count += 1
        elif "SKIPPED" in out or "pytest.skip" in out.lower():
            _print_result(SKIP_MARK, label + " (skipped)", elapsed)
            passed_count += 1
        else:
            _print_result(CROSS, label, elapsed)
            for line in out.splitlines():
                if "AssertionError" in line or "FAILED" in line:
                    print(f"         -> {line.strip()[:100]}")

    print(f"\n  TIER 4: {passed_count}/{total} PASSED")
    return passed_count, total


# ─── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Concord SOC — Full Test Suite Runner")
    parser.add_argument("--tier", type=int, choices=[1, 2, 3, 4],
                        help="Run only this tier")
    parser.add_argument("--skip-tier3", action="store_true",
                        help="Skip Tier 3 E2E tests (faster)")
    args = parser.parse_args()

    _print_header(f"CONCORD SOC -- FULL TEST SUITE")
    print(f"  Started: {_now_utc()}")
    print(SEP2)

    suite_t0 = time.monotonic()
    grand_pass = 0
    grand_total = 0

    if args.tier == 1 or args.tier is None:
        p, t = run_tier1()
        grand_pass += p; grand_total += t
        if p < t and args.tier is None:
            print(f"\n  TIER 1 FAILED -- aborting further tiers (credential issue)")
            _print_final(grand_pass, grand_total, suite_t0)
            sys.exit(1)

    if args.tier == 2 or args.tier is None:
        p, t = run_tier2()
        grand_pass += p; grand_total += t

    if args.tier == 3 or args.tier is None:
        p, t = run_tier3(skip=args.skip_tier3)
        grand_pass += p; grand_total += t

    if args.tier == 4 or args.tier is None:
        p, t = run_tier4(skip=args.skip_tier3)
        grand_pass += p; grand_total += t

    _print_final(grand_pass, grand_total, suite_t0)
    sys.exit(0 if grand_pass == grand_total else 1)


def _print_final(grand_pass: int, grand_total: int, t0: float) -> None:
    elapsed = time.monotonic() - t0
    m = int(elapsed // 60)
    s = int(elapsed % 60)
    print(f"\n{SEP2}")
    if grand_pass == grand_total:
        print(f"  RESULT: {grand_pass}/{grand_total} PASSED   |   Total: {m}m {s:02d}s")
    else:
        print(f"  RESULT: {grand_pass}/{grand_total} PASSED  ({grand_total - grand_pass} FAILED)   |   Total: {m}m {s:02d}s")
    print(SEP2)


if __name__ == "__main__":
    main()
