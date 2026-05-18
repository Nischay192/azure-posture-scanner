"""
MENTEE | 2026
scanner.py

Azure Posture Scanner - main entry point. Loads posture checks
from checks/*.yaml, runs each check against either canned sample
data (dry-run) or a live Azure subscription via the management
SDKs, scores every finding for severity, and writes out structured
posture-finding tickets.

Usage: python3 scanner.py
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

import checks
import checks_live


SEVERITY_BANNER = {
    "Critical": "[CRIT]",
    "High": "[HIGH]",
    "Medium": "[MED ]",
    "Low": "[LOW ]",
    "Informational": "[INFO]",
}


def load_config(path="config.yaml"):
    """
    Load the scanner configuration. The config controls whether
    the scanner runs in dry-run mode against canned sample data or
    against a live Azure subscription via the management SDKs.
    """
    with open(path, "r") as f:
        return yaml.safe_load(f) or {}


def get_rows_dry_run(check):
    """
    Read a canned resource listing from samples/ that matches the
    check filename. This lets the whole scanner run end-to-end
    without any Azure credentials, which is how demos and local
    testing happen. The shape of the returned list matches what
    the live SDK path produces, so nothing downstream cares which
    mode ran.
    """
    sample_path = Path("samples") / f"{check.filename}.json"
    if not sample_path.exists():
        print(f"  Warning: no sample file for {check.id} at {sample_path}")
        return []
    with open(sample_path, "r") as f:
        return json.load(f)


def get_rows_live(check, config):
    """
    Dispatch to the live SDK fetcher for this check via the
    registry in checks_live. The dispatch is intentionally thin so
    the dry-run and live paths look identical to everything
    downstream.
    """
    return checks_live.fetch_rows(check, config)


def build_finding(check, row, severity):
    """
    Build a structured posture-finding ticket for a single
    non-compliant resource. The shape mirrors what a real CSPM
    tool emits: identifiers, severity (base and bumped), the CIS
    benchmark reference, the resource fields the analyst needs to
    locate it in the portal, raw evidence from the SDK row, and
    recommended remediation actions.
    """
    resource = {
        label: row.get(field, "unknown")
        for label, field in check.resource_fields.items()
    }
    now_utc = datetime.now(timezone.utc)
    finding_id = f"{check.id}-{now_utc.strftime('%Y%m%d%H%M%S%f')}"
    return {
        "finding_id": finding_id,
        "check_id": check.id,
        "check_name": check.name,
        "service": check.service,
        "severity": severity,
        "base_severity": check.base_severity,
        "cis_reference": check.cis_reference,
        "description": check.description,
        "real_world_reference": check.real_world_reference,
        "resource": resource,
        "evidence": row,
        "created_at": now_utc.isoformat().replace("+00:00", "Z"),
        "recommended_actions": check.recommended_actions,
    }


def execute_check(check, config):
    """
    Run one posture check end-to-end: get rows (dry-run or live),
    pass them through the check's evaluator to filter to
    non-compliant rows only, score each one for severity, and
    return a list of finding dicts ready to be written to disk.
    """
    if config.get("dry_run", True):
        rows = get_rows_dry_run(check)
    else:
        rows = get_rows_live(check, config)

    non_compliant = checks.evaluate(check, rows)

    findings = []
    for row in non_compliant:
        severity = checks.score_severity(check, row)
        findings.append(build_finding(check, row, severity))
    return findings


def write_findings(findings, output_dir):
    """
    Write every finding to disk as a JSON file under a new
    timestamped run directory. One directory per run makes it
    trivial to diff between runs, archive historical posture
    drift, or pipe the output into a ticketing system.
    """
    now_utc = datetime.now(timezone.utc)
    run_dir = Path(output_dir) / now_utc.strftime("%Y%m%dT%H%M%SZ")
    run_dir.mkdir(parents=True, exist_ok=True)
    for finding in findings:
        path = run_dir / f"{finding['finding_id']}.json"
        with open(path, "w") as f:
            json.dump(finding, f, indent=2, default=str)
    return run_dir


def format_resource_value(value):
    """
    Turn a resource field value into a single line of display
    text. Lists get joined with commas so aggregated fields
    render cleanly in the terminal.
    """
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value)


def print_summary(findings, checks_list, mode, run_dir):
    """
    Print a posture-report style summary to the terminal. Header
    block with mode and counts, each finding summarized on a few
    lines with severity and key resource fields, then a count
    grouped by severity at the bottom.
    """
    print("=" * 72)
    print("  AZURE POSTURE SCANNER")
    print("=" * 72)
    print(f"  Mode:          {mode}")
    print(f"  Checks loaded: {len(checks_list)}")
    print(f"  Findings:      {len(findings)}")
    if run_dir:
        print(f"  Output dir:    {run_dir}")
    print(f"  Run time:      {datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}")
    print("=" * 72)

    if not findings:
        print("\n  No posture findings. Subscription is compliant against every loaded check.\n")
        return

    print("\n  FINDINGS")
    print("-" * 72)
    ordered = sorted(
        findings,
        key=lambda f: checks.SEVERITY_LADDER.index(f["severity"]),
        reverse=True,
    )
    for finding in ordered:
        tag = SEVERITY_BANNER.get(finding["severity"], "[????]")
        print(f"  {tag} {finding['check_id']}  {finding['check_name']}")
        for label, value in finding["resource"].items():
            print(f"         {label}: {format_resource_value(value)}")
        if finding["base_severity"] != finding["severity"]:
            print(f"         severity: {finding['base_severity']} -> {finding['severity']} (bumped)")
        print()

    counts = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1

    print("  SUMMARY BY SEVERITY")
    print("-" * 72)
    for level in reversed(checks.SEVERITY_LADDER):
        if counts.get(level):
            print(f"    {level}: {counts[level]}")
    print()


def main():
    """
    Entry point. Read config, load checks, execute each one,
    write findings to disk, and print a summary report.
    """
    try:
        config = load_config()
    except FileNotFoundError:
        print("Error: config.yaml not found. Run from the project directory.")
        sys.exit(1)

    mode = "DRY-RUN (sample data)" if config.get("dry_run", True) else "LIVE (Azure subscription)"

    checks_list = checks.load_checks("checks")
    if not checks_list:
        print("No posture checks found in checks/")
        sys.exit(1)

    all_findings = []
    for check in checks_list:
        findings = execute_check(check, config)
        all_findings.extend(findings)

    run_dir = None
    if all_findings:
        run_dir = write_findings(all_findings, "findings")

    print_summary(all_findings, checks_list, mode, run_dir)


if __name__ == "__main__":
    main()
