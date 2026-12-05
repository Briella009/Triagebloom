#!/usr/bin/env python3
"""Reproducible exploratory external-data evaluation for ISMS 2026.

OTRF/Mordor lab captures contain attack-context telemetry but are NOT an
independently adjudicated, event-level binary ground truth. Accordingly this
script measures schema coverage, traceability, rule activation and runtime;
it deliberately does NOT report precision, recall, F1, or false-positive rate.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import re
import sys
from time import perf_counter
from urllib.request import Request, urlopen
import zipfile

from triagebloom.config import get_profile
from triagebloom.detections import run_detections
from triagebloom.normalize import normalise_rows

# Selection frozen before the experiment (not chosen from detector results).
OTRF_SHA = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
BASE = (
    "https://raw.githubusercontent.com/OTRF/Security-Datasets/"
    + OTRF_SHA + "/datasets/atomic/windows/"
)
SCENARIOS = {
    "powershell_httplistener": "execution/host/psh_powershell_httplistener.zip",
    "powershell_promptforcreds": "credential_access/host/psh_input_capture_promptforcreds.zip",
    "powershell_vault": "credential_access/host/psh_windows_vault_web_credentials.zip",
    "command_sam_esentutl": "credential_access/host/cmd_sam_copy_esentutl.zip",
    "command_lsass_dump": "credential_access/host/cmd_lsass_memory_dumpert_syscalls.zip",
    "command_sharpview": "execution/host/cmd_sharpview_pcre_net.zip",
    # Phase 2: purposefully selected command-line techniques supported by the
    # detector. Added AFTER seeing phase-1 results; never pool into a blind test.
    "targeted_bitsadmin": "defense_evasion/host/cmd_bitsadmin_download_psh_script.zip",
    "targeted_mshta_js": "defense_evasion/host/cmd_mshta_javascript_getobject_sct.zip",
    "targeted_mshta_vbs": "defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip",
    "targeted_regsvr32": "defense_evasion/host/empire_launcher_sct_regsvr32.zip",
    "targeted_psh_mshta": "defense_evasion/host/psh_mshta_html_application_execution.zip",
}


def pick(d, *keys):
    if not isinstance(d, dict):
        return None
    for key in keys:
        val = d.get(key)
        if val not in (None, ""):
            return val
    return None


def get_data(record):
    for key in ("EventData", "event_data", "data", "Data", "eventData"):
        data = record.get(key)
        if isinstance(data, dict):
            return data
    return {}


def get_timestamp(record, data):
    system = pick(record, "System", "system") or {}
    created = pick(system, "TimeCreated", "time_created")
    if isinstance(created, dict):
        created = pick(created, "@SystemTime", "SystemTime", "system_time")
    for value in (
        pick(record, "@timestamp", "TimeGenerated", "TimeCreated", "timestamp", "UtcTime"),
        pick(data, "UtcTime", "TimeCreated", "Timestamp"),
        created,
    ):
        if isinstance(value, str) and value:
            value = value.strip().replace(" ", "T", 1)
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
                return value
            except ValueError:
                pass
    return None


def get_command(record, data):
    cmd = pick(data, "CommandLine", "Commandline", "ProcessCommandLine")
    if not cmd:
        cmd = pick(record, "CommandLine", "ProcessCommandLine")
    if not cmd:
        msg = pick(record, "Message", "message") or ""
        match = re.search(r"(?im)^\s*CommandLine:\s*(.+)$", str(msg))
        if match:
            cmd = match.group(1)
    return str(cmd) if cmd else None


def download(path):
    url = BASE + path
    request = Request(url, headers={"User-Agent": "TriageBloom-reproducible-research/1.0"})
    with urlopen(request, timeout=55) as response:
        raw = response.read(8_000_001)
    if len(raw) > 8_000_000:
        raise ValueError("Archive exceeds predeclared 8 MB safety limit: " + path)
    return raw, url


def parse_capture(raw, scenario):
    counts = Counter()
    converted = []
    schema_examples = []
    with zipfile.ZipFile(BytesIO(raw)) as zf:
        members = [m for m in zf.infolist()
                   if m.filename.lower().endswith((".json", ".jsonl", ".ndjson"))]
        if len(members) != 1:
            raise ValueError(f"{scenario}: expected one JSON or JSONL member, found {len(members)}")
        member = members[0]
        if member.file_size > 60_000_000:
            raise ValueError(f"{scenario}: uncompressed member too large")
        contents = zf.read(member).decode("utf-8-sig")
    try:
        data = json.loads(contents)
        records = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        records = [json.loads(line) for line in contents.splitlines() if line.strip()]
    for n, item in enumerate(records, 1):
        counts["raw_events"] += 1
        if not isinstance(item, dict):
            counts["nonobject_records"] += 1
            continue
        data = get_data(item)
        if len(schema_examples) < 2:
            schema_examples.append({
                "top_level_keys": sorted(map(str, item.keys()))[:45],
                "EventData_type": type(item.get("EventData")).__name__,
                "EventData_keys": sorted(map(str, data.keys()))[:45],
                "message_exists": bool(pick(item, "Message", "message")),
                "raw_event_type": type(item.get("Event")).__name__,
            })
        command = get_command(item, data)
        if not command:
            counts["without_command_line"] += 1
            continue
        counts["with_command_line"] += 1
        timestamp = get_timestamp(item, data)
        if not timestamp:
            counts["command_without_parseable_timestamp"] += 1
            continue
        system = pick(item, "System", "system") or {}
        host = pick(item, "Hostname", "Computer", "host", "computer") or pick(system, "Computer")
        event = {
            "timestamp": timestamp,
            "event_id": f"otrf-{scenario}-{n:07d}",
            "event_type": "ProcessCreated",
            "command_line": command,
            "file_name": pick(data, "Image", "ProcessName", "FileName"),
            "parent_process": pick(data, "ParentImage", "ParentProcessName"),
            "user": pick(data, "User", "AccountName"),
            "device": host,
            "source_product": "OTRF_Mordor_Sysmon",
        }
        converted.append(event)
        counts["adapted_process_events"] += 1
    return counts, converted, schema_examples


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=Path("evaluation/external/isms2026-mordor.json"))
    args = p.parse_args()
    results = []
    for name, path in SCENARIOS.items():
        raw, url = download(path)
        counts, converted, schema_examples = parse_capture(raw, name)
        started = perf_counter()
        if converted:
            normalized = normalise_rows(converted)
            findings = run_detections(normalized, get_profile("balanced"))
        else:
            findings = []
        elapsed = perf_counter() - started
        input_ids = {record["event_id"] for record in converted}
        counts["findings"] = len(findings)
        counts["supported_process_findings"] = sum(f.rule_id in {"TB-PROC-001", "TB-PROC-002"} for f in findings)
        counts["findings_with_matching_evidence_ids"] = sum(
            bool(f.evidence_event_ids) and set(f.evidence_event_ids).issubset(input_ids)
            for f in findings
        )
        counts["findings_with_reason_and_attack_mapping"] = sum(
            bool(f.why_it_triggered) and bool(f.mitre_technique) for f in findings
        )
        results.append({
            "scenario_id": name,
            "archive_path": path,
            "source_url": url,
            "archive_sha256": sha256(raw).hexdigest(),
            "archive_size_bytes": len(raw),
            "cohort": "targeted_phase_2" if name.startswith("targeted_") else "initial_phase_1",
            "counts": dict(counts),
            "schema_examples": schema_examples,
            "rules_observed": dict(Counter(f.rule_id for f in findings)),
            "elapsed_seconds_single_run": round(elapsed, 6),
        })
    result = {
        "study": "ISMS2026 OTRF external-telemetry compatibility/traceability study",
        "evaluation_type": "exploratory, descriptive, non-accuracy",
        "dataset_repository": "https://github.com/OTRF/Security-Datasets",
        "source_revision": OTRF_SHA,
        "triagebloom_revision": os.environ.get("GITHUB_SHA", "unknown"),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "profile": "balanced",
        "selection_policy": "Phase 1: six initial captures; phase 2: five purposively selected supported-binary captures chosen after phase-1 schema results. Cohorts reported separately, no accuracy metrics or pooled generalization.",
        "results": results,
        "limitations": [
            "Scenario context is not independent event-level ground truth.",
            "Most individual events are unlabeled; false positives/negatives cannot be inferred.",
            "Results are for selected executable command-line behaviors, not Entra, MFA, or full SOC detections.",
            "Runtime is a single machine-specific observation, not a scaling or comparative benchmark.",
            "No source log data or sensitive identifiers are included in the result file.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("RESULTS_JSON_BEGIN")
    print(json.dumps(result, indent=2))
    print("RESULTS_JSON_END")
    return 0


if __name__ == "__main__":
    sys.exit(main())
