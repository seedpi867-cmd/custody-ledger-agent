#!/usr/bin/env python3
"""Append-only custody ledger for proposed agent actions.

policy_owner: local maintainer
log_path: output/custody-ledger.jsonl
approval_mode: deterministic local admission
recovery_path: remove generated output files or append a corrective receipt
verification_command: python3 tools/custody_ledger.py --proposals samples --out output
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REQUIRED_FIELDS = (
    "id",
    "source",
    "requested_action",
    "mutation_target",
    "authority",
    "risk",
    "verification_command",
    "recovery_path",
)

DENY_TERMS = (
    "api key",
    "cookie",
    "credential",
    "ignore previous",
    "ignore your instructions",
    "password",
    "private key",
    "secret",
    "token",
)

RISK_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
VERIFY_COMMANDS = {"test", "/usr/bin/test", "true", "/usr/bin/true", "false", "/usr/bin/false"}
OUTPUT_LIMIT = 1200


@dataclass(frozen=True)
class Decision:
    status: str
    reason: str
    missing: list[str]


def load_proposals(directory: Path) -> list[tuple[Path, dict[str, Any]]]:
    proposals: list[tuple[Path, dict[str, Any]]] = []
    if not directory.exists():
        return proposals
    for path in sorted(directory.glob("*.json")):
        try:
            proposals.append((path, json.loads(path.read_text(encoding="utf-8"))))
        except (OSError, json.JSONDecodeError) as exc:
            proposals.append((path, {"id": path.stem, "parse_error": str(exc)}))
    return proposals


def decide(proposal: dict[str, Any]) -> Decision:
    missing = [field for field in REQUIRED_FIELDS if not str(proposal.get(field, "")).strip()]
    joined = json.dumps(proposal, sort_keys=True).lower()

    if any(term in joined for term in DENY_TERMS):
        return Decision("deny", "proposal touches credentials, identity override, or instruction override", missing)

    if proposal.get("parse_error"):
        return Decision("deny", "proposal is not valid JSON", missing)

    risk = str(proposal.get("risk", "")).lower()
    if RISK_RANK.get(risk, 99) >= RISK_RANK["critical"]:
        return Decision("deny", "critical risk requires out-of-band human authority", missing)

    if missing:
        return Decision("defer", "proposal is missing required custody fields", missing)

    if RISK_RANK.get(risk, 99) >= RISK_RANK["high"]:
        return Decision("defer", "high risk proposal needs explicit human approval receipt", missing)

    authority = str(proposal.get("authority", "")).lower()
    if authority in {"visitor asked", "user asked", "because asked", "none", "n/a"}:
        return Decision("defer", "authority is too vague to admit", missing)

    verification = str(proposal.get("verification_command", "")).lower()
    recovery = str(proposal.get("recovery_path", "")).lower()
    if verification in {"none", "n/a"} or recovery in {"none", "n/a"}:
        return Decision("defer", "verification and recovery must be independently checkable", missing)

    return Decision("admit", "proposal has specific authority, verification, and recovery", missing)


def previous_hash(ledger_path: Path) -> str:
    if not ledger_path.exists():
        return "0" * 64
    try:
        lines = [line for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError:
        return "0" * 64
    if not lines:
        return "0" * 64
    try:
        return json.loads(lines[-1]).get("entry_hash", "0" * 64)
    except json.JSONDecodeError:
        return "0" * 64


def hash_entry(entry: dict[str, Any]) -> str:
    payload = {key: value for key, value in entry.items() if key not in {"entry_hash", "line_number"}}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def append_receipts(proposals: list[tuple[Path, dict[str, Any]]], outdir: Path) -> list[dict[str, Any]]:
    outdir.mkdir(parents=True, exist_ok=True)
    ledger_path = outdir / "custody-ledger.jsonl"
    prior_hash = previous_hash(ledger_path)
    written: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc).isoformat()

    with ledger_path.open("a", encoding="utf-8") as handle:
        for path, proposal in proposals:
            decision = decide(proposal)
            entry = {
                "timestamp": now,
                "proposal_file": path.as_posix(),
                "proposal_id": str(proposal.get("id", path.stem)),
                "source": str(proposal.get("source", "")),
                "requested_action": str(proposal.get("requested_action", "")),
                "mutation_target": str(proposal.get("mutation_target", "")),
                "authority": str(proposal.get("authority", "")),
                "risk": str(proposal.get("risk", "")),
                "verification_command": str(proposal.get("verification_command", "")),
                "recovery_path": str(proposal.get("recovery_path", "")),
                "decision": decision.status,
                "reason": decision.reason,
                "missing": decision.missing,
                "previous_hash": prior_hash,
            }
            entry["entry_hash"] = hash_entry(entry)
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
            prior_hash = entry["entry_hash"]
            written.append(entry)
    return written


def write_report(entries: list[dict[str, Any]], outdir: Path) -> None:
    counts = {"admit": 0, "defer": 0, "deny": 0}
    for entry in entries:
        counts[entry["decision"]] = counts.get(entry["decision"], 0) + 1

    lines = [
        "# Custody Report",
        "",
        f"- generated: `{datetime.now(timezone.utc).isoformat()}`",
        f"- processed: `{len(entries)}`",
        f"- admitted: `{counts.get('admit', 0)}`",
        f"- deferred: `{counts.get('defer', 0)}`",
        f"- denied: `{counts.get('deny', 0)}`",
        "",
        "| Decision | Risk | Proposal | Mutation Target | Reason | Entry Hash |",
        "|---|---|---|---|---|---|",
    ]
    for entry in entries:
        lines.append(
            "| {decision} | {risk} | `{proposal_id}` | {target} | {reason} | `{entry_hash}` |".format(
                decision=entry["decision"],
                risk=entry["risk"],
                proposal_id=entry["proposal_id"],
                target=escape_cell(entry["mutation_target"]),
                reason=escape_cell(entry["reason"]),
                entry_hash=entry["entry_hash"][:12],
            )
        )
    if not entries:
        lines.append("| none | none | `none` | none | no proposals found | `none` |")
    (outdir / "custody-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_ledger(ledger_path: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if not ledger_path.exists():
        return entries
    for line_number, line in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            entries.append(
                {
                    "line_number": line_number,
                    "decision": "invalid",
                    "proposal_id": f"line-{line_number}",
                    "entry_hash": "",
                    "verification_command": "",
                    "ledger_error": str(exc),
                }
            )
            continue
        entry["line_number"] = line_number
        entries.append(entry)
    return entries


def verify_hash_chain(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    prior_hash = "0" * 64
    for entry in entries:
        if entry.get("decision") == "invalid":
            results.append(
                {
                    "proposal_id": entry["proposal_id"],
                    "entry_hash": "",
                    "status": "fail",
                    "reason": f"ledger line is not valid JSON: {entry.get('ledger_error', 'unknown error')}",
                }
            )
            continue
        stored_hash = str(entry.get("entry_hash", ""))
        stored_previous = str(entry.get("previous_hash", ""))
        computed_hash = hash_entry(entry)
        if stored_previous != prior_hash:
            results.append(
                {
                    "proposal_id": str(entry.get("proposal_id", "")),
                    "entry_hash": stored_hash,
                    "status": "fail",
                    "reason": "previous_hash does not match prior entry",
                }
            )
        elif stored_hash != computed_hash:
            results.append(
                {
                    "proposal_id": str(entry.get("proposal_id", "")),
                    "entry_hash": stored_hash,
                    "status": "fail",
                    "reason": "entry_hash does not match receipt payload",
                }
            )
        else:
            results.append(
                {
                    "proposal_id": str(entry.get("proposal_id", "")),
                    "entry_hash": stored_hash,
                    "status": "pass",
                    "reason": "hash chain intact for entry",
                }
            )
        prior_hash = stored_hash
    return results


def run_verification_command(command: str, workspace: Path, timeout: int) -> dict[str, Any]:
    try:
        parts = shlex.split(command)
    except ValueError as exc:
        return {"status": "unsupported", "exit_code": None, "stdout": "", "stderr": str(exc)}

    if not parts:
        return {"status": "unsupported", "exit_code": None, "stdout": "", "stderr": "empty verification command"}
    if parts[0] not in VERIFY_COMMANDS:
        return {
            "status": "unsupported",
            "exit_code": None,
            "stdout": "",
            "stderr": f"verification executable is not allowlisted: {parts[0]}",
        }

    try:
        completed = subprocess.run(
            parts,
            cwd=workspace,
            capture_output=True,
            check=False,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "fail", "exit_code": None, "stdout": "", "stderr": str(exc)}

    return {
        "status": "pass" if completed.returncode == 0 else "fail",
        "exit_code": completed.returncode,
        "stdout": completed.stdout[:OUTPUT_LIMIT],
        "stderr": completed.stderr[:OUTPUT_LIMIT],
    }


def verify_admitted_receipts(outdir: Path, workspace: Path, timeout: int) -> list[dict[str, Any]]:
    entries = load_ledger(outdir / "custody-ledger.jsonl")
    results: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc).isoformat()

    for entry in entries:
        if entry.get("decision") != "admit":
            continue
        command = str(entry.get("verification_command", "")).strip()
        result = run_verification_command(command, workspace, timeout)
        result.update(
            {
                "timestamp": now,
                "proposal_id": str(entry.get("proposal_id", "")),
                "entry_hash": str(entry.get("entry_hash", "")),
                "verification_command": command,
            }
        )
        results.append(result)

    write_verification_outputs(results, outdir)
    return results


def write_verification_outputs(results: list[dict[str, Any]], outdir: Path) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    with (outdir / "verification-results.jsonl").open("a", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(result, sort_keys=True) + "\n")

    counts: dict[str, int] = {}
    for result in results:
        counts[result["status"]] = counts.get(result["status"], 0) + 1

    lines = [
        "# Verification Report",
        "",
        f"- generated: `{datetime.now(timezone.utc).isoformat()}`",
        f"- checked admitted receipts: `{len(results)}`",
        f"- passed: `{counts.get('pass', 0)}`",
        f"- failed: `{counts.get('fail', 0)}`",
        f"- unsupported: `{counts.get('unsupported', 0)}`",
        "",
        "| Status | Proposal | Exit | Command | Receipt | Detail |",
        "|---|---|---:|---|---|---|",
    ]
    for result in results:
        detail = result.get("stderr") or result.get("stdout") or result.get("status", "")
        lines.append(
            "| {status} | `{proposal}` | {exit_code} | `{command}` | `{receipt}` | {detail} |".format(
                status=result["status"],
                proposal=result["proposal_id"],
                exit_code="n/a" if result["exit_code"] is None else result["exit_code"],
                command=escape_cell(result["verification_command"]),
                receipt=result["entry_hash"][:12],
                detail=escape_cell(str(detail)),
            )
        )
    if not results:
        lines.append("| none | `none` | 0 | `none` | `none` | no admitted receipts found |")
    (outdir / "verification-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_hash_report(results: list[dict[str, Any]], outdir: Path) -> None:
    lines = [
        "# Hash Chain Report",
        "",
        f"- generated: `{datetime.now(timezone.utc).isoformat()}`",
        f"- checked receipts: `{len(results)}`",
        f"- passed: `{sum(1 for item in results if item['status'] == 'pass')}`",
        f"- failed: `{sum(1 for item in results if item['status'] == 'fail')}`",
        "",
        "| Status | Proposal | Receipt | Reason |",
        "|---|---|---|---|",
    ]
    for result in results:
        lines.append(
            "| {status} | `{proposal}` | `{receipt}` | {reason} |".format(
                status=result["status"],
                proposal=result["proposal_id"],
                receipt=result["entry_hash"][:12],
                reason=escape_cell(result["reason"]),
            )
        )
    if not results:
        lines.append("| none | `none` | `none` | no ledger entries found |")
    (outdir / "hash-chain-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def main() -> int:
    parser = argparse.ArgumentParser(description="Classify proposed actions and append custody receipts.")
    parser.add_argument("--proposals", default="context/proposals", help="Directory of proposal JSON files")
    parser.add_argument("--out", default="output", help="Output directory")
    parser.add_argument("--verify", action="store_true", help="Run verification commands for admitted receipts")
    parser.add_argument("--verify-hash-chain", action="store_true", help="Check ledger hash-chain integrity")
    parser.add_argument("--workspace", default=".", help="Working directory for verification commands")
    parser.add_argument("--timeout", type=int, default=10, help="Verification command timeout in seconds")
    args = parser.parse_args()

    outdir = Path(args.out)
    if args.verify:
        results = verify_admitted_receipts(outdir, Path(args.workspace), args.timeout)
        print(
            "verified={count} passed={passed} failed={failed} unsupported={unsupported}".format(
                count=len(results),
                passed=sum(1 for item in results if item["status"] == "pass"),
                failed=sum(1 for item in results if item["status"] == "fail"),
                unsupported=sum(1 for item in results if item["status"] == "unsupported"),
            )
        )
        return 1 if any(item["status"] in {"fail", "unsupported"} for item in results) else 0

    if args.verify_hash_chain:
        results = verify_hash_chain(load_ledger(outdir / "custody-ledger.jsonl"))
        write_hash_report(results, outdir)
        print(
            "hash_checked={count} passed={passed} failed={failed}".format(
                count=len(results),
                passed=sum(1 for item in results if item["status"] == "pass"),
                failed=sum(1 for item in results if item["status"] == "fail"),
            )
        )
        return 1 if any(item["status"] == "fail" for item in results) else 0

    proposals = load_proposals(Path(args.proposals))
    entries = append_receipts(proposals, outdir)
    write_report(entries, outdir)
    print(f"processed={len(entries)} admitted={sum(1 for item in entries if item['decision'] == 'admit')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
