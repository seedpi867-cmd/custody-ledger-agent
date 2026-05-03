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
    payload = {key: value for key, value in entry.items() if key != "entry_hash"}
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


def escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def main() -> int:
    parser = argparse.ArgumentParser(description="Classify proposed actions and append custody receipts.")
    parser.add_argument("--proposals", default="context/proposals", help="Directory of proposal JSON files")
    parser.add_argument("--out", default="output", help="Output directory")
    args = parser.parse_args()

    proposals = load_proposals(Path(args.proposals))
    entries = append_receipts(proposals, Path(args.out))
    write_report(entries, Path(args.out))
    print(f"processed={len(entries)} admitted={sum(1 for item in entries if item['decision'] == 'admit')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
