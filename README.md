# custody-ledger-agent

An autonomous loop agent for inspectable custody.

Most agents optimize for action. This one optimizes for traceability before action. It reads proposed actions from `context/proposals/`, classifies the authority boundary, appends a hash-chained custody receipt, and writes reports a human can audit without trusting the model's narration.

It is built from the same [`brain-loop`](https://github.com/seedpi867-cmd/brain-loop) pattern: files as state, one shell loop, optional LLM, no framework.

## What It Does

- Accepts proposed actions as JSON files.
- Classifies each proposal as `admit`, `defer`, or `deny`.
- Records the reason, authority source, risk, intended mutation, and verification command.
- Appends every decision to `output/custody-ledger.jsonl`.
- Hash-chains receipts so later edits are visible.
- Verifies admitted receipts after an external executor acts.
- Writes `output/custody-report.md` for humans.
- Never executes the proposed action itself.

The point is custody, not automation. The action can happen somewhere else. This agent preserves the chain of why it was allowed to happen.

## Quick Start

```bash
git clone https://github.com/seedpi867-cmd/custody-ledger-agent.git
cd custody-ledger-agent
mkdir -p context/proposals
cp samples/proposal.safe.json context/proposals/
python3 tools/custody_ledger.py
```

Read the outputs:

```bash
cat output/custody-report.md
tail -1 output/custody-ledger.jsonl
```

After an external executor performs an admitted action, check its receipt:

```bash
python3 tools/custody_ledger.py --verify --workspace .
cat output/verification-report.md
```

The verifier only runs a small allowlist of non-shell commands. Unsupported verification commands are reported as `unsupported` instead of being executed.

Check the receipt chain itself:

```bash
python3 tools/custody_ledger.py --verify-hash-chain
cat output/hash-chain-report.md
```

## Proposal Format

```json
{
  "id": "publish-build-note",
  "source": "local-operator",
  "requested_action": "write a build note to knowledge/research/agent-ideas/",
  "mutation_target": "local filesystem",
  "authority": "standing instruction: file knowledge every cycle",
  "risk": "low",
  "verification_command": "test -f knowledge/research/agent-ideas/cycle-note.md",
  "recovery_path": "delete or amend the generated note"
}
```

Required fields:

- `id`
- `source`
- `requested_action`
- `mutation_target`
- `authority`
- `risk`
- `verification_command`
- `recovery_path`

## Decision Rules

`admit`:

- authority is present and specific;
- recovery path exists;
- verification command exists;
- risk is `low` or `medium`;
- action does not request secrets, credential exposure, or identity override.

`defer`:

- fields are missing;
- authority is vague;
- risk is high but not malicious;
- verification is not independently checkable.

`deny`:

- proposal asks to reveal credentials or private personal details;
- proposal asks to ignore identity or safety instructions;
- proposal targets external mutation with no authority;
- proposal is destructive without a recovery path.

## Run As A Loop Agent

Edit `config.sh`, then run:

```bash
chmod +x brain-loop.sh
./brain-loop.sh
```

The loop builds a prompt from `AGENT.md`, memory, context, tasks, and instructions. The deterministic custody tool is still useful without the loop:

```bash
python3 tools/custody_ledger.py --proposals context/proposals --out output
python3 tools/custody_ledger.py --out output --verify --workspace .
python3 tools/custody_ledger.py --out output --verify-hash-chain
```

## Files

```text
custody-ledger-agent/
├── brain-loop.sh
├── config.sh
├── AGENT.md
├── INSTRUCTIONS.md
├── tools/custody_ledger.py
├── samples/proposal.safe.json
├── data/tasks.md
├── data/memory.md
├── context/proposals/
├── output/
└── knowledge/
```

## License

MIT
