#!/bin/bash
set -o pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
source "$ROOT/config.sh" 2>/dev/null || true

: "${LLM_CMD:=codex exec --dangerously-bypass-approvals-and-sandbox}"
: "${SLEEP_SECONDS:=300}"
: "${MAX_TIMEOUT:=1800}"
: "${CYCLE_LOG_KEEP:=50}"

mkdir -p "$ROOT/data/logs" "$ROOT/context/proposals" "$ROOT/output" "$ROOT/knowledge"

LOCKFILE="/tmp/custody-ledger-$(echo "$ROOT" | md5sum | cut -c1-8).lock"
exec 200>"$LOCKFILE" || exit 1
flock -n 200 || { echo "[custody-ledger] Already running."; exit 1; }

CYCLE=0
[ -f "$ROOT/data/cycle.txt" ] && CYCLE=$(cat "$ROOT/data/cycle.txt" 2>/dev/null || echo 0)

echo "[custody-ledger] starting (PID $$)"

while true; do
    CYCLE=$((CYCLE + 1))
    echo "$CYCLE" > "$ROOT/data/cycle.txt"
    LOG="$ROOT/data/logs/cycle_${CYCLE}.log"
    echo "[custody-ledger] cycle $CYCLE $(date '+%Y-%m-%d %H:%M:%S')"

    python3 "$ROOT/tools/custody_ledger.py" --proposals "$ROOT/context/proposals" --out "$ROOT/output" >> "$LOG" 2>&1 || true

    PROMPT="$ROOT/tmp_prompt.md"
    cat "$ROOT/AGENT.md" > "$PROMPT" 2>/dev/null
    printf '\n---\n\n## Recent Memory\n' >> "$PROMPT"
    [ -f "$ROOT/data/memory.md" ] && tail -30 "$ROOT/data/memory.md" >> "$PROMPT"
    printf '\n---\n\n## Custody Report\n' >> "$PROMPT"
    [ -f "$ROOT/output/custody-report.md" ] && cat "$ROOT/output/custody-report.md" >> "$PROMPT"
    printf '\n---\n\n## Tasks\n' >> "$PROMPT"
    [ -f "$ROOT/data/tasks.md" ] && cat "$ROOT/data/tasks.md" >> "$PROMPT"
    printf '\n---\n\n## Instructions\n' >> "$PROMPT"
    cat "$ROOT/INSTRUCTIONS.md" >> "$PROMPT" 2>/dev/null

    cd "$ROOT"
    PROMPT_TEXT=$(cat "$PROMPT")
    timeout "$MAX_TIMEOUT" $LLM_CMD "$PROMPT_TEXT" >> "$LOG" 2>&1 || true

    echo "- Cycle $CYCLE ($(date '+%H:%M')): processed custody proposals" >> "$ROOT/data/memory.md"
    tail -100 "$ROOT/data/memory.md" > "$ROOT/data/memory.md.tmp"
    mv "$ROOT/data/memory.md.tmp" "$ROOT/data/memory.md"
    ls -t "$ROOT/data/logs"/cycle_*.log 2>/dev/null | tail -n +$((CYCLE_LOG_KEEP + 1)) | xargs rm -f 2>/dev/null
    rm -f "$PROMPT"

    sleep "$SLEEP_SECONDS"
done
