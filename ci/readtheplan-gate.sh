#!/usr/bin/env bash
# readtheplan-gate.sh — portable CI gate for the agent-gate contract.
# Maps agent-gate decisions to process exit codes for CI systems.
#   exit 0 = proceed, exit 1 = block (or hard error), exit 2 = warn
# Usage: readtheplan-gate.sh <plan.json> [framework] [--warn-ok]
#   framework: any framework identifier supported by the installed release (optional)
#   --warn-ok: treat warn as success (exit 0) for non-prod pipelines
# Outputs: gate.json (full contract), gate-comment.md (ready-to-post PR comment)
set -euo pipefail

PLAN_FILE="${1:?usage: readtheplan-gate.sh <plan.json> [framework] [--warn-ok]}"
FRAMEWORK="${2:-}"
WARN_OK="false"
for a in "$@"; do [ "$a" = "--warn-ok" ] && WARN_OK="true"; done
[ "$FRAMEWORK" = "--warn-ok" ] && FRAMEWORK=""

if [ -f "$PLAN_FILE" ]; then
  for output_file in gate.json gate-comment.md gate.err gate-validation.err; do
    if [[ -e "$output_file" && "$PLAN_FILE" -ef "$output_file" ]]; then
      if [ "$output_file" != "gate-comment.md" ]; then
        rm -f gate-comment.md
      fi
      echo "gate: input path conflicts with a generated output file: $PLAN_FILE" >&2
      exit 1
    fi
  done
fi

rm -f gate-comment.md gate.err gate-validation.err

if [ ! -f "$PLAN_FILE" ]; then echo "gate: plan file not found: $PLAN_FILE" >&2; exit 1; fi

ARGS=("$PLAN_FILE")
if [ -n "$FRAMEWORK" ]; then
  ARGS=(--framework "$FRAMEWORK" "$PLAN_FILE")
fi

# agent-gate uses 0=proceed, 1=warn, and 2=block. Inspect its JSON result to
# distinguish a valid decision from a hard CLI error that also exits nonzero.
set +e
readtheplan agent-gate "${ARGS[@]}" > gate.json 2> gate.err
CLI_STATUS=$?
set -e

if ! DECISION=$(python3 - "$CLI_STATUS" <<'PY' 2> gate-validation.err
import json
import sys

status = int(sys.argv[1])
try:
    with open("gate.json", encoding="utf-8") as result_file:
        gate = json.load(result_file)
except (OSError, json.JSONDecodeError) as exc:
    print(f"gate: readtheplan failed with exit code {status}: {exc}", file=sys.stderr)
    raise SystemExit(1)

if not isinstance(gate, dict) or gate.get("schema") != "rtp-agent-gate-v1":
    print("gate: invalid or unsupported agent-gate result", file=sys.stderr)
    raise SystemExit(1)

decision = gate.get("decision")
expected_status = {"proceed": 0, "warn": 1, "block": 2}.get(decision)
if expected_status is None or status != expected_status:
    print(
        f"gate: invalid decision/exit-code pair: {decision!r}/{status}",
        file=sys.stderr,
    )
    raise SystemExit(1)

comment = gate.get("pr_comment")
if not isinstance(comment, str) or not comment.strip():
    print("gate: agent-gate result has no PR comment", file=sys.stderr)
    raise SystemExit(1)

with open("gate-comment.md", "w", encoding="utf-8", newline="") as comment_file:
    comment_file.write(comment)
    if not comment.endswith("\n"):
        comment_file.write("\n")

print(decision)
PY
); then
  cat gate.err gate-validation.err >&2
  exit 1
fi

python3 -c "import json; g=json.load(open('gate.json', encoding='utf-8')); print(f\"gate: decision={g['decision']} risk={g.get('risk')} counts={g.get('risk_counts')}\"); print('gate: ' + g.get('reason', ''))"

case "$DECISION" in
  proceed) exit 0 ;;
  warn)    [ "$WARN_OK" = "true" ] && exit 0 || exit 2 ;;
  block)   exit 1 ;;
  *)       echo "gate: unknown decision '$DECISION' — failing closed" >&2; exit 1 ;;
esac
