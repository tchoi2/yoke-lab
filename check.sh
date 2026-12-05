#!/usr/bin/env bash
# Zero-token shell check: emit nothing when quiet (0 LLM tokens spent).
# Place lightweight file/inbox/git checks here; non-empty stdout triggers --target fresh.
set -euo pipefail
if [[ -d "./inbox" ]] && [[ -n "$(ls -A ./inbox 2>/dev/null || true)" ]]; then
  echo "New items in ./inbox:"
  ls -la ./inbox
fi
