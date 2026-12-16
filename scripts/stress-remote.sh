#!/usr/bin/env bash
# Opt-in vendor-neutral wrapper for the Remote Mode B stress-test harness.
# Never executed by `go test ./...`.
#
# Examples:
#   # Local zero-spend smoke run against yoke-fake-sandbox-driver:
#   ./scripts/stress-remote.sh --tiers 5 --sleep-cycles 2 --idle-timeout 2s
#
#   # Cloud driver staged run (all endpoints and env vars parameterized externally):
#   ./scripts/stress-remote.sh \
#     --driver-bin /path/to/sandbox-driver \
#     --driver-env SANDBOX_BASE_URL=https://sandbox.example.invalid/v0beta1/sandbox \
#     --driver-env SANDBOX_TEAM=my-team \
#     --driver-env SANDBOX_CUSTOMER=internal \
#     --driver-env SANDBOX_PRODUCT=yoke-stress \
#     --tiers 5,10,25 \
#     --post-tier-check-cmd "my-pod-check-command"
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
exec go run ./tools/stress-remote "$@"
