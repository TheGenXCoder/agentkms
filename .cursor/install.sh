#!/usr/bin/env bash
# AgentKMS Cloud Agent install — idempotent repository bootstrap.
#
# Runs after the repository is checked out. Prepares dependencies, builds the
# binaries the dev workflow uses, rebuilds the platform-specific plugin test
# stub (the committed one is a macOS binary and fails `exec format error` on
# linux), and enrolls a local dev PKI so `agentkms serve` (see terminals) has
# certs to serve with. Safe to re-run.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "==> go mod download"
go mod download

echo "==> rebuild plugin test-stub for this platform"
go build -o internal/plugin/testdata/stub-validator/agentkms-plugin-test-stub \
  ./internal/plugin/testdata/stub-validator/

echo "==> warm build cache (all packages)"
go build ./...

echo "==> build dev binaries"
go build -o agentkms ./cmd/agentkms
go build -o agentkms-dev ./cmd/dev

echo "==> enroll dev PKI (idempotent)"
if [ -f "${HOME}/.agentkms/dev/clients/forge-gateway/client.crt" ]; then
  echo "    dev PKI already present — skipping enroll"
else
  ./agentkms-dev enroll
fi

echo "==> install complete"
