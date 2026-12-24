#!/usr/bin/env bash
# secret_guard.sh — repo-specific leak guard (complements gitleaks).
# Scans TRACKED files for patterns that must never be committed.
# Exit 1 (block the build) on any finding.
set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1
FOUND=0

hit() { echo "🔴 LEAK: $1" >&2; FOUND=1; }

# NOTE: `while read ... done < <(...)` — process substitution, NOT a pipe —
# so FOUND=1 set inside the loop survives in the parent shell.

# 1. userdb credential rules outside *.example files
#    (deployed userdb lines look like: root:x:Something)
while read -r line; do
    hit "userdb-style rule outside .example: ${line}"
done < <(git grep -nE '^(root|deploy|alex|admin|backup|git|ubuntu|user|test|oracle|postgres|mysql|www-data):x:.+' \
    -- . ':(exclude)*.example' ':(exclude)docs/*' || true)

# 2. E2E creds outside the example template
while read -r line; do
    hit "E2E credential outside test-creds.env.example: ${line}"
done < <(git grep -nE '^VALID[0-9]+_(USER|PASS)=' -- . ':(exclude)*test-creds.env.example' || true)

# 3. Private key material
while read -r line; do
    hit "private key material: ${line}"
done < <(git grep -nE 'BEGIN (RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY' -- . || true)

# 4. ntfy topic-shaped strings (cowrie-srv04-<12 hex>)
while read -r line; do
    hit "ntfy topic: ${line}"
done < <(git grep -nE 'cowrie-srv04-[0-9a-f]{12}' -- . || true)

# 5. Raw public IPv4 outside docs/fixtures/examples.
#    Allowlisted: TEST-NET doc ranges, RFC1918 private ranges, infra
#    placeholders, and the intentional invalid-IP test token (999.x).
while read -r line; do
    hit "unexpected raw IPv4: ${line}"
done < <(git grep -nE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' -- . \
    ':(exclude)docs/*' ':(exclude)*.example' ':(exclude)tests/fixtures/*' \
    | grep -vE '\b(127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|185\.220\.101\.4|1\.1\.1\.1|8\.8\.8\.8|999\.)' \
    || true)

if [[ ${FOUND} -eq 0 ]]; then
    echo "✅ secret guard: clean"
    exit 0
else
    echo "❌ secret guard: leaks found — see above" >&2
    exit 1
fi
