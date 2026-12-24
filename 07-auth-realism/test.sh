#!/usr/bin/env bash
# Module 07 test suite — static audit, UID sync, regex sanity, live E2E,
# log verification. Idempotent; exits non-zero on any failure.
#
# SECURITY: deployed credentials are NEVER hardcoded here. The E2E section
# reads them from test-creds.env (server-only, gitignored — see
# test-creds.env.example). Without that file, E2E is skipped with a warning.
set -uo pipefail

MODULE_DIR="/opt/cowrie/ops/07-auth-realism"
USERDB="/opt/cowrie/etc/userdb.txt"
PICKLE="/opt/cowrie/data/fs.pickle"
LOG="/opt/cowrie/var/log/cowrie/cowrie.json"
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAIL=0

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; FAIL=1; }

echo "=== 1/5 static audit of userdb.txt ==="
python3 - "${USERDB}" <<'PYEOF'
import re, sys

path = sys.argv[1]
errors = []
rules = []
raw = open(path, "rb").read()
try:
    raw.decode("ascii")
except UnicodeDecodeError as e:
    print(f"STATIC-ERR: file is not pure ASCII ({e}) — Cowrie reads userdb "
          f"with encoding='ascii' and will crash, rejecting ALL logins",
          file=sys.stderr)
    sys.exit(1)
for n, line in enumerate(raw.decode("ascii").splitlines(), 1):
    line = line.rstrip("\n")
    if not line or line.startswith("#"):
        continue
    fields = line.split(":")
    if len(fields) < 3:
        errors.append(f"line {n}: malformed ({line!r})")
        continue
    user, _, passwd = fields[0], fields[1], ":".join(fields[2:])
    if not user:
        errors.append(f"line {n}: empty username")
    if passwd == "":
        errors.append(f"line {n}: empty password")
    if passwd == "*":
        errors.append(f"line {n}: wildcard password")
    if user == "*":
        errors.append(f"line {n}: wildcard username")
    rules.append((n, user, passwd))

TRIVIA = {"123456", "qwerty", "password", "admin", "12345678", "12345", "123"}
for n, user, passwd in rules:
    if passwd.lstrip("!").lower() in TRIVIA:
        errors.append(f"line {n}: top-10 trivial password")

if errors:
    for e in errors:
        print("STATIC-ERR:", e, file=sys.stderr)
    sys.exit(1)
print(f"static audit ok: {len(rules)} rules, no wildcards/trivia/empty fields")
PYEOF
[[ $? -eq 0 ]] && pass "static audit" || fail "static audit"

echo ""
echo "=== 2/5 UID sync: userdb users exist in fs.pickle /etc/passwd ==="
python3 - "${USERDB}" "${PICKLE}" <<'PYEOF'
import pickle, sys

userdb_path, pickle_path = sys.argv[1], sys.argv[2]
root = pickle.load(open(pickle_path, "rb"))

def find(node, path):
    for part in [p for p in path.split("/") if p]:
        node = next((c for c in node[7] if c[0] == part), None)
        if node is None:
            return None
    return node

passwd_entry = find(root, "/etc/passwd")
passwd_users = {}
for line in passwd_entry[7].decode().splitlines():
    f_ = line.split(":")
    if len(f_) >= 3:
        passwd_users[f_[0]] = f_[2]

home = find(root, "/home")
home_dirs = {c[0] for c in home[7]}

missing = []
seen = set()
for line in open(userdb_path):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    user = line.split(":")[0]
    if user.startswith("/"):
        continue
    if user in seen:
        continue
    seen.add(user)
    if user not in passwd_users:
        missing.append(f"{user}: not in pickle /etc/passwd")
    elif user not in ("root",) and user not in home_dirs:
        missing.append(f"{user}: no /home/{user} in pickle")

if missing:
    for m in missing:
        print("SYNC-ERR:", m, file=sys.stderr)
    sys.exit(1)
print(f"sync ok: {sorted(seen)} all present with home dirs")
PYEOF
[[ $? -eq 0 ]] && pass "UID sync vs pickle" || fail "UID sync vs pickle"

echo ""
echo "=== 3/5 regex sanity (compile + anchoring) ==="
python3 - "${USERDB}" <<'PYEOF'
import re, sys

errors, checked = [], 0
for line in open(sys.argv[1]):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    passwd = line.split(":", 2)[2]
    m = re.match(r"^/(.+)/(i?)$", passwd)
    if not m:
        continue
    checked += 1
    pattern = m.group(1)
    try:
        re.compile(pattern)
    except re.error as e:
        errors.append(f"{passwd}: does not compile: {e}")
        continue
    if not pattern.startswith("^") or not pattern.endswith("$"):
        errors.append(f"{passwd}: not anchored (re.search semantics — "
                      f"use ^...$ or the rule matches substrings!)")

if errors:
    for e in errors:
        print("REGEX-ERR:", e, file=sys.stderr)
    sys.exit(1)
print(f"regex sanity ok: {checked} rules compile and are anchored")
PYEOF
[[ $? -eq 0 ]] && pass "regex sanity" || fail "regex sanity"

echo ""
echo "=== 4/5 live E2E self-attack (container IP:2222) ==="
CONT_IP="$(podman inspect cowrie --format '{{.NetworkSettings.IPAddress}}')"
[[ -n "${CONT_IP}" ]] || fail "could not resolve cowrie container IP"
echo "target: ${CONT_IP}:2222"

CREDS_FILE="${SELF_DIR}/test-creds.env"
E2E=1
if [[ ! -f "${CREDS_FILE}" ]]; then
    echo "SKIP: ${CREDS_FILE} not found."
    echo "      Deployed credentials are server-only (gitignored)."
    echo "      Copy test-creds.env.example -> test-creds.env and fill them in."
    E2E=0
fi

ssh_try() {
    sshpass -p "$2" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -p 2222 "$1@${CONT_IP}" "$3" 2>&1
}

check_valid() {
    out="$(ssh_try "$1" "$2" "hostname; whoami")"
    if grep -q "srv04" <<<"${out}" && grep -q "^$1$" <<<"${out}" && ! grep -q "I have no name" <<<"${out}"; then
        pass "login $1/<valid> authenticated -> srv04 shell as $1"
    else
        fail "login $1/<valid> did not produce clean shell: $(head -3 <<<"${out}")"
    fi
}

check_invalid() {
    out="$(ssh_try "$1" "$2" "hostname")"
    if grep -qiE "permission denied" <<<"${out}"; then
        pass "login $1/$2 correctly rejected"
    else
        fail "login $1/$2 was NOT rejected: $(head -3 <<<"${out}")"
    fi
}

if [[ ${E2E} -eq 1 ]]; then
    set -a; source "${CREDS_FILE}"; set +a
    # >=3 valid (test-creds.env provides >=1 exact and >=1 regex match)
    for i in 1 2 3 4; do
        uvar="VALID${i}_USER"; pvar="VALID${i}_PASS"
        [[ -n "${!uvar:-}" && -n "${!pvar:-}" ]] && check_valid "${!uvar}" "${!pvar}"
    done
    # >=3 invalid (bot noise must always fail)
    check_invalid root  '123456'
    check_invalid admin 'admin'
    check_invalid deploy 'wrongpass'
fi

echo ""
echo "=== 5/5 log verification ==="
if [[ ${E2E} -eq 1 ]]; then
    sleep 2
    tail -n 300 "${LOG}" > /tmp/mod07_test_log.$$
    if grep -q '"eventid":"cowrie.login.success"' /tmp/mod07_test_log.$$; then
        pass "cowrie.login.success recorded"
    else
        fail "no login.success in log tail"
    fi
    if grep -q '"eventid":"cowrie.login.failed"' /tmp/mod07_test_log.$$; then
        pass "cowrie.login.failed recorded"
    else
        fail "no login.failed in log tail"
    fi
    rm -f /tmp/mod07_test_log.$$
else
    echo "SKIP: log verification (E2E skipped)"
fi

echo ""
if [[ ${FAIL} -eq 0 ]]; then
    echo "==> ALL TESTS PASSED"
    exit 0
else
    echo "==> TESTS FAILED" >&2
    exit 1
fi
