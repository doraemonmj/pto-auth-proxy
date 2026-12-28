#!/usr/bin/env bash
# test_proxy.sh — self-test for the authenticated SOCKS5 entry point.
#
# Run this on the proxy host as your Linux user. It walks you through
# every check needed to confirm the new proxy works for you, without
# changing the configured upstream or other users' connections.
#
# Usage:
#   pto-auth-proxy test
set +x
set -u

PROXY_HOST=${PTO_AUTH_PROXY_LISTEN_HOST:-127.0.0.1}
PROXY_PORT=${PTO_AUTH_PROXY_SOCKS_PORT:-20808}
GROUP=${PTO_AUTH_PROXY_GROUP:-proxyusers}
USER_NAME=$(id -un)

pass()   { printf '\033[32m✓\033[0m %s\n' "$*"; }
fail()   { printf '\033[31m✗\033[0m %s\n' "$*"; }
info()   { printf '\033[36m•\033[0m %s\n' "$*"; }
header() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

# ---- 1. Group membership -------------------------------------------------
header "Step 1: group membership"
if id -nG "$USER_NAME" | tr ' ' '\n' | grep -qx "$GROUP"; then
  pass "$USER_NAME is in group '$GROUP'"
else
  fail "$USER_NAME is NOT in group '$GROUP'"
  info "  Ask the admin to run:  sudo usermod -aG $GROUP $USER_NAME"
  info "  Then log OUT of ssh and log back IN (group changes require a new session)."
  exit 1
fi

# ---- 2. Port reachable ---------------------------------------------------
header "Step 2: proxy port reachable"
if command -v nc >/dev/null 2>&1; then
  if nc -z -w 3 "$PROXY_HOST" "$PROXY_PORT" 2>/dev/null; then
    pass "TCP $PROXY_HOST:$PROXY_PORT is open"
  else
    fail "cannot connect to $PROXY_HOST:$PROXY_PORT — proxy is not running"
    info "  Ask the admin to start auth_proxy.py"
    exit 1
  fi
else
  # nc absent → fall back to bash /dev/tcp
  if (exec 3<>"/dev/tcp/$PROXY_HOST/$PROXY_PORT") 2>/dev/null; then
    pass "TCP $PROXY_HOST:$PROXY_PORT is open (via bash /dev/tcp)"
    exec 3>&- 3<&-
  else
    fail "cannot connect to $PROXY_HOST:$PROXY_PORT — proxy is not running"
    exit 1
  fi
fi

# ---- 3. The CLI passes a verified proxy token over a private pipe. ----------
header "Step 3: authenticate"
if [[ ${1:-} == --token ]]; then
    IFS= read -r USER_PASS || exit 1
    [[ "$USER_PASS" =~ ^pto_[A-Za-z0-9_-]{43}$ ]] || exit 1
else
    read -r -s -p "Your Linux password: " USER_PASS || exit 1
    echo
    [[ -n "$USER_PASS" ]] || exit 1
fi

# Never expose proxy credentials in curl's argv. Ignore curlrc and NO_PROXY.
proxy_curl() {
    local credential="${USER_NAME}:${USER_PASS}"
    credential=${credential//\\/\\\\}
    credential=${credential//\"/\\\"}
    printf 'proxy-user = "%s"\n' "$credential" |
        curl -q --config - --noproxy "" --socks5-hostname "${PROXY_HOST}:${PROXY_PORT}" "$@"
}

CODE_OK=$(proxy_curl --max-time 10 -sS https://github.com/ -o /dev/null -w '%{http_code}') || {
    fail "GitHub connection failed. Check the proxy and upstream network."
    exit 1
}
if [[ "$CODE_OK" =~ ^[1-5][0-9][0-9]$ && "$CODE_OK" != 407 ]]; then
    pass "authenticated request went through (HTTP $CODE_OK)"
else
    fail "authenticated request failed"
    exit 1
fi

info "Skipping the wrong-password check because it consumes faillock counters"
info "(deny=3 unlock_time=60)."

# ---- 4. Whitelist checks -------------------------------------------------
header "Step 4: service whitelist positive tests"
SERVICE_OK=1
for dest in "api.github.com" "api.anthropic.com" "api.openai.com"; do
  CODE=$(proxy_curl --max-time 10 -sS \
      "https://${dest}/" -o /dev/null \
      -w '%{http_code}' 2>&1 || true)
  if [ "$CODE" -gt 0 ] 2>/dev/null && [ "$CODE" -ne 407 ]; then
    pass "$dest reachable (HTTP $CODE)"
  else
    fail "$dest FAILED (result: $CODE)"
    SERVICE_OK=0
  fi
done
if [ "$SERVICE_OK" -ne 1 ]; then
  exit 1
fi

header "Step 5: GitHub content retrieval"
_github_content() {
  local label=$1 url=$2 pattern=$3 body
  body=$(proxy_curl --max-time 20 -fsSL \
      "$url" 2>&1) || {
    fail "$label FAILED: $body"
    return 1
  }
  if printf '%s' "$body" | grep -Fq "$pattern"; then
    pass "$label returned expected content"
  else
    fail "$label returned data but expected marker was missing"
    return 1
  fi
}

GITHUB_CONTENT_OK=1
_github_content "GitHub repository page" \
  "https://github.com/openai/codex" "openai/codex" || GITHUB_CONTENT_OK=0
_github_content "GitHub repository API" \
  "https://api.github.com/repos/openai/codex" '"full_name": "openai/codex"' || GITHUB_CONTENT_OK=0
_github_content "GitHub raw file" \
  "https://raw.githubusercontent.com/openai/codex/main/README.md" "Codex CLI" || GITHUB_CONTENT_OK=0
if [ "$GITHUB_CONTENT_OK" -ne 1 ]; then
  fail "one or more GitHub content checks failed"
  exit 1
fi

# ---- 6. Whitelist negative test -----------------------------------------
header "Step 6: non-whitelisted domain must be blocked"
OUT=$(proxy_curl --max-time 5 -sS \
    https://www.baidu.com/ -o /dev/null \
    -w '%{http_code}' 2>&1 || true)
if printf '%s' "$OUT" | grep -qiE 'SOCKS5.*\(2\)|not allowed by ruleset'; then
  pass "www.baidu.com correctly denied (expected — not on whitelist)"
else
  fail "Expected a SOCKS5 policy denial, received: $OUT"
  exit 1
fi

# ---- 7. Completion -------------------------------------------------------
header "Step 7: complete"
pass "all proxy and GitHub content checks passed"
info "Use pto-auth-proxy refresh to reload your personal proxy configuration."
info "Do not print expanded proxy environment variables; they contain credentials."
