#!/usr/bin/env bash
# Static grep gates for proxmox-mcp (T-009). Run by `make grep-gates` / `make check`.
#
# Blunt by design: a match in a comment or docstring also fails, so rephrase
# the prose instead of weakening a pattern. Every exception is an explicit
# file listed next to its rule below; changing one needs Security review.
#
#   SR-05  no URL paths built by f-string / % / .format / + / join outside
#          validation.py and endpoints.py
#   SR-20  exactly one `.get_secret_value()` call in src/, in auth.py (D-05)
#   SR-03  no subprocess / os.system / os.exec* / os.spawn* / os.popen / pty / fork
#   SR-26  no verify=False, trust_env=True, follow_redirects=True or unverified
#          contexts; CERT_NONE / check_hostname=False only in tls.py
#   SR-05  SafePath( and SafePath._TOKEN appear only in validation.py (V-2)
#   SR-34  no print(, sys.stdout writes or handlers on stdout in src/ (stdout is
#          the MCP transport); comparing a stream against sys.stdout is allowed.
#          SR-43: cli/emit.py alone may call sys.stdout.write (operator command line), and
#          no other form; proxmox_mcp.cli is imported only by cli/ and __main__.py
#   D-03   no httpx / httpcore / respx imports (httpx2 is the only HTTP stack)
#   SEC-CODING 4  no eval / exec / pickle / marshal / yaml.load / shell=True /
#          dynamic imports in src/
#   D-11 (Part C review findings):
#   G-1    `_secret_value` and `_unwrap` only in auth.py; exactly one `get_secret_value`
#          occurrence (call or reference) in src/, in auth.py
#   G-2    no asyncio subprocesses, multiprocessing, ProcessPoolExecutor, ctypes
#   G-3    no urljoin / posixpath / PurePosixPath (paths come from build_path)
#   G-4    no object.__new__, builtins.eval, importlib.util, runpy
#   G-5    no CERT_OPTIONAL, numeric TLS/env/redirect flags; verify_mode=,
#          VERIFY_X509_PARTIAL_CHAIN and the default-trust loaders only in tls.py
#   G-6    no open(1 / os.fdopen(1 / "/dev/stdout" (stdout is the MCP transport)
#   D-03   httpx2 is imported only by client.py
#   OB-1   no model_rebuild() / model_fields[...] / model_config[...] in src/ (models are fixed at
#          class creation, after the output.py checks have run)
#
# Text inside RST double backticks (``like this``) is prose: a backtick cannot
# precede a name in Python code, so the G-4 rule skips that form.
set -euo pipefail

cd "$(dirname "$0")/.."

SRC=src/proxmox_mcp
PY_DIRS=(src tests scripts)
failures=0

# fail_on_matches RULE MESSAGE [ALLOWED_FILE...] < grep output
fail_on_matches() {
    local rule="$1" message="$2"
    shift 2
    local line file allowed ok
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        file="${line%%:*}"
        ok=0
        for allowed in "$@"; do
            [[ "$file" == "$allowed" ]] && ok=1
        done
        if [[ $ok -eq 0 ]]; then
            printf '%s: %s\n    %s\n' "$rule" "$message" "$line" >&2
            failures=$((failures + 1))
        fi
    done
}

# search PATTERN DIR... : grep -E over *.py files, "file:line:text" output, never fails.
search() {
    local pattern="$1"
    shift
    grep -rnE --include='*.py' -- "$pattern" "$@" 2>/dev/null || true
}

API_ROOTS='(nodes|cluster|access|storage|pools|version|pool)'

# ---------------------------------------------------------------- SR-05
fail_on_matches SR-05 "f-string URL path" "$SRC/validation.py" "$SRC/endpoints.py" \
    < <(search "f[\"'][^\"']*/${API_ROOTS}\\b" "$SRC")
fail_on_matches SR-05 "URL path built with %, + or .format" \
        "$SRC/validation.py" "$SRC/endpoints.py" \
    < <(search "[\"']/${API_ROOTS}[^\"']*[\"']\\s*(%|\\+|\\.format\\()" "$SRC")
fail_on_matches SR-05 "string concatenated onto a path" \
        "$SRC/validation.py" "$SRC/endpoints.py" \
    < <(search "\\+\\s*[\"']/" "$SRC")
fail_on_matches SR-05 "path built with '/'.join" "$SRC/validation.py" "$SRC/endpoints.py" \
    < <(search "[\"']/[\"']\\s*\\.join\\(" "$SRC")

# ---------------------------------------------------------------- SR-20 (D-05)
secret_calls="$(search '\.get_secret_value\(' "$SRC")"
fail_on_matches SR-20 "get_secret_value() outside auth.py" "$SRC/auth.py" <<<"$secret_calls"
auth_count="$(grep -c "^$SRC/auth.py:" <<<"$secret_calls" || true)"
if [[ "$auth_count" -ne 1 ]]; then
    printf 'SR-20: expected exactly one .get_secret_value() call in %s/auth.py, found %s\n' \
        "$SRC" "$auth_count" >&2
    failures=$((failures + 1))
fi

# ---------------------------------------------------------------- SR-03
fail_on_matches SR-03 "process execution" \
    < <(search '(^|[^A-Za-z0-9_])(import[[:space:]]+(subprocess|pty)|from[[:space:]]+(subprocess|pty)[[:space:]]+import|os\.(system|exec[a-z]*|spawn[a-z]*|popen|fork[a-z]*|posix_spawn[a-z]*)[[:space:]]*\()' "$SRC")

# ---------------------------------------------------------------- SR-26
fail_on_matches SR-26 "TLS verification / env trust / redirects weakened" \
    < <(search 'verify[[:space:]]*=[[:space:]]*False|trust_env[[:space:]]*=[[:space:]]*True|follow_redirects[[:space:]]*=[[:space:]]*True|_create_unverified_context' "$SRC")
fail_on_matches SR-26 "certificate checks disabled outside tls.py" "$SRC/tls.py" \
    < <(search 'CERT_NONE|check_hostname[[:space:]]*=[[:space:]]*False' "$SRC")

# ---------------------------------------------------------------- SR-34
fail_on_matches SR-34 "write to stdout (reserved for the MCP transport)" \
    < <(search 'sys\.__stdout__\.(write|writelines|buffer|fileno)|sys\.stdout\.(writelines|buffer|fileno)' "$SRC")
fail_on_matches SR-34 "write to stdout (reserved for the MCP transport)" "$SRC/cli/emit.py" \
    < <(search 'sys\.stdout\.write([^A-Za-z0-9_]|$)' "$SRC")
fail_on_matches SR-34 "write to stdout (reserved for the MCP transport)" \
    < <(search '(^|[^A-Za-z0-9_.])print[[:space:]]*\(|StreamHandler\([[:space:]]*sys\.(__)?stdout|(stream|file)[[:space:]]*=[[:space:]]*sys\.(__)?stdout|redirect_stdout|os\.write\([[:space:]]*1[[:space:]]*,' "$SRC")

# ---------------------------------------------------------------- SR-43 (T192-1)
# A server module that imports the command line could reach cli/emit.py. The last
# alternative catches a name on its own line inside a parenthesised import.
fail_on_matches SR-43 "command line imported outside cli/ and __main__.py" "$SRC/__main__.py" \
    < <(search 'proxmox_mcp\.cli([^A-Za-z0-9_]|$)|from[[:space:]]+\.+cli([[:space:].]|$)|from[[:space:]]+(proxmox_mcp|\.+)[[:space:]]+import[[:space:]]+([^#]*[^A-Za-z0-9_])?cli([^A-Za-z0-9_]|$)|^[[:space:]]+cli([[:space:]]+as[[:space:]]+[A-Za-z0-9_]+)?,?[[:space:]]*$' "$SRC" \
        | grep -v "^$SRC/cli/" || true)

# ---------------------------------------------------------------- SR-05 (V-2)
fail_on_matches SR-05 "SafePath constructed / _TOKEN used outside validation.py" \
    "$SRC/validation.py" \
    < <(search '(^|[^A-Za-z0-9_])SafePath[[:space:]]*\(|(^|[^A-Za-z0-9])_TOKEN([^A-Za-z0-9_]|$)' "$SRC")

# ---------------------------------------------------------------- D-03
fail_on_matches D-03 "httpx/httpcore/respx import (use httpx2)" \
    < <(search '^[[:space:]]*(import|from)[[:space:]]+(httpx|httpcore|respx)([[:space:].]|$)' "${PY_DIRS[@]}")

# ---------------------------------------------------------------- dangerous builtins
fail_on_matches SEC-CODING "dynamic code execution / unsafe deserialization" \
    < <(search '(^|[^A-Za-z0-9_.])(eval|exec|compile|__import__)[[:space:]]*\(|^[[:space:]]*(import|from)[[:space:]]+(pickle|marshal|shelve|dill)([[:space:].]|$)|yaml\.(unsafe_)?load[[:space:]]*\(|shell[[:space:]]*=[[:space:]]*True|importlib\.import_module' "$SRC")

# ---------------------------------------------------------------- G-1 (D-05)
fail_on_matches G-1 "_secret_value referenced outside auth.py" "$SRC/auth.py" \
    < <(search '_secret_value' "$SRC")
fail_on_matches G-1 "auth._unwrap referenced outside auth.py" "$SRC/auth.py" \
    < <(search '(^|[^A-Za-z0-9_])_unwrap([^A-Za-z0-9_]|$)' "$SRC")
secret_refs="$(search 'get_secret_value' "$SRC")"
total_refs="$(grep -c . <<<"$secret_refs" || true)"
auth_refs="$(grep -c "^$SRC/auth.py:" <<<"$secret_refs" || true)"
if [[ "$total_refs" -ne 1 || "$auth_refs" -ne 1 ]]; then
    printf 'G-1: expected exactly one get_secret_value occurrence in src/, in auth.py; found %s (%s in auth.py)\n' \
        "$total_refs" "$auth_refs" >&2
    failures=$((failures + 1))
fi

# ---------------------------------------------------------------- G-2
fail_on_matches G-2 "process creation / native code" \
    < <(search 'create_subprocess_(exec|shell)|(^|[^A-Za-z0-9_])multiprocessing([^A-Za-z0-9_]|$)|ProcessPoolExecutor|(^|[^A-Za-z0-9_])ctypes([^A-Za-z0-9_]|$)' "$SRC")

# ---------------------------------------------------------------- G-3
fail_on_matches G-3 "URL/path joining outside build_path" \
    < <(search 'urljoin|(^|[^A-Za-z0-9_])posixpath([^A-Za-z0-9_]|$)|PurePosixPath' "$SRC")

# ---------------------------------------------------------------- G-4
fail_on_matches G-4 "constructor bypass / dynamic code" \
    < <(search '(^|[^A-Za-z0-9_`])object\.__new__|builtins\.(eval|exec|compile|__import__)|importlib\.util|(^|[^A-Za-z0-9_])runpy([^A-Za-z0-9_]|$)' "$SRC")

# ---------------------------------------------------------------- G-5
fail_on_matches G-5 "TLS verification / env trust / redirects weakened" \
    < <(search 'CERT_OPTIONAL|check_hostname[[:space:]]*=[[:space:]]*0|(trust_env|follow_redirects)[[:space:]]*=[[:space:]]*1' "$SRC")
fail_on_matches G-5 "TLS context setting outside tls.py" "$SRC/tls.py" \
    < <(search 'verify_mode[[:space:]]*=|VERIFY_X509_PARTIAL_CHAIN|create_default_context|load_default_certs|set_default_verify_paths' "$SRC")

# ---------------------------------------------------------------- G-6
fail_on_matches G-6 "write to stdout by file descriptor or path" \
    < <(search '(^|[^A-Za-z0-9_.])open[[:space:]]*\([[:space:]]*1[[:space:]]*[,)]|fdopen[[:space:]]*\([[:space:]]*1[[:space:]]*[,)]|/dev/stdout' "$SRC")

# ---------------------------------------------------------------- D-03 (structural)
fail_on_matches D-03 "httpx2 imported outside client.py" "$SRC/client.py" \
    < <(search '^[[:space:]]*(import|from)[[:space:]]+httpx2([[:space:].]|$)' "$SRC")

# ---------------------------------------------------------------- OB-1
fail_on_matches OB-1 "model_rebuild / model_fields[...] / model_config[...] (models are fixed at class creation)" \
    < <(search 'model_rebuild|model_(fields|config)[[:space:]]*\[' "$SRC")

if [[ $failures -gt 0 ]]; then
    printf 'grep gates: %d violation(s)\n' "$failures" >&2
    exit 1
fi
printf 'grep gates: OK\n' >&2
