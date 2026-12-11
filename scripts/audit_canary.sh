#!/usr/bin/env bash
# Known-vulnerable pin canary (SR-39 verify, T-133): the pip-audit invocation used by
# `make audit` MUST fail on a requirements file that pins a package with known
# vulnerabilities. Exit 0 = the pipeline correctly fails on the canary; exit 1 = the
# canary was NOT detected (the audit gate is broken); exit 2 = could not tell (no
# network to the vulnerability service), which CI treats as a failure too.
set -euo pipefail
cd "$(dirname "$0")/.."

UV=${UV:-uv}
canary=scripts/audit_canary_requirements.txt
out=$(mktemp)
trap 'rm -f "$out"' EXIT

set +e
"$UV" run --frozen pip-audit --strict --disable-pip --no-deps -r "$canary" >"$out" 2>&1
rc=$?
set -e

if [ "$rc" -eq 0 ]; then
    echo "audit_canary: pip-audit PASSED on a known-vulnerable pin; the gate is broken" >&2
    cat "$out" >&2
    exit 1
fi
if grep -Eq 'PYSEC-|GHSA-|CVE-' "$out"; then
    echo "audit_canary: ok (pip-audit rejected the canary, exit $rc)"
    exit 0
fi
echo "audit_canary: pip-audit failed (exit $rc) without reporting a vulnerability; no network?" >&2
cat "$out" >&2
exit 2
