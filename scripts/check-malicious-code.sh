#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FAILURES=0

echo "=== [1/4] Scanning for Forbidden Dropped Files & Directories ==="
FORBIDDEN_FILES=$(find . \
  -path "./.git" -prune -o \
  -path "./node_modules" -prune -o \
  -path "./.next" -prune -o \
  \( \
    -path "./.vscode" -o -path "./.vscode/*" -o \
    -path "./.idea" -o -path "./.idea/*" -o \
    -iname "*.bat" -o -iname "*.cmd" -o -iname "*.ps1" -o -iname "*.vbs" -o \
    -iname "*.exe" -o -iname "*.dll" -o -iname "*.scr" -o -iname "*.msi" -o \
    -iname "*.com" -o -iname "*.pif" \
  \) -print)

if [[ -n "$FORBIDDEN_FILES" ]]; then
  echo "[FAIL] Forbidden files or directories detected:"
  echo "$FORBIDDEN_FILES"
  FAILURES=$((FAILURES + 1))
fi

UNAUTHORIZED_SH=$(find . \
  -path "./.git" -prune -o \
  -path "./node_modules" -prune -o \
  -path "./.next" -prune -o \
  -path "./scripts" -prune -o \
  -iname "*.sh" -print)

if [[ -n "$UNAUTHORIZED_SH" ]]; then
  echo "[FAIL] Unauthorized .sh scripts detected outside scripts/:"
  echo "$UNAUTHORIZED_SH"
  FAILURES=$((FAILURES + 1))
fi

echo "=== [2/4] Scanning for Remote Code Injection & Arbitrary Execution ==="
SCAN_DIRS=()
for d in app components lib hooks public styles; do
  [[ -d "$d" ]] && SCAN_DIRS+=("$d")
done

if [[ ${#SCAN_DIRS[@]} -gt 0 ]]; then
  INJECTION_HITS=$(grep -rnI -E \
    '(\beval\s*\(|new\s+Function\s*\(|child_process|execSync|spawnSync|setTimeout\s*\(\s*["'\''`]|setInterval\s*\(\s*["'\''`]|(curl|wget)\s+[^|]*\|\s*(ba)?sh|dangerouslySetInnerHTML)' \
    "${SCAN_DIRS[@]}" 2>/dev/null || true)

  if [[ -n "$INJECTION_HITS" ]]; then
    echo "[FAIL] Potential code injection or arbitrary execution patterns detected:"
    echo "$INJECTION_HITS"
    FAILURES=$((FAILURES + 1))
  fi
fi

echo "=== [3/4] Scanning for Obfuscated or Malformed Code ==="
if [[ ${#SCAN_DIRS[@]} -gt 0 ]]; then
  HEX_HITS=$(grep -rnI -E '(\\x[0-9a-fA-F]{2}){8,}' "${SCAN_DIRS[@]}" 2>/dev/null || true)
  if [[ -n "$HEX_HITS" ]]; then
    echo "[FAIL] Hex escape sequence obfuscation detected:"
    echo "$HEX_HITS"
    FAILURES=$((FAILURES + 1))
  fi

  UNICODE_HITS=$(grep -rnI -E '(\\u00[0-9a-fA-F]{2}){8,}' "${SCAN_DIRS[@]}" 2>/dev/null || true)
  if [[ -n "$UNICODE_HITS" ]]; then
    echo "[FAIL] Long unicode escape chain detected:"
    echo "$UNICODE_HITS"
    FAILURES=$((FAILURES + 1))
  fi

  BASE64_HITS=$(grep -rnI -E '(atob\s*\(|Buffer\.from\s*\([^)]*["'\'']base64["'\''])' "${SCAN_DIRS[@]}" 2>/dev/null || true)
  if [[ -n "$BASE64_HITS" ]]; then
    echo "[FAIL] Suspicious base64 decoding/execution in application layers:"
    echo "$BASE64_HITS"
    FAILURES=$((FAILURES + 1))
  fi
fi

BIDI_HITS=$(python3 -c '
import os
bidi = {"\u202a","\u202b","\u202c","\u202d","\u202e","\u2066","\u2067","\u2068","\u2069"}
skip = {".git", "node_modules", ".next"}
binary_exts = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip"}
hits = []
for root, dirs, files in os.walk("."):
    dirs[:] = [d for d in dirs if d not in skip]
    for f in files:
        if os.path.splitext(f)[1].lower() in binary_exts:
            continue
        p = os.path.join(root, f)
        try:
            with open(p, "r", encoding="utf-8") as fp:
                for idx, line in enumerate(fp, 1):
                    if any(ch in line for ch in bidi):
                        hits.append(f"{p}:{idx}")
        except Exception:
            pass
if hits:
    print("\n".join(hits))
' 2>/dev/null || true)

if [[ -n "$BIDI_HITS" ]]; then
  echo "[FAIL] Bidirectional Trojan-Source Unicode control characters detected:"
  echo "$BIDI_HITS"
  FAILURES=$((FAILURES + 1))
fi

LONG_LINE_HITS=$(python3 -c '
import os
dirs_to_check = ["app", "components", "lib", "hooks"]
hits = []
for d in dirs_to_check:
    if not os.path.isdir(d):
        continue
    for root, _, files in os.walk(d):
        for f in files:
            if f.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")):
                p = os.path.join(root, f)
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as fp:
                        for idx, line in enumerate(fp, 1):
                            if len(line) > 4000:
                                hits.append(f"{p}:{idx} (length={len(line)})")
                except Exception:
                    pass
if hits:
    print("\n".join(hits))
' 2>/dev/null || true)

if [[ -n "$LONG_LINE_HITS" ]]; then
  echo "[FAIL] Single-line obfuscated JS blobs (>4,000 chars) detected:"
  echo "$LONG_LINE_HITS"
  FAILURES=$((FAILURES + 1))
fi

echo "=== [4/4] Scanning for Supply-Chain & Secret Leaks ==="
if [[ -f "package.json" ]]; then
  HOOK_HITS=$(grep -nE '"(preinstall|install|postinstall)"\s*:' package.json || true)
  if [[ -n "$HOOK_HITS" ]]; then
    echo "[FAIL] Forbidden lifecycle hooks in package.json:"
    echo "$HOOK_HITS"
    FAILURES=$((FAILURES + 1))
  fi
fi

if [[ -f "pnpm-lock.yaml" ]]; then
  LOCK_HITS=$(grep -nE '(tarball:\s*http://|resolution:.*http://|(\s|:)(git\+|github:|file:))' pnpm-lock.yaml || true)
  if [[ -n "$LOCK_HITS" ]]; then
    echo "[FAIL] Non-HTTPS or untrusted tarball/git/file dependencies in pnpm-lock.yaml:"
    echo "$LOCK_HITS"
    FAILURES=$((FAILURES + 1))
  fi
fi

SECRET_HITS=$(grep -rnI -E \
  --exclude-dir={.git,node_modules,.next,scripts} \
  --exclude="pnpm-lock.yaml" \
  '(sk_live_[0-9a-zA-Z]{10,}|rk_live_[0-9a-zA-Z]{10,}|service_role["'\''\s:=]+[a-zA-Z0-9._-]{20,}|ghp_[0-9a-zA-Z]{20,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN (RSA |EC |OPENSSH |PRIVATE )?KEY-----)' \
  . 2>/dev/null || true)

if [[ -n "$SECRET_HITS" ]]; then
  echo "[FAIL] Hardcoded secret prefixes detected:"
  echo "$SECRET_HITS"
  FAILURES=$((FAILURES + 1))
fi

if [[ "$FAILURES" -gt 0 ]]; then
  echo "=== [RESULT] FAILED with $FAILURES security violation group(s). ==="
  exit 1
fi

echo "=== [RESULT] PASSED: 0 malicious, obfuscated, or leaked patterns detected. ==="
exit 0
