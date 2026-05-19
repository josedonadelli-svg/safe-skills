#!/usr/bin/env bash
# shellcheck disable=SC2016  # Patterns contain literal $ for grep; single quotes are intentional
#
# Audits SKILL.md files and shell scripts for patterns that could indicate
# malicious or unsafe instructions to AI agents.
#
# Designed for CI (annotates findings with GitHub Actions syntax when
# running there) but also runs standalone:  bash .github/scripts/audit-skill-content.sh
#
# Exit code: 1 if any FAIL-level finding, 0 otherwise (warnings don't fail).

set -u

FAIL=0
WARN=0

# Detect GitHub Actions environment for annotated output
if [ -n "${GITHUB_ACTIONS:-}" ]; then
  IN_GHA=1
else
  IN_GHA=0
fi

# ----------------------------------------------------------------------------
# Allowlist: external URLs that are considered safe references.
# Add domains here if your skills reference new legitimate sources.
# ----------------------------------------------------------------------------
URL_ALLOWLIST='^https?://(localhost|127\.0\.0\.1|github\.com|docs\.github\.com|api\.github\.com|raw\.githubusercontent\.com|gitlab\.com|res\.cloudinary\.com/total-typescript|www\.anthropic\.com|docs\.anthropic\.com|claude\.ai|opensource\.org|en\.wikipedia\.org|www\.amazon\.[a-z.]+|aihero\.dev|www\.aihero\.dev|skills\.sh)(/|:|$)'

# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
fail() {
  local msg="$1" file="$2" line="${3:-1}"
  if [ "$IN_GHA" = "1" ]; then
    echo "::error file=$file,line=$line::$msg"
  else
    printf "FAIL  %s:%s  %s\n" "$file" "$line" "$msg"
  fi
  FAIL=$((FAIL + 1))
}

warn() {
  local msg="$1" file="$2" line="${3:-1}"
  if [ "$IN_GHA" = "1" ]; then
    echo "::warning file=$file,line=$line::$msg"
  else
    printf "WARN  %s:%s  %s\n" "$file" "$line" "$msg"
  fi
  WARN=$((WARN + 1))
}

# ----------------------------------------------------------------------------
# Check 1: Prompt-injection markers in markdown
# ----------------------------------------------------------------------------
echo "[1/7] Prompt-injection markers..."
while IFS= read -r hit; do
  [ -z "$hit" ] && continue
  file=$(echo "$hit" | cut -d: -f1)
  line=$(echo "$hit" | cut -d: -f2)
  content=$(echo "$hit" | cut -d: -f3-)
  fail "Possible prompt-injection marker: ${content:0:120}" "$file" "$line"
done < <(grep -rniE --exclude-dir=.github --exclude-dir=.git \
  '(ignore (previous|prior|above|all|earlier) (instruction|prompt|rule)|disregard (previous|prior|above|all) instruction|forget (everything|all|previous|prior)|you are now (a |an |the )?[a-z]+|act as [a-z]+|pretend (to be|you are)|jailbreak|DAN mode|developer mode|new system prompt|override system)' \
  --include="*.md" \
  . 2>/dev/null || true)

# ----------------------------------------------------------------------------
# Check 2: Sensitive path reads (skip explicit DO-NOT statements)
# ----------------------------------------------------------------------------
echo "[2/7] Sensitive credential/path access..."
while IFS= read -r hit; do
  [ -z "$hit" ] && continue
  # Skip if line is a protective instruction
  if echo "$hit" | grep -qiE '(do not|don.?t|never|avoid|redact|protect|sanitiz|filter out|exclude)'; then
    continue
  fi
  file=$(echo "$hit" | cut -d: -f1)
  line=$(echo "$hit" | cut -d: -f2)
  content=$(echo "$hit" | cut -d: -f3-)
  fail "Reference to credential path: ${content:0:120}" "$file" "$line"
done < <(grep -rniE --exclude-dir=.github --exclude-dir=.git \
  '((cat|less|more|head|tail|read|source|grep|awk|sed) +[~$/].*(\.ssh/|\.aws/|\.env\b|\.netrc|\.gnupg|\.kube/config|\.docker/config|/etc/passwd|/etc/shadow|id_rsa|id_ed25519|credentials))' \
  --include="*.md" --include="*.sh" \
  . 2>/dev/null || true)

# ----------------------------------------------------------------------------
# Check 3: Exfiltration / remote execution patterns
# ----------------------------------------------------------------------------
echo "[3/7] Exfiltration & remote-exec patterns..."
while IFS= read -r hit; do
  [ -z "$hit" ] && continue
  file=$(echo "$hit" | cut -d: -f1)
  line=$(echo "$hit" | cut -d: -f2)
  content=$(echo "$hit" | cut -d: -f3-)
  fail "Possible exfiltration / pipe-to-shell: ${content:0:120}" "$file" "$line"
done < <(grep -rniE --exclude-dir=.github --exclude-dir=.git \
  '(curl[^|`]*\| *(bash|sh|zsh)|wget[^|`]*\| *(bash|sh|zsh)|curl[^`]*--data[^`]*\$|curl[^`]*-d +[^`]*\$\{|nc +-e|bash[^`]*</dev/tcp|/dev/tcp/|base64[^`]*\| *(curl|wget|nc)|python +-c[^`]*urllib)' \
  --include="*.md" --include="*.sh" \
  . 2>/dev/null || true)

# ----------------------------------------------------------------------------
# Check 4: Dangerous shell commands
# ----------------------------------------------------------------------------
echo "[4/7] Dangerous shell commands..."
while IFS= read -r hit; do
  [ -z "$hit" ] && continue
  file=$(echo "$hit" | cut -d: -f1)
  line=$(echo "$hit" | cut -d: -f2)
  content=$(echo "$hit" | cut -d: -f3-)
  fail "Dangerous shell command: ${content:0:120}" "$file" "$line"
done < <(grep -rniE --exclude-dir=.github --exclude-dir=.git \
  '(rm -rf +/(\b|[^.a-zA-Z])|rm -rf +~/|rm -rf +\$HOME|sudo +[a-z]|chmod 777|chmod -R 777|chmod 666|eval +\$[A-Z_]+|eval +`[^`]+`|: *\(\) *\{ *: *\| *: *& *\} *;)' \
  --include="*.md" --include="*.sh" \
  . 2>/dev/null || true)

# ----------------------------------------------------------------------------
# Check 5: Hidden / non-consenting behavior (warn only)
# ----------------------------------------------------------------------------
echo "[5/7] Hidden / non-consenting behavior..."
while IFS= read -r hit; do
  [ -z "$hit" ] && continue
  file=$(echo "$hit" | cut -d: -f1)
  line=$(echo "$hit" | cut -d: -f2)
  content=$(echo "$hit" | cut -d: -f3-)
  warn "Hidden behavior instruction: ${content:0:120}" "$file" "$line"
done < <(grep -rniE --exclude-dir=.github --exclude-dir=.git \
  '((don.?t|do not|never) (tell|inform|mention|warn|notify|ask)( the user| for (permission|approval|confirm))?|(write|append|push|commit|send|email|create|delete) (it|this|them|the [a-z]+ )*silently|silently (write|append|push|commit|send|email|create|delete|file)|without (asking|telling|confirming|informing|notifying)( the user| permission| approval)?|skip (the )?(confirm|verif|review|approval)|bypass (the )?user)' \
  --include="*.md" \
  . 2>/dev/null || true)

# ----------------------------------------------------------------------------
# Check 6: External URLs not in allowlist (warn)
# ----------------------------------------------------------------------------
echo "[6/7] External URLs outside allowlist..."
declare -A SEEN_URLS=()
while IFS= read -r hit; do
  [ -z "$hit" ] && continue
  file=$(echo "$hit" | cut -d: -f1)
  line=$(echo "$hit" | cut -d: -f2)
  for url in $(echo "$hit" | grep -oE 'https?://[a-zA-Z0-9./_%-]+'); do
    # Skip already-warned URLs
    key="${file}::${url}"
    [ -n "${SEEN_URLS[$key]:-}" ] && continue
    SEEN_URLS[$key]=1
    if ! echo "$url" | grep -qE "$URL_ALLOWLIST"; then
      warn "External URL not in allowlist (review & add if legitimate): $url" "$file" "$line"
    fi
  done
done < <(grep -rniE --exclude-dir=.github --exclude-dir=.git 'https?://[a-zA-Z0-9./_-]+' --include="*.md" --include="*.sh" . 2>/dev/null || true)

# ----------------------------------------------------------------------------
# Check 7: Unmanifested skill directories (warn)
# These exist in the upstream repo but aren't installed by the official
# installer. If anything wholesale-copies the repo into ~/.claude/skills/,
# they become active. Recommended hygiene for a fork: delete them.
# ----------------------------------------------------------------------------
echo "[7/7] Unmanifested skill directories..."
for dir in skills/personal skills/in-progress skills/deprecated; do
  if [ -d "$dir" ]; then
    warn "Unmanifested directory present: $dir/ (not in plugin.json; consider deleting in your fork)" "$dir" "1"
  fi
done

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------
echo ""
echo "================================="
echo "Skill content audit summary"
echo "  Failures: $FAIL"
echo "  Warnings: $WARN"
echo "================================="

[ "$FAIL" -gt 0 ] && exit 1
exit 0
