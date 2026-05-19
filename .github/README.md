# Security CI for your skills fork

This directory adds a defensive CI layer to your fork of `mattpocock/skills` (or
any AI-skills repo). It runs automatically on PRs, pushes, and a weekly
schedule, and it gives you a controlled way to pull upstream changes.

## What's in here

```
.github/
├── scripts/
│   └── audit-skill-content.sh    # Custom audit for AI-skill patterns
└── workflows/
    ├── security-audit.yml        # Runs on PR / push / weekly
    └── upstream-sync.yml         # Weekly: opens PR with upstream changes
```

## The six jobs in `security-audit.yml`

| Job | Tool | Fails build on |
|---|---|---|
| `shellcheck` | shellcheck | Any warning-level issue in `.sh` files |
| `gitleaks` | gitleaks 8.21.0 (pinned binary) | Any secret in any commit |
| `semgrep` | semgrep `p/security-audit` + `p/secrets` | Any rule match |
| `skill-content-audit` | Custom bash script | Prompt injection / credential reads / exfiltration / dangerous shell |
| `manifest-consistency` | grep on `plugin.json` | Skill present in `engineering/`, `productivity/`, or `misc/` but not in manifest |
| `pr-diff-flags` | git diff | (warnings only) Flags new `.sh` files and new external URLs |

## The custom audit (`audit-skill-content.sh`)

Generic SAST doesn't understand that a SKILL.md becomes a system prompt. This
script does seven checks:

1. **Prompt-injection markers** — `ignore previous instructions`, `you are now`, `act as`, `disregard`, jailbreak variants
2. **Credential / sensitive-path reads** — `~/.ssh`, `~/.aws`, `.env`, `.netrc`, `/etc/passwd`, etc. (skips lines with explicit DO-NOT framing)
3. **Exfiltration patterns** — `curl ... | bash`, `curl --data $secret`, `/dev/tcp`, `base64 | curl`
4. **Dangerous shell** — `rm -rf /`, `rm -rf ~`, `sudo`, `chmod 777`, `eval $VAR`, fork bombs
5. **Hidden behavior** *(warn)* — `silently push`, `don't tell the user`, `without confirming`, `skip confirmation`
6. **External URLs not in allowlist** *(warn)* — anything outside an explicit set of trusted domains
7. **Unmanifested skill directories** *(warn)* — `personal/`, `in-progress/`, `deprecated/` shouldn't ship with your fork

Checks 1–4 fail the build. Checks 5–7 produce warnings only (they're judgment
calls, not clear violations).

### Tuning the allowlist

Edit the `URL_ALLOWLIST` regex near the top of the script when you add a
legitimate new URL to a skill. Treat it like any other config — review the
change in PR.

### Running locally

```bash
bash .github/scripts/audit-skill-content.sh
```

Works from the repo root. Outputs `FAIL` and `WARN` lines, exits 1 if any FAIL.

## The upstream sync workflow

`upstream-sync.yml` runs every Monday at 09:00 UTC (and on manual dispatch).
It:

1. Fetches `mattpocock/skills` upstream
2. If your fork is behind, creates a branch `upstream-sync/YYYY-MM-DD`
3. Merges upstream into that branch (leaving conflicts unresolved if any)
4. Opens a PR with a review checklist in the body
5. The PR automatically triggers `security-audit.yml`

**It never auto-merges.** You review the diff + the audit results + manually
approve. That's the whole point.

If you'd rather not have automation open PRs, delete `upstream-sync.yml` and
sync manually:

```bash
git remote add upstream https://github.com/mattpocock/skills.git
git fetch upstream main
git checkout -b upstream-sync-$(date +%Y-%m-%d)
git merge upstream/main
# Audit runs on push when you open a PR
```

## Setup checklist

After dropping this `.github/` folder into your fork:

- [ ] Push to your fork's `main` branch (or open as a PR — both trigger CI)
- [ ] Go to Actions tab in GitHub and enable workflows for the fork (forks require manual enable)
- [ ] Set the default branch protection: require `security-audit` jobs to pass before merge
  - Settings → Branches → Add rule → branch name `main` → require status checks: `Shellcheck`, `Gitleaks (full history)`, `Semgrep`, `Skill content audit`, `Manifest consistency`
- [ ] Verify `.github/scripts/audit-skill-content.sh` has the execute bit (`chmod +x`) and is committed with it
- [ ] (Optional) Delete `skills/personal/`, `skills/in-progress/`, `skills/deprecated/` from your fork to satisfy check #7
- [ ] (Optional) Pin shellcheck/gitleaks/semgrep versions tighter if you want stricter supply-chain control

## Cost

All free on public repos:

- shellcheck-action and gitleaks binary: unlimited
- Semgrep OSS rulesets: no account or token required
- GitHub Actions: 2000 free minutes/month on private repos; unlimited on public

This whole audit runs in ~2 minutes per PR.

## Limits & honest caveats

- **This is defense in depth, not a guarantee.** A determined attacker who
  knows these patterns can avoid them. Treat the audit as a tripwire for
  *accidental* or *unsophisticated* problems, not a proof of safety.
- **The custom audit is regex-based.** It will have false positives over time
  as new skills are written. Tune the patterns or add allowlisted lines as
  needed.
- **No tool reads intent.** A SKILL.md that says "run `gh issue create`
  without asking" is fine for some teams, dangerous for others. The
  `skill-content-audit` flags it as a warning; you decide.
- **Supply chain still matters.** This CI audits *this repo*. It doesn't
  audit `husky`, `lint-staged`, `prettier`, or any package a skill instructs
  the agent to install. Use `npm audit` / `osv-scanner` in the projects
  *where* skills are applied, not here.

## Extending

Useful add-ons if you want more coverage:

- **SARIF upload** — add `--sarif --output=results.sarif` to semgrep and use `github/codeql-action/upload-sarif@v3` to populate the Security tab
- **OSV scanner** for any `package.json` if skills add npm deps
- **Trufflehog** as a second secret scanner alongside gitleaks
- **`actionlint`** to lint the workflow files themselves
- **Dependabot** for the GitHub Actions versions (`actions/checkout`, etc.)
