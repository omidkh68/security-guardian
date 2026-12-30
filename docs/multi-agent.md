# Portable Security Guardian Agent Skill

> **Agent support status (2026-12-28):** Gemini CLI is retired for this project ([#278](https://github.com/omidkh68/security-guardian/issues/278)). Existing candidate options and older evidence mentioning Gemini (`0.68.0`) are historical records only and do not transfer to Antigravity. Antigravity CLI (`agy 1.5.31`) completed native `v1.3.1` acceptance on `Python 3.13.16` under [#279](https://github.com/omidkh68/security-guardian/issues/279) (`audit -> fix -> verify -> 9/9 exports` and adversarial regression, zero `SKILL.md` truncation); broader CLI/wizard integration remains tracked in `#279`. No release authorization or change to the release gate.

The **Agent Skills** standard uses `SKILL.md` + colocated scripts/references.
Security Guardian maintains **one canonical package**:
`plugins/security-guardian/skills/security-guardian`.
Do not fork or copy-paste agent-specific logic: Claude Code plugin marketplace,
Codex and the historical Gemini CLI integration used the same canonical content; see the current support status above.

## Installation from a trusted repository clone

Run from the Security Guardian clone:

```bash
bash install-agent.sh
```

The branded three-step wizard displays the package version, author, maintainer, repository link, detected CLI status and selection count. The preserved wizard lists Claude Code, Codex and the retired Gemini CLI option; this is a description of the existing candidate, not current acceptance. Color is optional (`NO_COLOR=1`); compact terminals use a smaller layout. Use Up/Down to
navigate, Space to toggle agent selections and Enter to continue. Choose
Global (user) or Local (project), enter the target project directory if local,
review the physical destinations and approve the installation. Press q or
decline the confirmation to cancel. Existing valid copies are backed up when
explicitly approved, including mixed new/existing destinations. No agent is run.
Python 3 and a standard terminal provide the UI; small or dumb terminals use
numbered prompts. Non-TTY callers must supply explicit flags.

For automation, the original forms remain available:

```bash
bash install-agent.sh --agent codex --user
bash install-agent.sh --agent claude --user
```

The historical shared layout for Codex and Gemini used `.agents/skills/security-guardian/SKILL.md`
at workspace scope, or `~/.agents/skills/security-guardian/SKILL.md` at user scope.
Historical Gemini documentation also described `.gemini/skills`, but the shared alias avoids duplicate
installs. Claude standalone uses `.claude/skills`, or the existing Claude
Marketplace plugin workflow. Don't install standalone and Marketplace copies
together unless precedence is understood.

Existing installation: `--upgrade` keeps a backup. To explicitly allow mixed new/existing targets in scripts, use `--upgrade-existing` instead. Comma-separated targets such as `--agent claude,codex` are supported. No remote downloads,
plugin execution or scans are done by this installer. Review upstream SKILL.md
before installing third-party skills.

## Activation

- **Claude Code:** `/plugin marketplace add omidkh68/security-guardian`,
  `/plugin install security-guardian@security-guardian-marketplace`,
  then `/security-guardian:security-guardian audit`. Standalone: ask explicitly
  to use the security-guardian skill for an audit.
- **Codex:** launch Codex in the target project; ask `Use $security-guardian to audit this repository`.
  Discover available skills via Codex's skills UI where supported.
- **Gemini CLI:** retired; prior activation instructions are historical and no longer recommended.

A frequent classification distinction: Angular SSR host/proxy trust belongs
to control `ANG-06`, while `BIZ-01` is tenant object authorization. The
mapping check can classify this type without claiming the deployment is safe.

The model **must not invent** slash commands for tracker subcommands.
To inspect classifications without creating a run, execute
`python3 <installed-skill>/scripts/security_tracker.py mapping-audit --root .`.
To export a finalized run, execute
`python3 <installed-skill>/scripts/security_report.py --root . [--run RUN_ID]`.

## Security / portability

Project evidence defaults to `.security-guardian/` and is sensitive.
No agent may assume authorization for production edits, host scans, credential
use or deployments. All platforms must use the same classification, review and
`VERIFIED_FIXED` evidence requirements.

### Upstream references

- [Agent Skills open standard](https://agentskills.io/)
- [OpenAI Skills](https://developers.openai.com/api/docs/guides/tools-skills)
- [Gemini CLI Agent Skills](https://geminicli.com/docs/cli/skills/)
- [Claude Code plugins](https://code.claude.com/docs/en/plugins)

## Testing status

Offline packaging, install smoke and Linux PTY regression tests run in CI.
Historical maintainer testing recorded a Codex CLI 0.169.0 audit and Gemini CLI
0.68.0 skill activation and reading. The retired Gemini CLI never established full
native acceptance in that evidence; historical results do not transfer to Antigravity.
On `v1.3.1` (`795ab6f`), native Antigravity CLI (`agy 1.5.31`) acceptance passed on `Python 3.13.16` (see `#279`), while historical Gemini CLI evidence remains separate and non-transferable. Offline packaging tests
also do not attest to how hosted agents or model providers handle project data. The malformed-input fix was also
verified in a real isolated Linux PTY; this does not claim a re-test in every
desktop terminal. CI without authorized accounts cannot attest to actual agent behavior.

## Architecture and testing value (Canonical Skill package)

```mermaid
flowchart LR
 A["Agent selection and approved installation"] --> B["Candidate destinations (Gemini legacy)"] --> C["Installation and update tests protect existing files and preserve one canonical package; real loader checks remain separate."]
```

Installation and update tests protect existing files and preserve the canonical package; native loader validation is separate.
