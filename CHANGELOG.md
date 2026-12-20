# Changelog

All notable changes to this open-source distribution are documented here. Dates are UTC and versions follow semantic versioning.

## [1.3.1] - 2026-12-20

### Fixed and Verified
- **Tracker root isolation (`#258`, PR `#307`, `16c5a34`):** Normalized `--root` conflict comparisons with `expanduser().resolve()` to match `root_and_store`, and added regression tests rejecting conflicting `--root` values across all 12 tracker subcommands with exit code `2` before any write.
- **Report receipt diagnostics and private approver visibility (`#277`, PR `#308`, `dd4a5b1`):** Added a privacy-safe `receipt_status` enum (`VALID`, `RECORDED`, `MISSING`, `INVALID`, `UNEXPECTED`, `NOT_APPLICABLE`) on test rows so downgrades to `UNKNOWN` remain diagnosable, and included `private_approver` only in private `technical` exports (`private_details=True`).
- **Bilingual documentation and security policy sync (`#258`, `#277`, `#54`, PRs `#311`, `#312`, `#313`):** Updated English and Persian documentation pairs (`docs/tracking*.md`, `docs/pdf-reporting*.md`, `docs/npm-distribution*.md`, `SECURITY.md`, `SECURITY-FA.md`), validated by `scripts/validate_package.py` and `scripts/audit_documentation.py` (62/62 EN/FA pairs, 32/32 command fences matched).
- **Fresh OpenSSF Scorecard and standards revalidation (`#159`, `#277`):** Executed `Standards acceptance evidence` run `#213` (`50603690646`) on `main` (`ca1bb1e`): OpenSSF Scorecard `v5.7.0` observed 9-check aggregate `8.5/10` (`Token-Permissions 10/10`, `Pinned-Dependencies 9/10` across four `npm install --package-lock-only` SBOM/lock steps, `Code-Review 0/10` with `independent_human_review: NOT_RUN`), and FIRST CVSS differential check `PASS` (0 mismatches).

### Known Limitations and Pending Independent Evidence
- **Git tracking boundary (`#256`):** `.gitignore` rules protect newly generated evidence only; files already tracked in Git are not retroactively protected.
- **Physical power-cut testing (`#46`):** Remains `NOT_RUN` (accepted scope exclusion).
- **Pending native/human acceptance:** Fresh native RC3/RC4 acceptance including real PDF review (`#256`, `#258`), end-to-end `install -> discovery -> audit -> report` acceptance on the published npm package (`#46`), retired Gemini CLI (`#278`) and unverified Antigravity CLI replacement (`#279`, `NOT_RUN`), and independent benchmark/holdout evaluation (`#37`).
- **Historical v1.3.0 deferrals (`#105`, `#273`, `#275`, `#276`):** Independent human review (`#273`), authorized real Android/iOS device testing (`#275`), and remaining MASVS/MASTG backlog (`#276`) are preserved as historical v1.3.0 decisions and are not automatically extended to `v1.3.1` without explicit maintainer approval.
- **Supply-chain follow-up:** Post-publish npm registry byte and SLSA provenance verification (`#160`) and OpenSSF Scorecard `Code-Review` improvements (`#159`) remain open.

## [Unreleased]

## [1.3.0] — 2026-12-15

- GitHub stable release published on 2026-12-15. Registry metadata, ownership and download digest were reported by the maintainer and reconciled with GitHub release evidence. Remaining acceptance limitations are tracked in #46, #64, #273 and #277; publication is not full acceptance.

- RC5 blockers: separate bounded unrelated-untracked preservation (1024 files) from selected verification (256), retaining existing byte/path/approval safeguards; group PDF evidence qualifications and flow scope tables by row. Engineering regressions only; fresh candidate acceptance pending review.


- RC4: preserve explicit tracker root in either CLI position; reject conflicting roots before writes; add a review-only missing-identifier equality hint and recognize test fixture skip metadata.

- Add a bounded access-file catch-return-true candidate hint, preserve initial candidate source line without changing stable IDs, and remove unnecessary PDF page breaks.

- Preserve preceding audit status and unrun control counts in verification reports; distinguish handbook mapping from standards mapping.

### Release candidate
- Prepared coherent v1.3.0 manifests for exact non-publishing candidate evidence before the stable release. The candidate preparation itself did not authorize tagging, staging or publication (#105).

### Compatibility
- Supported Python minimum becomes 3.11 (from 3.10), confirmed by the maintainer with fresh green CI (#647 on 5a80851); Linux PDF CI uses reviewed Pillow 13.0.0 locks. Existing core and PDF test coverage is retained on 3.11/3.12/3.13 (#159).

### Added
- Approved persistent scope and managed instruction preview/apply (#32); native runtime acceptance pending.
- Publish separate benchmark evidence JSON in CI with exact input hashes, reconstructed denominators and no pooled accuracy (#37, PR #145).
- Expose coverage gaps and unknown tool evidence in the shared privacy-safe PDF/JSON/Markdown projection (#36, PR #144).
- Reject malformed Semgrep output, out-of-root paths and silent coverage caps; report PARTIAL explicitly (#34, PR #143).
- Add framework coverage matrix v2 with exact reference fixture versions and uncertified target version status (#33, PR #142).
- Redesign management/technical PDF reports with visual dashboards, clickable section navigation and compact evidence cards without changing the privacy projection (#139).
- Revalidate official pinned standards identifiers and publish synthetic-only management/technical PDF review artifacts in CI (#97, #98).
- Require real NestJS guard/controller/HTTP owner and tenant state receipt fixture in isolated CI (#35).
- Record scoped remediation approval, pre/post Git fingerprints and rollback review without modifying application source (#35).
- Harden previously closed acceptance: immutable exposed benchmark labels, shared parser input validation, synchronized coverage versions, strict standards artifact grouping, unambiguous report evidence links and actionable fixed-unverified records (#107, #96, #94, #95, #97, #98, #35).
- Enforce matched OWASP route identities, source hashes, labels and complete parsing across isolated/contextual SQL regression evidence (#111).
- Reject inconsistent or malformed stored execution receipts, unknown evidence quality and mismatched adapter metadata (#58, #35).
- Require real Angular platform-server SSR runtime receipt fixture in isolated CI (#35, ANG-06).
- Require isolated real Flask/Jinja/SQLite framework receipt verification in Python 3.12 CI, without adding product dependencies (#35).
- Add finding-bound Node SSR HTTP cache/host regression fixture with stale config and scope rejection (#35, ANG-06).
- Preserve real Python unittest subtest failure-event counts and reject them for verified fixes instead of misclassifying them as blocked execution (#35).
- Exercise real loopback HTTP owner/tenant authorization with before-failing and after-passing finding-bound receipts (#35).
- Enforce exposed Python SQL regression outcomes in CI; retain isolated-context misses and bilingual bounded acceptance evidence (#111).
- Extend Python SQL AST v13 with bounded seeded/Row factory summaries, receiver close invalidation and digest provenance (#111, #129).
- Extend Python SQL AST v12 with bounded typed exception handlers, nested cleanup/rethrow and possible SQLite error paths (#111, #127).
- Extend Python SQL AST v11 with selected-component one-hop direct-call sink summaries and separate source/call locations (#111, #126).
- Extend Python SQL AST v10 with bounded literal replacement helper summaries that retain request provenance without treating blacklists as SQL sanitizers (#111, #124).
- Extend Python SQL AST v9 with leading UTF-8 BOM parsing, bounded JSON request maps, local row factories and local Flask app factories; separate parse-blocked evaluation (#111, #122, #123).
- Add pinned independent matched Flask route pairs and bounded Python SQL AST v8 context-cache factories and literal method guards; retain the failed baseline and PARTIAL limitations (#111, #120, #121).
- Add structured PDF/JSON/Markdown management and technical reporting with residual risk and privacy boundaries (#98, #109).
- Expand bounded semantic flow (Python v5, DOM v4, Node SQL v2) and replay the pinned external context (#107, #110).
- Extend Python SQL AST to v6/v7 with named and absolute-import factories, bounded logging and explicit finally paths; preserve frozen benchmark evidence and report residual limitations (#111, #112, #116, #117).
- Add authorized Node 22/24 verification adapter and synthetic before/after tenant/state-race tests (#35, #113, #115).
- Complete legacy Persian documentation inventory and paired architecture index/backfill (#54, #114).
- Add pinned external CWE-89 evaluation and separate post-freeze semantic holdout reporting (#96).
- Add versioned framework/pack coverage inventory and bilingual contributor mapping contract (#95).
- Consolidate optional JS AST parser and evidence contracts; preserve DOM sanitizer call evidence without suppressing review candidates (#94).
- Add optional route-to-resource authorization evidence matrix for Express, Fastify and NestJS with Prisma selectors (#93).
- Add optional bounded Next.js Pages/App Router, Angular SSR, Nuxt H3 and SvelteKit HTML response and credential transfer AST review and manual coverage matrix (#92).
- Add optional bounded Node request-to-SQL AST review for Express/Fastify/NestJS and local pg receivers (#91).
- Extend Python AST SQL review with bounded direct SQLite context-manager normal paths (#90).
- Extend optional JS/TS AST DOM flow with bounded branch paths and local helper summaries (#88).
- Add opt-in scoped JS/TS DOM AST review via explicitly trusted external TypeScript parser (#86).
- Extend Flask/SQLite AST review with direct import alias resolution and bounded local helper summaries (#84).
- Extend Flask/SQLite AST review with bounded path-local if/else flow, early return and explicit path-budget coverage (#82).
- Add bounded offline Flask/SQLite AST request-to-query candidates with explicit partial coverage (#80).
- Add explicit framework discovery preview and conservative natural-language Skill intent routing (#76).
- Add scoped Express/Fastify v1 indicators for broad proxy trust and validation handler review (#74).
- Add scoped Svelte/Kit v1 indicators for raw HTML and secret-like public environment imports (#72).
- Add scoped Vue/Nuxt v1 indicators for raw HTML and secret-like public runtime config names (#70).
- Add scoped React/Next v1 review indicators for raw HTML, public secret-like names and production browser source maps (#68).
- Add scoped backend-core v1 HTTP/API indicators for selected Node backend components and separate Nest-specific signals; retain legacy identities (#66).
- Prepare a manually dispatched stable-tag npm Trusted Publishing workflow and release guards; registry connection and publication remain pending (#64).
- Add scoped web-core v1 metadata and three reusable browser indicators for selected JS/TS frontend components; preserve legacy control identities and unscoped behavior (#62).
- Add a private dependency-free Node CLI preview, exact npm tarball checks and offline npx install-to-report smoke; registry publication remains pending (#46).
- Bind explicitly authorized local unittest evidence to active scoped tracker runs and findings; distinguish manual reports and recheck selected-file freshness (#58, #60).
- Read-only project scope preview, manifest-based component inventory and explicit frontend/backend/fullstack/mobile/custom profiles; selected scanner rule families and per-run scope metadata (#31).
- New framework names are discovery hints only, not expanded vulnerability detection coverage.

- Add read-only, bounded selected-file SHA-256 fingerprints as a prerequisite for stale-evidence detection (#51, #52). No automatic verification or test execution.
- Add an opt-in POSIX Python unittest adapter with execution receipts, consent, limits and before/after selected-input fingerprints (#53, #56). Tracker verification remains unchanged.

### Fixed
- Restrict bilingual documentation to human-facing guides; retain one canonical copy of agent instructions and operational references (#54).
- Standardize canonical English and Persian documentation filenames and track legacy translation debt (#54).
- Preserve multiple rules per line, detect selected adjacent-line indicators and expose incomplete scan/evidence coverage (#45, #48, #50).

### Compatibility
- Direct commands without scope flags retain legacy scanning. Project instruction persistence and scoped specialist adapters remain future work.

## [1.2.1] — 2026-11-18

### Fixed
- Generate numeric process-ID suffixes in installer backup names; sequential upgrades within the same second retain distinct backups and preserve existing legacy backups (#24, #25).
- Recognize container build-context secret exposure under CLOUD-05 and unpinned CI runner/tool images under SDLC-08 (#11, #26).
- Preserve build-context classification when remediation updates the finding reason to describe ignore rules and environment-file exclusions (#27).

### Validation
- All four CI jobs passed for the fixes, including 34 tests in the final Python 3.12 run.
- A maintainer-run read-only mapping audit on the merged fixes returned 12 MATCHED and zero entries requiring mapping attention; explicit legacy SSR reclassification retained its security status and history.
- Mapping correctness does not establish vulnerability remediation, complete control coverage or deployment safety. Existing audit records, installer flags and PDF formats remain compatible.

## [1.2.0] — 2026-11-17

### Added
- One canonical Agent Skills distribution for Claude Code, OpenAI Codex and Gemini CLI, with portable user/project installations and existing Claude Marketplace compatibility (#10, #12).
- Branded three-step terminal setup with keyboard multi-selection, CLI detection, scope selection, destination preview, explicit confirmation and backup-aware mixed upgrades (#14, #16, #20).
- Optional local ReportLab PDF export, automatic best-effort reporting after finalized runs, and historical re-export without a new audit (#9, #12).
- Executive PDF dashboards in both RUN.pdf and CURRENT.pdf: status and test-record KPIs, severity distribution, version deltas, scope limitations and readable finding summaries (#13, #15, #17, #19).
- Optional local Semgrep candidate detection, explicit scan coverage/exclusions, and same-run passing evidence requirements for verified fixes.
- Deterministic control-classification checks, explicit reclassification and preserved historical lineage (#7, #11, #12).

### Fixed
- Malformed UTF-8 or surrogate-escaped terminal input no longer terminates installer confirmation with a traceback; only explicit yes authorizes installation (#21).
- Improve JSON-LD/XSS and Angular SSR host trust mapping; avoid classification based on negated SSRF mentions. Ambiguous findings remain subject to review.
- Improving installations does not change target application source or audit evidence.

### Validation and compatibility
- Python 3.10, 3.12 and 3.13 CI; install smoke and real Linux PTY keyboard, malformed-input and cancellation regression tests.
- Local Codex audit, Gemini skill activation, original real PDF and final synthetic RUN/CURRENT render reviews. Full Gemini audit and production security verification are not claimed.
- ReportLab and Semgrep remain optional, and reports stay local and sensitive. Mapping follow-up #11 remains open.
- Existing non-interactive installer flags and versioned evidence formats are retained.

## [1.1.0] — 2026-11-15

### Added
- 145 control IDs in 13 security domains; 107 reusable playbooks.
- Stack-aware offline triage for Angular, NestJS, Flutter, Docker and related tooling.
- Versioned per-repository audit history with stable finding IDs, evidence requirements, test records, run summaries and regression reopening.
- Install/upgrade shell script with backup and rollback behavior.
- Open-source distribution: MIT license, GitHub marketplace metadata, bilingual README, contribution guidelines and CI tests.

### Safety model
- Heuristic signals are not automatically counted as verified vulnerabilities.
- Findings never auto-close solely because the regex signal disappears.
- High-risk changes require approval; tests are never fabricated.

## [1.0.0] — 2026-11-15
- Initial security playbook and read-only scanner distribution.
