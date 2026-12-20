# Professional versioned security reporting (#98)

[فارسی](pdf-reporting-FA.md)

Security Guardian keeps original evidence in private versioned JSON and Markdown. It now offers management and technical views in PDF, JSON and Markdown from a single structured report projection. Core JSON/Markdown exports require only Python; PDF requires optional ReportLab:

```bash
python3 -m pip install -r requirements-pdf.txt
```

## Architecture and testing value

```mermaid
flowchart TD
 A["Finalized immutable run: findings + scanner + manifest"] --> B["Structured report projection"]
 C["Versioned handbook and standards crosswalk"] --> B
 B --> D["Status, residual risk, test evidence and coverage"]
 B --> E["Default deny project prose / raw evidence"]
 D --> F["Management or technical view"]
 E --> F
 F --> G["PDF"]
 F --> H["JSON"]
 F --> I["Markdown"]
 G --> J["Atomic local output; no audit or ledger change"]
 H --> J
 I --> J
```

The same projection prevents disagreement between formats. All finding states (including superseded, false positive, blocked, deferred, accepted risk and fixed-unverified) are retained. Residual risk includes every nonclosed status. Each row has status-based reason, next action, handbook acceptance condition, evidence count and verification link status; technical adds implementation, playbook and history/ownership-presence metadata. Current run linked test quality distinguishes manual reports from local execution receipts. Earlier verified statuses remain ledger statuses, not newly verified. Scope counts and known scanner truncation are preserved; assessed, applicable and verified control counts are unknown unless supported by a future explicit assessment schema. A reviewed finding is not a passed control. Standards references use the installed crosswalk edition, not historical certification; applicability and verification remain NOT_ASSESSED / NOT_VERIFIED.

## Automatic and on-demand exports

Tracker finish still attempts the two default management PDFs, RUN.pdf and CURRENT.pdf, with pdf_reports/pdf_warnings unchanged. Existing RUN.md, CURRENT.md, manifest and ledger are untouched. Both PDFs read the entire finalized finding snapshot; per-run reviewed flags and deltas distinguish new work. CURRENT represents the selected latest finalized snapshot, not a live ledger join. Historical re-export never starts an audit; historical cumulative exports need an explicit destination outside tracking storage.

```bash
python3 <skill-dir>/scripts/security_report.py --root /path/to/project
python3 <skill-dir>/scripts/security_report.py --root /path/to/project --run v0004-ACTUAL-ID --view technical --format pdf
python3 <skill-dir>/scripts/security_report.py --root /path/to/project --view management --format json
python3 <skill-dir>/scripts/security_report.py --root /path/to/project --view technical --format md
```

Default export names are RUN.pdf, RUN.json, RUN-REPORT.md and RUN-TECHNICAL-REPORT.md etc.; cumulative names start CURRENT. The separate -REPORT suffix prevents overwriting original private RUN.md and CURRENT.md. The CLI reads the finalized manifest and checks its identity/status against the index. An explicit destination with matching extension is accepted; existing private evidence paths inside storage are protected. Atomic output avoids a partial file after renderer failure. PDF_UNAVAILABLE is explicit and JSON/Markdown remain available. English/LTR PDF; optional --font does not implement Persian RTL shaping.

## Privacy and limitations

**Privacy classification consistency:** Before creating an export, the report rejects unknown privacy classifications and a structured-summary projection containing private fields, including nested private metadata. PDF and Markdown rendering also enforce this check. Explicitly private-review projections remain subject to the existing best-effort redaction and manual review requirements. Rejection messages do not echo the private field values; this check is not proof that arbitrary report content is safe to share.

**Git and sharing boundary:** Ignore rules for `.security-guardian/` only affect untracked files covered by those rules in the current repository. They do not untrack previously staged or tracked reports, protect exports written to a different destination, or restrict filesystem access. Before staging or sharing any report, review its actual destination, Git status and contents. A private report or share-safe label is not a guarantee of confidentiality. Obtain explicit approval for external disclosure of the destination and data scope.

Default exports intentionally exclude all project-controlled free prose, titles, paths, commands, notes, raw evidence, test logs and identities except validated finding IDs and generated run identity/start time; reasons/actions are status-based guidance, not quotes from reviewer notes. Consult private snapshots for actual blockers and exact reproduction steps. Optional --private-details adds best-effort sanitized summaries in separately named PRIVATE outputs; NEVER assume these are share-safe. No raw evidence/log payload is exported even in private mode. Structured reports can still disclose risk counts and identifiers; manually review before sharing. The legacy private tracker Markdown and JSON remain unchanged and must not be shared by default.

Up to 5000 findings and 5000 test records; larger inputs fail explicitly rather than silently omit rows. PDF uses split-capable paragraphs and page numbers; no 120-finding truncation. CI tests status fidelity, null denominators, scope isolation, historical re-export, protected paths, missing renderer, secret canaries in both views and extracted multipage PDF text with 125 findings plus long private content. pypdf is a test-only CI dependency. Visual/human review of typography and disclosure remains necessary. No independent security verification or compliance claim.

## Unambiguous evidence links (#98)

Duplicate test IDs cannot support a linked PASS. Unknown or inconsistent local/manual receipt quality cannot be linked as eligible evidence; historical manual records remain labeled MANUAL_REPORTED. Ledger status and privacy projection are unchanged. Test regressions cover ambiguous and malformed records; actual PDF pagination and extraction remain in CI. Visual human review remains separate. CI pending.

## Synthetic visual-review artifacts (#98)

The required Python 3.12 CI step renders the existing wholly synthetic 125-finding fixture in both management and technical PDF views, asserts every finding ID is present, pagination and absence of private canary in text and metadata, and uploads only these synthetic PDFs as `synthetic-pdf-review` with seven-day retention. No customer data, private ledger or logs are uploaded. CI output is automated content evidence, not independent human typography or disclosure approval. Visual review of the artifacts remains a distinct recorded task. CI pending.

A local PASS link additionally requires exact archived receipt finding, run, adapter, exit, boolean execution status and passing counts consistency. This is an archived consistency check, not live source freshness verification. Negative tests reject mismatched or malformed receipts.

## PDF v2 - visual reporting (#139)

The PDF renderer now uses a branded cover, clickable section navigation and outline, four snapshot KPI cards, vector severity donut and status bars, top-five residual control concentration, and a severity-ordered action table. Each finding has textual severity/status chips, reason/next action, verification condition, compact metadata and splittable technical/private prose. Technical view retains implementation, playbook and history fields. All data derives from the same privacy-filtered finalized snapshot; JSON/Markdown schemas, paths, optional ReportLab dependency and default disclosure policy are unchanged. Unknown/zero denominators remain explicit. No invented trends, risk scores, impact/likelihood matrix, component heatmap or compliance percentages; these require additional recorded inputs and are not implemented. Test empty reports, exact visual-summary counts, clickable navigation, long content, historical export, multi-page extraction and privacy. Synthetic CI PDF artifacts are the visual-review source; CI pending.

```mermaid
flowchart LR
 A[Finalized snapshot] --> B[Existing privacy projection]
 B --> C[Exact counts and priorities]
 B --> D[Finding and evidence cards]
 C --> E[Vector dashboard]
 D --> F[Management or technical PDF]
 E --> F
```

Visual review refinement: compact grouped metadata, intact ordinary finding cards (oversize prose still splits), management advisory mapping counts and technical test/evidence bars. The CI-only artifact fixture uses explicitly synthetic severity/control variation and a visible demonstration notice; the existing homogeneous regression fixture remains unchanged. No new runtime dependency or user-supplied branding input.

## Coverage evidence in every report format (#36)

The report projection exposes recorded counts of skipped file or directory events, out-of-scope skips, unreadable/invalid source events, budget-related skips, and globally/per-control omitted signal records. Only fixed scanner-owned reason identifiers are accepted; arbitrary reason keys and project prose remain private. Missing or malformed counts remain null, and unknown reason keys cause PARTIAL_OR_UNRECORDED metadata with no total. An explicitly recorded empty skip dictionary means zero events. Global and per-control omission counts can overlap; never add them or interpret directory events as unique file counts. Optional tool execution evidence is explicitly NOT_AVAILABLE_FROM_SCANNER_SNAPSHOT, not a claim that a tool ran or was unavailable. JSON, Markdown and both PDF views use the same additive projection. No control assessment or compliance percentage is inferred.

Verify and fix reports show the preceding finalized audit status, recorded NOT_RUN count and unaccounted control count independently of the selected run outcome. Missing or malformed historical evidence is unknown; these counts are agent-reported, not passed controls. Handbook mapping status is distinct from standards crosswalk status.

The report keeps the cover separate but allows priority actions and findings to flow naturally across pages; no findings or limitations are omitted.

## RC5 pagination correction

The bounded evidence summary keeps its heading, chart or mapping counts, test counts and qualification caveat on the same page. Audit context, scope, coverage and change tables flow one row at a time, with each heading attached to the first row; long cell values can continue across pages. Alternating fills, typography, colors, finding cards and all disclosures remain unchanged. The cover remains separate. A final short page or space needed to keep a finding card intact is expected; arbitrary private content still needs visual review.

Synthetic short, long-value and multi-page tests check evidence co-location, row continuation, text bounds and complete finding/disclosure content. Both views are rendered from the saved RC4 projections into separate before/after evidence paths; historical PDFs are not overwritten. This is engineering layout verification, not human acceptance. Use the existing export command. Roll back by reverting the renderer correction and export only to a new destination.


### Report cover metadata (#9)

The PDF cover shows the validated run ID, UTC start time, evidence status, structured scope, and confidentiality notice. Project or organization names are not read from project data by default. Optional `--report-label` accepts an explicit share-safe display label (1–64 ASCII characters) and requires an explicit output outside tracking storage. Do not enter sensitive data; review before sharing. JSON and Markdown use the same cover metadata.


### Accountability and snapshot comparison (#9)

Management and technical reports display report-local owner references such as OWNER-001 instead of actual owner names in the owner field; UNASSIGNED means no owner was recorded. Consult private records for actual assignment. Aliases are not stable identities across reports. Pseudonymization of the owner field is not anonymization of the entire report: other report content may still contain identifying or confidential information. Review the full report before sharing. The before/after table compares only the validated finalized predecessor snapshot and the selected snapshot. Missing predecessor evidence produces unavailable before/change values, never zero. Recorded counts do not establish remediation or independent verification.

Test rows include a privacy-safe `receipt_status` enum (`VALID`, `RECORDED`, `MISSING`, `INVALID`, `UNEXPECTED`, or `NOT_APPLICABLE`) so downgrades to `UNKNOWN` stay diagnosable, and `private_approver` is exported only in private `technical` views.

A `VALID` receipt status means the recorded fields passed the report's consistency checks; it does not authenticate the actual execution or independently establish a fix. `RECORDED` is not proof of successful execution. A private technical export can contain the recorded approver's actual identity, not just a report-local alias. Treat that export as confidential: review and redact identifying information before any separately authorized sharing. Do not assume a private report is safe to disclose merely because other fields have been sanitized.
