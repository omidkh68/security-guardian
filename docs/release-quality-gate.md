# v1.3.0 release quality gate (#105)

[فارسی](release-quality-gate-FA.md)

**Decision: BLOCKED — development checkpoint, 2026-11-26.** This is an evidence inventory, not certification, a release approval, or an automatic publishing command. Reviewed base: main commit `8365bdee0f1e9ac6f281a586d6b332ceec912ee6`. Historical CI results do not attest to a future release candidate.

| Gate | Current evidence | Remaining acceptance |
|---|---|---|
| Standards (#97/#36) | 145 controls, 103 partial, 42 unmapped; 171 official IDs, 259 relationships; [crosswalk](standards-crosswalk.md) and [CI #255](https://github.com/omidkh68/security-guardian/actions/runs/45907634603). | Independent semantic review and residual limitations; no compliance claim. |
| Detection (#96/#37) | [Benchmark bundle](independent-benchmark.md), [CI #257](https://github.com/omidkh68/security-guardian/actions/runs/45908180910); exposed synthetic and external cohorts separated, partial misses retained. | Fresh blind holdout and authorized agent evaluation; no pooled score. |
| Comparator evidence (#34/#37) | CodeQL and Semgrep comparison NOT_RUN. Semgrep output contract merged (#143). | Match language, input bytes, labels, rule scope, versions, runtime and denominators; document unavailable capabilities. |
| Safe remediation (#35) | [Verification runner](verification-runner.md); real Flask, Angular SSR and NestJS fixture evidence in CI; scoped receipts. | Not independent fix attestation; no customer or production evidence. |
| Native runtime (#32/#5) | [Offline Codex input](https://github.com/omidkh68/security-guardian/actions/runs/45906929115); [Claude local marketplace lifecycle](https://github.com/omidkh68/security-guardian/actions/runs/45909119045) on #147 prior head. | Authenticated native loaders, audit/verify and finding transitions; #141 integration and latest #147 CI. |
| Documentation (#54) | [CI #260](https://github.com/omidkh68/security-guardian/actions/runs/45909036104): 57 pairs, 450 relative targets, 114 Mermaid fences, no bounded audit problems. | Full rendering, independent translation review, post-#32 synchronization. |
| Repository & distribution (#4/#46/#64/#6/#30) | Active six-check ruleset; offline install/npm smoke. | Private vulnerability reporting, topics, failing non-draft PR protection evidence, Trusted Publisher and actual registry/tag release; final candidate CI and residual risk decision. |

## Interoperability and supply chain review

The following are tracked under #105; none is approved for silent deferral. Official specification references identify what to evaluate, not conformance. Each row needs an implementation/test or an explicit maintainer-approved deferral with reason, owner and follow-up issue before release.

| Item / reference | Current disposition | Acceptance evidence required |
|---|---|---|
| SARIF 2.1.0 ([OASIS](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)) | NOT_IMPLEMENTED / interoperability NOT_RUN | Schema-valid redacted export; stable rule IDs, bounded relative locations and fingerprints; import in a compatible consumer; candidates not confirmations. |
| CVSS 4.0 ([FIRST](https://www.first.org/cvss/v4.0/specification-document)) | NOT_IMPLEMENTED | Explicit justified metric vector, score validation and missing-context behavior; never convert handbook severity automatically. |
| SBOM ([SPDX](https://spdx.dev/use/specifications/) / [CycloneDX](https://cyclonedx.org/specification/overview/)) | Release SBOM evidence NOT_RUN | Pick format/version, generate from actual distributed artifacts, validate schema and package/component inventory, bind digests; distinguish optional dependencies. |
| [OpenSSF Scorecard](https://scorecard.dev/) | NOT_RUN | Actual dated run, tool version, repo revision, individual check results and unresolved risks; no inferred score from branch rules. |
| SLSA ([v1.2 build track](https://slsa.dev/spec/v1.2/build-track-basics)) | Artifact provenance verification NOT_RUN | Generate and verify attestation for exact release artifacts and trusted builder/source; do not infer SLSA level from npm OIDC alone. |

## Release decision procedure

```mermaid
flowchart TD
 A[Exact candidate commit and artifacts] --> B[Six required CI checks]
 B --> C[Scope and evidence review]
 C --> D[Standards and benchmark limits]
 D --> E[Native runtime and safe fix acceptance]
 E --> F[EN FA docs and residual risk]
 F --> G{All mandatory gates satisfied}
 G -->|No| H[BLOCKED]
 G -->|Yes| I[Explicit maintainer release approval]
 I --> J[Trusted publishing and tagged artifacts]
```

Do not treat an open parent RFC or missing evidence as PASS. Recheck final candidate SHA, versions, hashes, all required checks, artifact integrity, public claims, outstanding findings and approved deferrals. No public publish, tag or release until this gate is reviewed and authorized. No mandatory gate is removed by this document.


## 2026-11-28 checkpoint

The table above is historical. #206 merged as `8045c1e54a3d53bb44683388d4fa4f854b9d2185`; exact-commit [main CI](https://github.com/omidkh68/security-guardian/actions/runs/46118458477) and [private preview provenance workflow](https://github.com/omidkh68/security-guardian/actions/runs/46118458474) succeeded. See [standards evidence](standards-acceptance.md) for newer SARIF, CVSS, SBOM and Scorecard evidence. Actual artifact evidence and independent acceptance of #149–160 and #105 still require review; publication remains blocked.

## Release artifact evidence sequence — 2026-11-28

PRs #208–212 are merged. [CI #398](https://github.com/omidkh68/security-guardian/actions/runs/46128201878) passed all ten jobs. [Private preview provenance](https://github.com/omidkh68/security-guardian/actions/runs/46127735027) passed positive verification and both negative controls. [Standards #51](https://github.com/omidkh68/security-guardian/actions/runs/46127759522) passed; the preview inventory has 172 regular files. These are preview observations, not final release acceptance. See #157–160 for detailed evidence and limitations.

The proposed final SBOM gate uses the exact tested tarball and validates its canonical manifest, stable version, explicit public state, dual-use declaration, disclosure, receipt digest, size and source commit before extraction. SPDX 2.3 and CycloneDX 1.5 are generated offline from the extracted package lock and checked against the existing pinned schemas; the companion evidence hashes every shipped regular file and both SBOMs. SBOM validation and upload must pass before the release artifact is signed and staged. File-level license review, Python dependencies and independent human review remain separate; do not call this full supply-chain compliance.

The pre-tag gate reviews bounded preview evidence and the planned enforceable final checks. The final tagged prepare/stage run must produce and validate the exact final SBOM and signed provenance before any authorized registry mutation. Registry comparison follows owner 2FA promotion. Final checks cannot be described as completed before they run. No checklist item is removed, and #105 remains blocked pending its actual acceptance review.

## SLSA v1.2 source and Build L2 evidence boundary (#160)

The [SLSA v1.2 requirements](https://github.com/slsa-framework/slsa/blob/19e4e2f005f871270c4f555fc47afecfb37f3efe/docs/spec/v1.2/build-requirements.md), build provenance and distribution documents and [Community Specification License 1.0](https://github.com/slsa-framework/slsa/blob/19e4e2f005f871270c4f555fc47afecfb37f3efe/LICENSE.md) are pinned at the exact publisher revision. The private preview build verifies four source Git blobs, emits hashes and tests altered/missing inputs. Source validation is not a level assessment.

| Build L2 requirement (SLSA v1.2) | Evidence boundary |
|---|---|
| Appropriate platform and consistent process | GitHub-hosted Actions; explicit pinned workflow and tested artifact receipt; final candidate run pending. |
| Provenance existence | Actual preview attestation and exact artifact digest; final release pending. |
| Authenticity | Separate read-only gh verification of signature, repository, workflow, source and predicate; actual preview negative controls passed. |
| Control-plane accuracy | Hosted platform's attestation trust boundary must be evaluated; workflow alone does not establish this requirement. |
| Hosted build | Hosted runner and deny-self-hosted check; final tag run pending. |
| Distribute provenance | GitHub preview attestation available; final consumer retrieval and npm distribution verification pending. |
| Security best practices | Existing protected main, least privilege and pinned actions; residual risks reviewed separately. |

Do not infer L2 from OIDC or a successful signature alone. The previous preview evidence is real but applies to its source commit. This PR triggers a fresh private preview on main after merge; no tag or publication. Final artifact-specific requirements remain enforced before stage; distribution evidence follows actual authorized publication. No criterion removed and no achieved-level claim.

### Private preview artifact layout regression

Run [46143511537](https://github.com/omidkh68/security-guardian/actions/runs/46143511537) validated the four SLSA source pins and built the exact private package, but signing failed before attestation: including source evidence from a different directory changed the upload common root. Downloaded artifact 15262104317 had ZIP SHA-256 `e0cbb99389d1d17b2f1cc62165aeaafdaf38346c893e225cf291fd19d31605a8` and contained `sg-provenance/SHA256SUMS` rather than root `SHA256SUMS`. The fix uploads source evidence as a distinct required artifact and preserves the original flat private-preview package, checksum and receipt contract. A cross-platform structural regression test checks both consumers. Fresh main build, attest and verify are required; previous failure remains recorded, and no SLSA level or release claim is made.

### Exact smoke-tested private SBOM evidence (#157/#158)

The [2026-11-29 standards job](https://github.com/omidkh68/security-guardian/actions/runs/46238354629/job/141269332729) validated SPDX 2.3 and CycloneDX 1.5, 172 shipped files, a root-only npm dependency graph and declared MIT (not adjudicated). Its preview digest matched the maintainer-tested package, but its SBOM receipt had a null source commit. The proposed standards job now uses the existing packed CLI smoke verifier, checks its SHA256SUMS, validates the private receipt against the exact archive and checkout SHA before extraction, and includes that receipt and its digest in the evidence. It rejects mismatched identity, digest, byte count, source and smoke scope. Fresh CI is required. This is a private preview, not a signed final release, Python runtime inventory or independent file-level license review. The tagged release gate is unchanged.

### Bind verified preview Statement to exact source and invocation (#160)

The actual gh result from run 46252592690 includes a verified Statement and certificate identity. The bounded post-verification helper now compares the decoded DSSE payload to that Statement, checks exact subject digest, pinned repository/workflow/ref, source commit, hosted runner and same run invocation, and checks the full private receipt against the archive. It rejects malformed or inconsistent results and emits only fixed metadata and hashes (no certificate, token, arbitrary fields or source contents in its summary). It is not a cryptographic verifier and must run only after successful gh verification and the existing four negative checks. Synthetic tests exercise metadata binding, malformed input and privacy; new main-only attestation and independent level assessment remain required.

### Combined private-preview SBOM and provenance evidence (#157/#158/#160)

The existing main-only, non-publishing private-preview workflow now derives both npm SBOM documents from the very same smoke-tested archive later attested. The separate verification job uses the existing hash-locked schema validation environment, validates both publisher schemas and the exact file inventory, and reconciles archive/receipt/source/run and document hashes with the workflow-reported successful gh verification and all four negative controls. A compact combined receipt contains only fixed identities and hashes. The helper is not a signature verifier; the SBOM documents themselves are not attested by this workflow. Negative tests reject different archive/receipt/source, mutated SBOM bytes, missing verification and false publication status. No change to stable-tag, staging, release checklist or publication gates. Fresh CI and actual main workflow evidence required; still a private preview rather than final tagged package, no achieved SLSA level or independent human acceptance.

### Owner decision required: release evidence sequencing (#105, #157, #158, #160)

Current policy requires all 18 gate rows and completed issue #105 before the stable tag/prepare path; the three release-format workstreams still require exact final artifact evidence. Do not mark these rows passed from private previews. Proposed owner-reviewed policy: distinguish a non-publishing candidate preparation/attestation authorization from the final publication authorization. Candidate bytes must be retained, tied to exact source/tag and independently reviewed; stage must fail closed until the full existing checklist is satisfied and the exact approved candidate digest is verified. Registry verification follows explicit owner promotion. This is a proposal only, not an authorization or workflow change. Python 3.10/Pillow remediation, authorized Android/iOS device evidence and independent review remain separate prerequisites. Independent reviewers must record identity, exact commit/artifact, reviewed scope, unresolved findings and disposition in the corresponding issue; an AI-authored comment or a green CI is not independent approval.

### Owner-approved candidate/publication separation (#105/#157/#158/#160)

The maintainer approved a non-publishing release candidate on 2026-11-30. `npm-publish.yml` prepare mode requires canonical main and a coherent stable >=1.3.0 release manifest (including private:false for byte identity); no tag, registry credential, staging or release environment is used. It smoke-tests and retains one exact tarball, produces validated SPDX/CycloneDX, attests in a separate hosted job and verifies signed provenance and the same archive/receipt/SBOM/source/run binding in a read-only job. The helper is not a signature verifier; no independent approval or achieved level is implied. Candidate package bytes are unchanged thereafter. Do not create a stable tag until #105 is complete. Stage requires the exact tag on main history, an explicitly successful prepare run from main at that same commit, fresh read-only GH signature verification, all existing gate conditions, and exactly one issue body line `Approved npm candidate: vVERSION COMMIT_SHA RUN_ID TARBALL_SHA256 CANDIDATE_EVIDENCE_SHA256` after actual independent review. Recheck live gate and exact bytes after the npm-release environment approval, before the only stage command. No repacking in stage; registry mode is read-only and compares the same approved bytes after owner 2FA promotion. Candidate artifacts expire according to Actions retention; expiry, new commit or mismatched bytes require re-preparation and review. Existing checklist rows are not reduced, no stage/tag/publication is authorized by candidate preparation. The separately approved v1.3.0 manifest uses private:false for candidate byte identity; this does not authorize publication. Fresh CI, actual candidate execution and independent review remain required.


Candidate note: private v1.2.1 examples are historical. Use prepare for the v1.3.0 candidate; standards CI evidence does not replace candidate signature verification.

## Current residual-risk checkpoint — 2026-12-14 (review pending)

This dated section supersedes older status summaries only; historical evidence and the live [release gate #105](https://github.com/omidkh68/security-guardian/issues/105) remain intact. The release remains **NO-GO**. This is an evidence inventory, not an acceptance or authorization decision.

| Area | Observed evidence | Remaining uncertainty / tracking |
| --- | --- | --- |
| Candidate integrity | Exact unpublished v1.3.0 candidate from [Prepare](https://github.com/omidkh68/security-guardian/actions/runs/47819762924), source `29f32be20d7a8ba130a9b1f2e91b878dc15d088b`; tarball SHA-256 `a21bbc3fcf0330adc608a01cd2c84f22dd67a1b1fc1a3bf4729c957c977f65b3`. Recorded offline smoke, SBOM and signed provenance checks succeeded. | Native agent verification in the receipt is NOT_RUN; registry publication NOT_PERFORMED. No release claim follows from matching hashes. |
| Agent support | Gemini CLI retired under [#278](https://github.com/omidkh68/security-guardian/issues/278); basic generic Antigravity smoke observed; paired documents merged in [PR #280](https://github.com/omidkh68/security-guardian/pull/280) (and external-disclosure consent merged in [PR #283](https://github.com/omidkh68/security-guardian/pull/283)). | Native `v1.3.1` Antigravity (`agy 1.5.31`) acceptance passed on `Python 3.13.16`; [#279](https://github.com/omidkh68/security-guardian/issues/279) remains open for remaining CLI/doc integration. Historical Gemini evidence does not transfer. |
| Mobile standards | [#151](https://github.com/omidkh68/security-guardian/issues/151): 24 MASVS identities, 17 partial, 7 unmapped. [#152](https://github.com/omidkh68/security-guardian/issues/152): 292 MASTG identities, 15 partial, 277 unmapped. | Review incomplete; no full compliance claim. Device execution is NOT_RUN and tracked separately in [#275](https://github.com/omidkh68/security-guardian/issues/275); generic device readiness is not target assessment evidence. |
| Independent review | Existing owner-recorded timing decision in [#273](https://github.com/omidkh68/security-guardian/issues/273). | Independent human review remains NOT_RUN, not PASS. This does not waive technical acceptance. |
| Documentation and CI | [Main CI #647](https://github.com/omidkh68/security-guardian/actions/runs/49542299118) on `5a80851` succeeded in 10/10 jobs after merging PRs [#280](https://github.com/omidkh68/security-guardian/pull/280)–[#283](https://github.com/omidkh68/security-guardian/pull/283). | [#54](https://github.com/omidkh68/security-guardian/issues/54) and [#105](https://github.com/omidkh68/security-guardian/issues/105) remain open (release remains **NO-GO**), including bilingual fidelity and final evidence review. Passing CI is not the final six-check gate; fresh candidate evidence (`prepare`) is required. |

No checklist was changed; no new deferral, risk acceptance, certification, tag, stage or registry publication is authorized by this checkpoint. Maintain open issues and distinguish observations from independently verified acceptance.
