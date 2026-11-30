import test from 'node:test';
import assert from 'node:assert/strict';
import { validateRelease, validateCandidate } from '../scripts/check-npm-release.mjs';
import './release-candidate.test.mjs';

const fixture = () => ({
  pkg: { name: '@omidkh68/security-guardian', version: '1.3.0', private: false,
    publishConfig: { registry: 'https://registry.npmjs.org/', access: 'public' } },
  skillVersion: '1.3.0', pluginVersion: '1.3.0',
  ref: 'refs/tags/v1.3.0', repository: 'omidkh68/security-guardian',
});
test('approved stable version and canonical tag pass', () => assert.equal(validateRelease(fixture()), '1.3.0'));
test('private preview, incorrect identity, branch and mismatch fail closed', () => {
  for (const change of [
    x => { x.pkg.private = true; }, x => { delete x.pkg.private; },
    x => { x.repository = 'other/repo'; }, x => { x.pkg.name = 'other'; },
    x => { x.ref = 'refs/heads/main'; }, x => { x.ref = 'refs/tags/v1.3.1'; },
    x => { x.skillVersion = '1.2.1'; }, x => { x.pluginVersion = '1.2.1'; },
    x => { x.pkg.publishConfig.registry = 'https://example.invalid/'; },
    x => { x.pkg.dependencies = { unexpected: '*' }; },
    x => { x.pkg.scripts = { prepublishOnly: 'unexpected' }; },
    x => { x.pkg.version = x.skillVersion = x.pluginVersion = '1.2.1'; x.ref = 'refs/tags/v1.2.1'; },
    x => { x.pkg.version = x.skillVersion = x.pluginVersion = '1.3.0-rc.1'; x.ref = 'refs/tags/v1.3.0-rc.1'; },
  ]) {
    const x = fixture(); change(x); assert.throws(() => validateRelease(x));
  }
});

test('candidate is main-only, stable and not a release-tag authorization',()=>{
  const x=fixture();x.ref='refs/heads/main';
  assert.equal(validateCandidate(x),'1.3.0');
  assert.throws(()=>validateRelease(x));
  for(const change of [y=>y.ref='refs/tags/v1.3.0',y=>y.ref='refs/heads/other',y=>y.pkg.private=true,
    y=>y.pkg.version='1.3.0-rc.1',y=>y.repository='fork/repo']){
    const y={...fixture(),ref:'refs/heads/main'};change(y);assert.throws(()=>validateCandidate(y));
  }
});

// Structural regression only; actual cryptographic verification runs on main/tag.
import { readFileSync } from 'node:fs';
// Git checkout may convert YAML to CRLF on Windows; inspect the same logical lines.
const normalizeWorkflow = text => text.replace(/\r\n/g, '\n');
test('workflow normalization preserves LF and CRLF job dependencies', () => {
  const lf='  attest-release:\n    needs: verify\n';
  assert.equal(normalizeWorkflow(lf),lf);
  assert.equal(normalizeWorkflow(lf.replace(/\n/g,'\r\n')),lf);
  assert.doesNotMatch(normalizeWorkflow(lf.replace('needs: verify','needs: other')), /^  attest-release:\n    needs: verify$/m);
});
test('release provenance cannot be skipped by the publish job', () => {
  const workflow=normalizeWorkflow(readFileSync(new URL('../.github/workflows/npm-publish.yml',import.meta.url),'utf8'));
  assert.match(workflow,/^  attest-release:\n    needs: verify$/m);
  assert.match(workflow,/^  verify-release-provenance:\n    needs: attest-release$/m);
  assert.match(workflow,/^  publish:\n    needs: authorize-stage$/m);
  assert.match(workflow,/^  authorize-stage:\n    if: inputs.mode == 'stage'$/m);
  const verification=workflow.split('  verify-release-provenance:\n')[1].split('  authorize-stage:\n')[0];
  assert.match(verification,/attestations: read/);
  assert.doesNotMatch(verification,/id-token: write/);
  for(const arg of ['--source-digest "$GITHUB_SHA"','--source-ref "$GITHUB_REF"','--predicate-type https://slsa.dev/provenance/v1','--deny-self-hosted-runners','--signer-workflow "$REPO/.github/workflows/npm-publish.yml"']) assert.ok(verification.includes(arg),arg);
  const preview=normalizeWorkflow(readFileSync(new URL('../.github/workflows/private-preview-provenance.yml',import.meta.url),'utf8'));
  assert.match(preview,/negative_controls/);
  assert.match(preview,/ERROR: altered artifact accepted/);
  assert.match(preview,/ERROR: incorrect source ref accepted/);
});

// The release workflow never promotes an npm dual-use package automatically.
test('prepare is default; OIDC is stage-only and registry verification is separately dispatched', () => {
  const workflow=normalizeWorkflow(readFileSync(new URL('../.github/workflows/npm-publish.yml',import.meta.url),'utf8'));
  assert.match(workflow,/options: \[prepare, stage, registry\]\n\s+default: prepare/);
  assert.match(workflow,/^  verify:\n    if: inputs.mode == 'prepare'$/m);
  const stage=workflow.split('  publish:\n')[1].split('  registry-smoke:\n')[0];
  assert.match(stage,/needs: authorize-stage/);
  assert.ok(stage.indexOf('scripts/check-release-candidate.mjs')<stage.indexOf('npm stage publish '));
  assert.match(stage,/run-id: \$\{\{ inputs.source_run_id \}\}/);
  assert.doesNotMatch(stage,/verify-npm-package\.mjs|npm pack /);
  assert.match(stage,/if: inputs.mode == 'stage'/);
  assert.match(stage,/environment: npm-release/);
  assert.match(stage,/npm stage publish /);
  assert.doesNotMatch(workflow,/^\s*npm (publish|stage approve)\b/m);
  const registry=workflow.split('  registry-smoke:\n')[1];
  assert.match(registry,/if: inputs.mode == 'registry'/);
  assert.doesNotMatch(registry,/id-token: write|npm stage publish/);
  assert.ok(registry.includes('scripts/check-release-candidate.mjs') && registry.includes('--source-ref refs/heads/main'));
  assert.ok(registry.includes('run-id: ${{ inputs.source_run_id }}') && registry.includes('gh attestation verify'));
  assert.match(registry,/npm pack "\$package"/);
  assert.match(registry,/^\s+cmp /m);
});

test('release SBOM validation precedes artifact upload and signing', () => {
  const workflow=normalizeWorkflow(readFileSync(new URL('../.github/workflows/npm-publish.yml',import.meta.url),'utf8'));
  const verify=workflow.split('  verify:\n')[1].split('  attest-release:\n')[0];
  const step=verify.indexOf('Generate and validate SBOMs of exact tested release artifact');
  assert.ok(step>verify.indexOf('Check exact tested release artifact'));
  assert.ok(verify.indexOf('name: npm-release-sbom')>step);
  assert.ok(verify.indexOf('name: npm-release\n')>step);
  for(const fragment of ['validate_release_receipt','--sbom-format=spdx','--sbom-format=cyclonedx','--release-version "$version" --source-commit "$GITHUB_SHA"','cmp ']) assert.ok(verify.includes(fragment),fragment);
  assert.match(workflow,/^  attest-release:\n    needs: verify$/m);
});

test('private preview upload keeps exact flat artifact layout and separate source evidence', () => {
  const workflow=normalizeWorkflow(readFileSync(new URL('../.github/workflows/private-preview-provenance.yml',import.meta.url),'utf8'));
  const build=workflow.split('  build:\n')[1].split('  attest:\n')[0];
  const upload=build.match(/name: private-preview\n\s+path: \|\n((?: {12}[^\n]+\n)+)/);
  assert.ok(upload);
  assert.deepEqual(upload[1].trim().split('\n').map(s=>s.trim()),[
    '${{ runner.temp }}/sg-provenance/preview.tgz',
    '${{ runner.temp }}/sg-provenance/SHA256SUMS',
    '${{ runner.temp }}/sg-provenance/tested-artifact.json',
    '${{ runner.temp }}/sg-provenance/spdx-sbom.json',
    '${{ runner.temp }}/sg-provenance/cyclonedx-sbom.json',
  ]);
  assert.match(build,/name: slsa-normative-source-evidence\n\s+path: \$\{\{ runner.temp \}\}\/slsa-source-evidence\.json/);
  const consumers=workflow.split('  attest:\n')[1];
  assert.equal((consumers.match(/name: private-preview\n\s+path: preview/g)||[]).length,2);
  assert.equal((consumers.match(/cd preview && sha256sum --check SHA256SUMS/g)||[]).length,2);
  assert.match(workflow,/^  verify:\n    needs: \[build, attest\]$/m);
});

test('combined preview evidence stays private and follows signature and schema verification', () => {
  const workflow=normalizeWorkflow(readFileSync(new URL('../.github/workflows/private-preview-provenance.yml',import.meta.url),'utf8'));
  const build=workflow.split('  build:\n')[1].split('  attest:\n')[0];
  const verify=workflow.split('  verify:\n')[1];
  const generate=build.indexOf('Generate SBOMs from the exact tested preview');
  assert.ok(generate>build.indexOf('Build and smoke-test exact preview without publishing'));
  assert.ok(build.indexOf('name: private-preview\n')>generate);
  for (const fragment of ['validate_preview_receipt','--sbom-format=spdx','--sbom-format=cyclonedx','--ignore-scripts --offline']) {
    assert.ok(build.includes(fragment),fragment);
  }
  const bind=verify.indexOf('result=combined_evidence(');
  assert.ok(bind>verify.indexOf('gh attestation verify'));
  assert.ok(bind>verify.indexOf('scripts/verify_sbom_preview.py preview --preview-source-commit'));
  assert.ok(verify.indexOf('name: preview-provenance-verification')>bind);
  assert.match(verify,/^\s+combined-preview-evidence\.json$/m);
  assert.match(verify,/attestations: read/);
  assert.doesNotMatch(verify,/id-token: write|attestations: write/);
  assert.equal((workflow.match(/if: github\.ref == 'refs\/heads\/main'/g)||[]).length,3);
  assert.doesNotMatch(workflow,/^\s*npm (publish|stage publish|stage approve)\b/m);
});

test('candidate prepares without tag or gate approval; stage rechecks exact approved bytes',()=>{
 const workflow=normalizeWorkflow(readFileSync(new URL('../.github/workflows/npm-publish.yml',import.meta.url),'utf8'));
 const prepare=workflow.split('  verify:\n')[1].split('  attest-release:\n')[0];
 assert.match(prepare,/check-npm-release\.mjs --candidate/);
 assert.doesNotMatch(prepare,/issues: read|check-release-gate|check-release-candidate|id-token: write|npm stage publish/);
 const auth=workflow.split('  authorize-stage:\n')[1].split('  publish:\n')[0];
 assert.doesNotMatch(auth,/id-token: write|npm stage publish|verify-npm-package\.mjs/);
 assert.ok(auth.indexOf('scripts/check-release-candidate.mjs')<auth.indexOf('gh attestation verify'));
 assert.match(auth,/--source-ref refs\/heads\/main/);
 const stage=workflow.split('  publish:\n')[1].split('  registry-smoke:\n')[0];
 assert.ok(stage.indexOf('scripts/check-release-candidate.mjs')<stage.indexOf('npm stage publish '));
 assert.match(stage,/environment: npm-release/);
 assert.equal((workflow.match(/^\s*npm stage publish /gm)||[]).length,1);
});
