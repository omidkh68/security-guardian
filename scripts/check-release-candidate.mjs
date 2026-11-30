import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { validateGate } from './check-release-gate.mjs';

const repo='omidkh68/security-guardian';
const digest=raw=>createHash('sha256').update(raw).digest('hex');
const sha256=/^[a-f0-9]{64}$/;
const runPattern=/^[1-9][0-9]{0,19}$/;

export function validateCandidateApproval({issue,run,jobs,receiptRaw,evidenceRaw,bytes,sha,version,runId}) {
  validateGate(issue);
  assert.match(sha,/^[a-f0-9]{40}$/);
  assert.match(version,/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
  assert.match(runId,runPattern);
  const name='omidkh68-security-guardian-'+version+'.tgz';
  assert.equal(String(run.id),runId);
  assert.equal(run.head_sha,sha);
  assert.equal(run.head_branch,'main');
  assert.equal(run.head_repository?.full_name,repo);
  assert.equal(run.event,'workflow_dispatch');
  assert.equal(run.status,'completed');
  assert.equal(run.conclusion,'success');
  assert.equal(run.path?.split('@')[0],'.github/workflows/npm-publish.yml');
  assert.ok(Array.isArray(jobs.jobs));
  assert.equal(jobs.total_count,jobs.jobs.length,'incomplete job inventory');
  for(const expected of ['verify','attest-release','verify-release-provenance']){
    const found=jobs.jobs.filter(j=>j.name===expected);
    assert.equal(found.length,1,'missing or ambiguous candidate job');
    assert.equal(found[0].conclusion,'success');
  }
  for(const j of jobs.jobs) if(!['verify','attest-release','verify-release-provenance'].includes(j.name)){
    assert.ok(['authorize-stage','Stage verified tarball (owner promotion required)','registry-smoke'].includes(j.name),'unexpected source job');
    assert.equal(j.conclusion,'skipped','source must not stage or access registry');
  }
  assert.ok(Buffer.isBuffer(bytes)&&bytes.length>0);
  const hash=digest(bytes),receipt=JSON.parse(receiptRaw),evidence=JSON.parse(evidenceRaw);
  for(const [key,value] of Object.entries({schema_version:1,kind:'TESTED_NPM_ARTIFACT',
      package:'@omidkh68/security-guardian',version,private:false,source_commit:sha,tarball:name,
      sha256:hash,bytes:bytes.length,smoke:'OFFLINE_INSTALL_UPGRADE_RECOVERY_DISCOVERY_PARTIAL_REPORT',
      native_agent_verification:'NOT_RUN',registry_publication:'NOT_PERFORMED'})) assert.equal(receipt[key],value,key);
  for(const [key,value] of Object.entries({schema_version:1,kind:'RELEASE_CANDIDATE_EVIDENCE',
      repository:repo,version,source_commit:sha,source_ref:'refs/heads/main',workflow_run_id:runId,
      tarball:name,artifact_sha256:hash,receipt_sha256:digest(receiptRaw),statement_binding:'MATCHED',
      signature_verification:'GH_ATTESTATION_VERIFY_SUCCEEDED',publication:'NOT_PERFORMED'})) assert.equal(evidence[key],value,key);
  for(const key of ['spdx_sha256','cyclonedx_sha256','sbom_evidence_sha256','verification_sha256']) assert.match(evidence[key],sha256,key);
  assert.ok(Number.isSafeInteger(evidence.file_count)&&evidence.file_count>0);
  const lines=issue.body.split(/\r?\n/).filter(l=>l.trimStart().startsWith('Approved npm candidate:'));
  assert.equal(lines.length,1,'exactly one explicit candidate approval required');
  assert.equal(lines[0],'Approved npm candidate: v'+version+' '+sha+' '+runId+' '+hash+' '+digest(evidenceRaw),
    'gate must approve exact source, run, tarball and combined evidence digest');
  return {kind:'APPROVED_CANDIDATE_BINDING',version,source_commit:sha,workflow_run_id:runId,artifact_sha256:hash,
    candidate_evidence_sha256:digest(evidenceRaw),meaning:'METADATA_AND_BYTE_BINDING_NOT_INDEPENDENT_REVIEW'};
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1]){
  assert.equal(process.argv.length,7,'Usage: check-release-candidate.mjs ISSUE RUN JOBS ARTIFACT_DIR EVIDENCE_JSON');
  const [issuePath,runPath,jobsPath,dir,evidencePath]=process.argv.slice(2);
  const version=process.env.GITHUB_REF_NAME?.replace(/^v/,'');
  assert.match(version,/^\d+\.\d+\.\d+$/);
  assert.equal(process.env.GITHUB_REF,'refs/tags/v'+version);
  const name='omidkh68-security-guardian-'+version+'.tgz';
  assert.deepEqual(fs.readdirSync(dir).sort(),['SHA256SUMS',name,'tested-artifact.json'].sort());
  const bytes=fs.readFileSync(path.join(dir,name));
  assert.equal(fs.readFileSync(path.join(dir,'SHA256SUMS'),'utf8'),digest(bytes)+'  '+name+'\n');
  const json=p=>JSON.parse(fs.readFileSync(p,'utf8'));
  console.log(JSON.stringify(validateCandidateApproval({issue:json(issuePath),run:json(runPath),jobs:json(jobsPath),
    receiptRaw:fs.readFileSync(path.join(dir,'tested-artifact.json')),evidenceRaw:fs.readFileSync(evidencePath),
    bytes,sha:process.env.GITHUB_SHA,version,runId:process.env.SOURCE_RUN_ID})));
}
