import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {validateCandidateApproval} from '../scripts/check-release-candidate.mjs';
const digest=b=>createHash('sha256').update(b).digest('hex');
function fixture(){
 const bytes=Buffer.from('synthetic exact candidate'),sha='a'.repeat(40),runId='123',version='1.3.0';
 const name='omidkh68-security-guardian-'+version+'.tgz',hash=digest(bytes);
 const receipt={schema_version:1,kind:'TESTED_NPM_ARTIFACT',package:'@omidkh68/security-guardian',version,private:false,
  source_commit:sha,tarball:name,sha256:hash,bytes:bytes.length,smoke:'OFFLINE_INSTALL_UPGRADE_RECOVERY_DISCOVERY_PARTIAL_REPORT',
  native_agent_verification:'NOT_RUN',registry_publication:'NOT_PERFORMED'};
 const receiptRaw=Buffer.from(JSON.stringify(receipt));
 const evidence={schema_version:1,kind:'RELEASE_CANDIDATE_EVIDENCE',repository:'omidkh68/security-guardian',version,
  source_commit:sha,source_ref:'refs/heads/main',workflow_run_id:runId,tarball:name,artifact_sha256:hash,
  receipt_sha256:digest(receiptRaw),statement_binding:'MATCHED',signature_verification:'GH_ATTESTATION_VERIFY_SUCCEEDED',
  publication:'NOT_PERFORMED',file_count:172};
 for(const k of ['spdx_sha256','cyclonedx_sha256','sbom_evidence_sha256','verification_sha256'])evidence[k]='b'.repeat(64);
 const evidenceRaw=Buffer.from(JSON.stringify(evidence));
 const issue={number:105,repository_url:'https://api.github.com/repos/omidkh68/security-guardian',state:'closed',state_reason:'completed',
 body:[...Array.from({length:6},(_,i)=>'- [x] Gate item '+i),...Array.from({length:12},(_,i)=>'- [x] #'+(149+i)+' — standard'),
 'Approved npm candidate: v'+version+' '+sha+' '+runId+' '+hash+' '+digest(evidenceRaw)].join('\n')};
 const run={id:123,head_sha:sha,head_branch:'main',head_repository:{full_name:'omidkh68/security-guardian'},
 event:'workflow_dispatch',status:'completed',conclusion:'success',path:'.github/workflows/npm-publish.yml'};
 const jobs={total_count:3,jobs:['verify','attest-release','verify-release-provenance'].map(name=>({name,conclusion:'success'}))};
 return {issue,run,jobs,receiptRaw,evidenceRaw,bytes,sha,version,runId};
}
test('candidate approval requires completed original gate and exact bytes',()=>{
 assert.equal(validateCandidateApproval(fixture()).kind,'APPROVED_CANDIDATE_BINDING');
});
test('reject open gate, missing approval, other run, commit, workflow, fork, failed job, stage job and changed bytes',()=>{
 for(const mutate of [x=>x.issue.state='open',x=>x.issue.body=x.issue.body.replace('[x]','[ ]'),
 x=>x.issue.body=x.issue.body.split('\n').slice(0,-1).join('\n'),x=>x.issue.body+='\n'+x.issue.body.split('\n').at(-1),
 x=>x.run.id=124,x=>x.run.head_sha='b'.repeat(40),x=>x.run.head_branch='v1.3.0',
 x=>x.run.path='other.yml',x=>x.run.head_repository.full_name='fork/repo',x=>x.run.conclusion='failure',
 x=>x.jobs.jobs[0].conclusion='failure',x=>x.jobs.total_count=4,
 x=>{x.jobs.jobs.push({name:'Stage verified tarball (owner promotion required)',conclusion:'success'});x.jobs.total_count++},
 x=>x.bytes=Buffer.from('changed'),x=>x.evidenceRaw=Buffer.concat([x.evidenceRaw,Buffer.from(' ')]),
 x=>x.receiptRaw=Buffer.concat([x.receiptRaw,Buffer.from(' ')])]){
  const x=fixture();mutate(x);assert.throws(()=>validateCandidateApproval(x));
 }
});
