#!/usr/bin/env python3
"""Bind successful gh verification output to a private preview; not a signature verifier."""
import argparse
import base64
import binascii
import hashlib
import json
import re
from pathlib import Path
from verify_sbom_preview import archive_inventory, validate_preview_receipt, s

WORKFLOW='.github/workflows/private-preview-provenance.yml'
REF='refs/heads/main'
REPO='omidkh68/security-guardian'
PREDICATE='https://slsa.dev/provenance/v1'
NEGATIVES=('tampered_artifact','incorrect_source_ref','incorrect_source_digest','incorrect_signer_workflow')

MAX_JSON_DEPTH=64

def reject_constant(value):
    raise ValueError('Non-JSON numeric constant')

def bounded_json(raw):
    if not isinstance(raw,bytes) or not raw or len(raw)>8_000_000:
        raise ValueError('Invalid evidence size or type')
    try:
        source=raw.decode('utf-8')
        # Bound container nesting before parsing, independently of CPython's
        # recursion limit. Delimiters inside escaped JSON strings do not count.
        stack=[]
        in_string=False
        escaped=False
        for char in source:
            if in_string:
                if escaped:
                    escaped=False
                elif char=='\\':
                    escaped=True
                elif char=='"':
                    in_string=False
            elif char=='"':
                in_string=True
            elif char in '[{':
                stack.append(char)
                if len(stack)>MAX_JSON_DEPTH:
                    raise ValueError('Evidence JSON exceeds nesting bound')
            elif char in ']}':
                if not stack or stack.pop()!=('[' if char==']' else '{'):
                    raise ValueError('Mismatched JSON container')
        if stack or in_string:
            raise ValueError('Unterminated JSON container or string')
        return json.loads(source,object_pairs_hook=s.unique_object,parse_constant=reject_constant)
    except (ValueError,RecursionError,UnicodeError):
        raise ValueError('Malformed evidence JSON') from None

def bind_statement(result,digest,sha,run_id):
    if (not isinstance(digest,str) or not re.fullmatch('[a-f0-9]{64}',digest)
        or not isinstance(sha,str) or not re.fullmatch('[a-f0-9]{40}',sha)
        or not isinstance(run_id,str) or not re.fullmatch('[1-9][0-9]{0,19}',run_id)):
        raise ValueError('Invalid expected evidence identity')
    if not isinstance(result,list) or not 1<=len(result)<=100:
        raise ValueError('Missing or excessive verification results')
    repo_url='https://github.com/'+REPO
    signer=repo_url+'/'+WORKFLOW+'@'+REF
    invocation_pattern=re.escape(repo_url+'/actions/runs/'+run_id+'/attempts/')+'[1-9][0-9]*'
    for item in result:
        try:
            vr=item['verificationResult']
            statement=vr['statement']
            envelope=item['attestation']['bundle']['dsseEnvelope']
            if envelope['payloadType']!='application/vnd.in-toto+json':
                continue
            if bounded_json(base64.b64decode(envelope['payload'],validate=True))!=statement:
                continue
            predicate=statement['predicate']
            definition=predicate['buildDefinition']
            run=predicate['runDetails']
            cert=vr['signature']['certificate']
            if (statement['_type']!='https://in-toto.io/Statement/v1'
                or statement['predicateType']!=PREDICATE
                or statement['subject']!=[{'name':'preview.tgz','digest':{'sha256':digest}}]
                or definition['buildType']!='https://actions.github.io/buildtypes/workflow/v1'
                or definition['externalParameters']['workflow']!={'path':WORKFLOW,'ref':REF,'repository':repo_url}
                or definition['internalParameters']['github']['runner_environment']!='github-hosted'
                or not any(d.get('uri')=='git+'+repo_url+'@'+REF and d.get('digest',{}).get('gitCommit')==sha for d in definition['resolvedDependencies'])
                or run['builder']['id']!=signer
                or not re.fullmatch(invocation_pattern,run['metadata']['invocationId'])
                or cert['subjectAlternativeName']!=signer
                or cert['issuer']!='https://token.actions.githubusercontent.com'
                or cert['sourceRepositoryURI']!=repo_url
                or cert['sourceRepositoryDigest']!=sha
                or cert['sourceRepositoryRef']!=REF
                or cert['runnerEnvironment']!='github-hosted'
                or cert['buildSignerDigest']!=sha
                or cert['runInvocationURI']!=run['metadata']['invocationId']
                or vr['verifiedIdentity']['runnerEnvironment']!='github-hosted'):
                continue
            return
        except (KeyError,TypeError,AttributeError,ValueError,binascii.Error,RecursionError):
            continue
    raise ValueError('No matching verified private preview statement')

def evidence(raw,receipt_raw,archive,sha,run_id):
    manifest,_=archive_inventory(archive)
    receipt=bounded_json(receipt_raw)
    validate_preview_receipt(receipt,archive,manifest,sha)
    digest=hashlib.sha256(archive.read_bytes()).hexdigest()
    bind_statement(bounded_json(raw),digest,sha,run_id)
    return {'schema_version':1,'kind':'PRIVATE_PREVIEW_PROVENANCE_VERIFICATION',
            'repository':REPO,'source_commit':sha,'source_ref':REF,'workflow_run_id':run_id,
            'artifact_sha256':digest,'verification_sha256':hashlib.sha256(raw).hexdigest(),
            'tested_artifact_receipt_sha256':hashlib.sha256(receipt_raw).hexdigest(),
            'verification':'NOT_PERFORMED_BY_BINDING_HELPER',
            'statement_binding':'MATCHED',
            'negative_controls':dict.fromkeys(NEGATIVES,'NOT_RUN_BY_BINDING_HELPER'),
            'slsa_level':'NOT_ASSESSED','publication':'NOT_PERFORMED'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--verification',type=Path,required=True)
    p.add_argument('--preview',type=Path,required=True)
    p.add_argument('--receipt',type=Path,required=True)
    p.add_argument('--source-commit',required=True)
    p.add_argument('--run-id',required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    # Caller must run successful gh verification and all four negative checks first.
    data=evidence(a.verification.read_bytes(),a.receipt.read_bytes(),a.preview,a.source_commit,a.run_id)
    with a.output.open('x',encoding='utf-8') as h:
        json.dump(data,h,indent=2,sort_keys=True)
    print(json.dumps(data,sort_keys=True))

if __name__=='__main__':main()
