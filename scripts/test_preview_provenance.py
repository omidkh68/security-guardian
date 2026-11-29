import base64
import copy
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
import verify_preview_provenance as v

class PreviewProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.sha='a'*40
        self.run='123'
        repo='https://github.com/'+v.REPO
        signer=repo+'/'+v.WORKFLOW+'@'+v.REF
        invoke=repo+'/actions/runs/'+self.run+'/attempts/1'
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.archive=Path(self.tmp.name)/'preview.tgz'
        manifest={'name':'@omidkh68/security-guardian','version':'1.2.1','private':True}
        raw=json.dumps(manifest).encode()
        with tarfile.open(self.archive,'w:gz') as t:
            m=tarfile.TarInfo('package/package.json')
            m.size=len(raw)
            t.addfile(m,io.BytesIO(raw))
        self.digest=hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.receipt={'schema_version':1,'kind':'TESTED_NPM_ARTIFACT','package':manifest['name'],
                      'version':'1.2.1','private':True,'source_commit':self.sha,
                      'tarball':'omidkh68-security-guardian-1.2.1.tgz','sha256':self.digest,
                      'bytes':self.archive.stat().st_size,'smoke':'OFFLINE_INSTALL_UPGRADE_RECOVERY_DISCOVERY_PARTIAL_REPORT',
                      'native_agent_verification':'NOT_RUN','registry_publication':'NOT_PERFORMED'}
        self.statement={'_type':'https://in-toto.io/Statement/v1','predicateType':v.PREDICATE,
                        'subject':[{'name':'preview.tgz','digest':{'sha256':self.digest}}],
                        'predicate':{'buildDefinition':{'buildType':'https://actions.github.io/buildtypes/workflow/v1',
                             'externalParameters':{'workflow':{'path':v.WORKFLOW,'ref':v.REF,'repository':repo}},
                             'internalParameters':{'github':{'runner_environment':'github-hosted'}},
                             'resolvedDependencies':[{'uri':'git+'+repo+'@'+v.REF,'digest':{'gitCommit':self.sha}}]},
                             'runDetails':{'builder':{'id':signer},'metadata':{'invocationId':invoke}}}}
        self.cert={'subjectAlternativeName':signer,'issuer':'https://token.actions.githubusercontent.com',
                   'sourceRepositoryURI':repo,'sourceRepositoryDigest':self.sha,'sourceRepositoryRef':v.REF,
                   'runnerEnvironment':'github-hosted','buildSignerDigest':self.sha,'runInvocationURI':invoke}

    def result(self,statement=None,cert=None):
        statement=self.statement if statement is None else statement
        payload=base64.b64encode(json.dumps(statement).encode()).decode()
        return [{'attestation':{'bundle':{'dsseEnvelope':{'payloadType':'application/vnd.in-toto+json','payload':payload}}},
                 'verificationResult':{'statement':statement,'signature':{'certificate':self.cert if cert is None else cert},
                 'verifiedIdentity':{'runnerEnvironment':'github-hosted'},'unrelated':'PRIVATE_CANARY'}}]

    def test_exact_binding_and_privacy(self):
        raw=json.dumps(self.result()).encode()
        data=v.evidence(raw,json.dumps(self.receipt).encode(),self.archive,self.sha,self.run)
        self.assertEqual(data['statement_binding'],'MATCHED')
        self.assertEqual(data['verification'],'NOT_PERFORMED_BY_BINDING_HELPER')
        self.assertEqual(set(data['negative_controls'].values()),{'NOT_RUN_BY_BINDING_HELPER'})
        self.assertEqual(data['slsa_level'],'NOT_ASSESSED')
        self.assertNotIn('PRIVATE_CANARY',str(data))
        self.assertEqual(data['verification_sha256'],hashlib.sha256(raw).hexdigest())

    def test_reject_identity_drift(self):
        for key,value in [('sourceRepositoryDigest','b'*40),('runnerEnvironment','self-hosted'),
                          ('issuer','wrong'),('runInvocationURI','wrong'),('subjectAlternativeName','wrong')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                v.bind_statement(self.result(cert=dict(self.cert,**{key:value})),self.digest,self.sha,self.run)
        for key,value in [('predicateType','wrong'),('subject',[]),('_type','wrong')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                v.bind_statement(self.result(statement=dict(self.statement,**{key:value})),self.digest,self.sha,self.run)
        with self.assertRaises(ValueError):
            v.bind_statement(self.result(),self.digest,self.sha,'124')
        bad=copy.deepcopy(self.result())
        bad[0]['verificationResult']['statement']['subject']=[]
        with self.assertRaises(ValueError):
            v.bind_statement(bad,self.digest,self.sha,self.run)

    def test_json_nesting_bound_independent_of_runtime(self):
        n=v.MAX_JSON_DEPTH
        raw=b'['*n+b'0'+b']'*n
        self.assertEqual(v.bounded_json(raw),json.loads(raw))
        for raw in (b'['*(n+1)+b'0'+b']'*(n+1),
                    b'{"x":'*(n+1)+b'0'+b'}'*(n+1)):
            with self.subTest(case=raw[:20]),self.assertRaises(ValueError):
                v.bounded_json(raw)
        value={'text':'[{]} '*2000+'escaped " quote and backslash \\','items':[1,2]}
        self.assertEqual(v.bounded_json(json.dumps(value).encode()),value)

    def test_malformed_and_receipt_mutation(self):
        for value in ([],[{}],None,[{'verificationResult':None}]):
            with self.assertRaises(ValueError):
                v.bind_statement(value,self.digest,self.sha,self.run)
        for raw in (b'{"a":1,"a":2}',b'{',b'',b'['*2000+b']'*2000,
                    b'{"n":NaN}',b'Infinity',b'-Infinity',b'\xff',b'[{]}',
                    b'"unterminated',b' '*8_000_001):
            with self.subTest(case=raw[:40]),self.assertRaises(ValueError):
                v.bounded_json(raw)
        for k,value in [('sha256','0'*64),('private',False),('smoke','NOT_RUN'),('source_commit','b'*40)]:
            with self.assertRaises(ValueError):
                v.evidence(json.dumps(self.result()).encode(),json.dumps(dict(self.receipt,**{k:value})).encode(),self.archive,self.sha,self.run)
