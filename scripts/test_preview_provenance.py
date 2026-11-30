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
        manifest={'name':'@omidkh68/security-guardian','version':'1.2.1','private':True,'license':'MIT'}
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

    def test_combined_evidence_exact_archive_and_documents(self):
        from verify_sbom_preview import archive_inventory,validate_sbom_identity
        folder=self.archive.parent
        raw=json.dumps(self.result()).encode()
        receipt=json.dumps(self.receipt).encode()
        (folder/'tested-artifact.json').write_bytes(receipt)
        workflow=v.evidence(raw,receipt,self.archive,self.sha,self.run)
        workflow['verification']='GH_ATTESTATION_VERIFY_SUCCEEDED'
        workflow['negative_controls']=dict.fromkeys(v.NEGATIVES,'REJECTED')
        manifest,inventory=archive_inventory(self.archive)
        name=manifest['name'];version=manifest['version'];ref=name+'@'+version
        purl='pkg:npm/%40omidkh68/security-guardian@'+version
        spdx={'spdxVersion':'SPDX-2.3','SPDXID':'SPDXRef-DOCUMENT',
              'documentDescribes':['SPDXRef-Package'],
              'packages':[{'name':name,'versionInfo':version,'SPDXID':'SPDXRef-Package',
                           'filesAnalyzed':False,'licenseDeclared':'MIT',
                           'externalRefs':[{'referenceCategory':'PACKAGE-MANAGER','referenceType':'purl','referenceLocator':purl}]}],
              'relationships':[{'spdxElementId':'SPDXRef-DOCUMENT','relatedSpdxElement':'SPDXRef-Package','relationshipType':'DESCRIBES'}]}
        cdx={'specVersion':'1.5','metadata':{'component':{'bom-ref':ref,'version':version,
             'purl':purl,'licenses':[{'license':{'id':'MIT'}}]}},'components':[],
             'dependencies':[{'ref':ref,'dependsOn':[]}]}
        digest=lambda b:hashlib.sha256(b).hexdigest()
        for filename,value in [('spdx-sbom.json',spdx),('cyclonedx-sbom.json',cdx)]:
            (folder/filename).write_bytes(json.dumps(value).encode())
        sbom={'kind':'PRIVATE_PREVIEW_SBOM_EVIDENCE','package':name,'version':version,'source_commit':self.sha,
              'tested_artifact_receipt_sha256':digest(receipt),'tarball_sha256':self.digest,
              'spdx_sha256':digest((folder/'spdx-sbom.json').read_bytes()),
              'cyclonedx_sha256':digest((folder/'cyclonedx-sbom.json').read_bytes()),
              'schemas':'VALIDATED','dependency_scope':'NPM_PACKAGE_ONLY',
              'semantic_validation':validate_sbom_identity(manifest,spdx,cdx),
              'declared_package_license':'MIT','shipped_file_inventory':inventory,'extra':'PRIVATE_CANARY'}
        def combined(w=workflow,b=sbom):
            return v.combined_evidence(folder,raw,json.dumps(w).encode(),json.dumps(b).encode(),self.sha,self.run)
        result=combined()
        self.assertEqual(result['binding'],'MATCHED')
        self.assertEqual(result['file_count'],1)
        self.assertEqual(result['slsa_level'],'NOT_ASSESSED')
        self.assertEqual(result['sbom_signature'],'NOT_VERIFIED')
        self.assertNotIn('PRIVATE_CANARY',str(result))
        for k,val in [('source_commit','b'*40),('tarball_sha256','0'*64),('spdx_sha256','0'*64),
                      ('tested_artifact_receipt_sha256','0'*64),('schemas','NOT_RUN'),('shipped_file_inventory',{})]:
            with self.subTest(field=k),self.assertRaises(ValueError):combined(b=dict(sbom,**{k:val}))
        for k,val in [('verification','NOT_PERFORMED_BY_BINDING_HELPER'),('workflow_run_id','124'),
                      ('negative_controls',{}),('publication','PUBLISHED')]:
            with self.subTest(field=k),self.assertRaises(ValueError):combined(w=dict(workflow,**{k:val}))
        (folder/'spdx-sbom.json').write_bytes(json.dumps(spdx).encode()+b' ')
        with self.assertRaises(ValueError):combined()

    def test_release_candidate_statement_scope_is_distinct_from_preview(self):
        workflow='.github/workflows/npm-publish.yml'
        subject='omidkh68-security-guardian-1.3.0.tgz'
        statement=copy.deepcopy(self.statement)
        cert=copy.deepcopy(self.cert)
        signer='https://github.com/'+v.REPO+'/'+workflow+'@'+v.REF
        statement['subject'][0]['name']=subject
        statement['predicate']['buildDefinition']['externalParameters']['workflow']['path']=workflow
        statement['predicate']['runDetails']['builder']['id']=signer
        cert['subjectAlternativeName']=signer
        result=self.result(statement,cert)
        v.bind_statement(result,self.digest,self.sha,self.run,workflow=workflow,subject=subject)
        with self.assertRaises(ValueError):v.bind_statement(result,self.digest,self.sha,self.run)
        with self.assertRaises(ValueError):v.bind_statement(result,self.digest,self.sha,'124',workflow=workflow,subject=subject)
        with self.assertRaises(ValueError):v.bind_statement(result,self.digest,self.sha,self.run,workflow=workflow,subject='other.tgz')

    def test_candidate_receipt_reconciles_sbom_and_statement_without_claiming_signature(self):
        from verify_release_candidate import reconcile
        from verify_sbom_preview import archive_inventory,validate_sbom_identity
        version='1.3.0'
        name='omidkh68-security-guardian-'+version+'.tgz'
        archive=self.archive.parent/name
        manifest={'name':'@omidkh68/security-guardian','version':version,'private':False,
                  'license':'MIT','contentPolicy':{'class':'dual-use'}}
        with tarfile.open(archive,'w:gz') as t:
            for member,raw in [('package/package.json',json.dumps(manifest).encode()),('package/DISCLOSURE',b'defensive use')]:
                m=tarfile.TarInfo(member);m.size=len(raw);t.addfile(m,io.BytesIO(raw))
        digest=lambda raw:hashlib.sha256(raw).hexdigest()
        artifact=digest(archive.read_bytes())
        receipt={**self.receipt,'version':version,'private':False,'tarball':name,
                 'sha256':artifact,'bytes':archive.stat().st_size}
        rec_raw=json.dumps(receipt).encode()
        workflow='.github/workflows/npm-publish.yml'
        signer='https://github.com/'+v.REPO+'/'+workflow+'@'+v.REF
        statement=copy.deepcopy(self.statement)
        statement['subject']=[{'name':name,'digest':{'sha256':artifact}}]
        statement['predicate']['buildDefinition']['externalParameters']['workflow']['path']=workflow
        statement['predicate']['runDetails']['builder']['id']=signer
        raw=json.dumps(self.result(statement,dict(self.cert,subjectAlternativeName=signer))).encode()
        pkg=manifest['name'];ref=pkg+'@'+version
        purl='pkg:npm/%40omidkh68/security-guardian@'+version
        spdx={'spdxVersion':'SPDX-2.3','SPDXID':'SPDXRef-DOCUMENT','documentDescribes':['SPDXRef-Package'],
              'packages':[{'name':pkg,'versionInfo':version,'SPDXID':'SPDXRef-Package',
                           'filesAnalyzed':False,'licenseDeclared':'MIT',
                           'externalRefs':[{'referenceCategory':'PACKAGE-MANAGER','referenceType':'purl','referenceLocator':purl}]}],
              'relationships':[{'spdxElementId':'SPDXRef-DOCUMENT','relatedSpdxElement':'SPDXRef-Package','relationshipType':'DESCRIBES'}]}
        cdx={'specVersion':'1.5','metadata':{'component':{'bom-ref':ref,'version':version,'purl':purl,
             'licenses':[{'license':{'id':'MIT'}}]}},'components':[],'dependencies':[{'ref':ref,'dependsOn':[]}]}
        spdx_raw=json.dumps(spdx).encode();cdx_raw=json.dumps(cdx).encode()
        _,inventory=archive_inventory(archive)
        sbom={'kind':'TESTED_RELEASE_SBOM_EVIDENCE','package':pkg,'version':version,'source_commit':self.sha,
              'tested_artifact_receipt_sha256':digest(rec_raw),'tarball_sha256':artifact,
              'spdx_sha256':digest(spdx_raw),'cyclonedx_sha256':digest(cdx_raw),'schemas':'VALIDATED',
              'dependency_scope':'NPM_PACKAGE_ONLY','semantic_validation':validate_sbom_identity(manifest,spdx,cdx),
              'declared_package_license':'MIT','shipped_file_inventory':inventory,'extra':'PRIVATE_CANARY'}
        def call(**kw):
            args={'archive':archive,'receipt_raw':rec_raw,'spdx_raw':spdx_raw,'cdx_raw':cdx_raw,
                  'sbom_raw':json.dumps(sbom).encode(),'verification_raw':raw,'sha':self.sha,'run_id':self.run,'version':version}
            return reconcile(**dict(args,**kw))
        result=call()
        self.assertEqual(result['statement_binding'],'MATCHED')
        self.assertEqual(result['signature_verification'],'NOT_PERFORMED_BY_BINDING_HELPER')
        self.assertEqual(result['file_count'],2)
        self.assertEqual(result['publication'],'NOT_PERFORMED')
        self.assertNotIn('PRIVATE_CANARY',str(result))
        for change in [{'spdx_raw':spdx_raw+b' '},{'cdx_raw':cdx_raw+b' '},{'run_id':'124'},
                       {'receipt_raw':json.dumps(dict(receipt,registry_publication='PUBLISHED')).encode()},
                       {'sbom_raw':json.dumps(dict(sbom,schemas='NOT_RUN')).encode()},
                       {'sha':'b'*40},{'version':'1.3.1'}]:
            with self.subTest(change=list(change)),self.assertRaises(ValueError):call(**change)
