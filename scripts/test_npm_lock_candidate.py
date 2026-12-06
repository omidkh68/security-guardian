import base64
import copy
import json
import unittest
import verify_npm_lock_candidate as v

class NpmCandidateTests(unittest.TestCase):
    def setUp(self):
        self.manifest={'name':'fixture','version':'1.0.0','private':True,'dependencies':{'foo':'1.2.3'}}
        self.lock={'name':'fixture','version':'1.0.0','lockfileVersion':3,'packages':{
            '':{'name':'fixture','version':'1.0.0','dependencies':{'foo':'1.2.3'}},
            'node_modules/foo':{'version':'1.2.3','resolved':'https://registry.npmjs.org/foo/-/foo-1.2.3.tgz',
                                'integrity':'sha512-'+base64.b64encode(bytes(64)).decode()}}}

    def validate(self,manifest=None,lock=None):
        return v.validate(json.dumps(self.manifest if manifest is None else manifest).encode(),
                          json.dumps(self.lock if lock is None else lock).encode())

    def test_review_only_and_identity(self):
        self.assertEqual(self.validate()['status'],'REVIEW_REQUIRED')
        self.assertEqual(self.validate()['promotion'],'NOT_PERFORMED')
        self.assertEqual(self.validate()['package_count'],1)

    def test_reject_registry_integrity_and_direct_drift(self):
        for key,value in [('resolved','https://other.example/foo.tgz'),
                          ('resolved','https://registry.npmjs.org/foo/-/foo-1.2.3.tgz?secret=x'),
                          ('resolved','https://registry.npmjs.org/foo/-/foo-9.9.9.tgz'),
                          ('integrity','sha1-aaaa'),('integrity','sha512-AAAA'),
                          ('version','2.0.0'),('link',True),('inBundle',True),('name','other')]:
            bad=copy.deepcopy(self.lock)
            bad['packages']['node_modules/foo'][key]=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):
                self.validate(lock=bad)
        bad=copy.deepcopy(self.lock)
        bad['packages']['node_modules/../foo']=bad['packages']['node_modules/foo']
        with self.assertRaises(ValueError):self.validate(lock=bad)
        with self.assertRaises(ValueError):self.validate(manifest=dict(self.manifest,dependencies={'foo':'^1.2.3'}))
        with self.assertRaises(ValueError):v.parse(b'{"x":1,"x":2}')

    def test_scoped_and_nested_entries(self):
        row=copy.deepcopy(self.lock['packages']['node_modules/foo'])
        row['resolved']='https://registry.npmjs.org/@scope/bar/-/bar-1.2.3.tgz'
        self.lock['packages']['node_modules/foo/node_modules/@scope/bar']=row
        self.assertEqual(self.validate()['package_count'],2)
    def test_adopted_locks_match_reviewed_artifacts(self):
        from pathlib import Path
        root=Path(__file__).resolve().parent/'fixtures'
        for group,digest,count in (
            ('angular-ssr','4fb7a37369b2d6570ea85c48f0dad879dae41062dba0b6b768e0097973fe3c09',8),
            ('typescript','c71e4a178695d4be7d2a158ae0592aff05d31ed7c9701d0fd0ef52d92711d9ff',1),
            ('mermaid','cbef1cc211c49eb7d8fe0d595f34a94b0becf7a5f5cabe9496daf7196212fc31',141),
            ('nest-http','2f1424a825068aca2fc3ae710b1e1a0e9d50a66ac4541048356ec147a49d4dbc',97)):
            with self.subTest(group=group):
                folder=root/group
                evidence=v.validate((folder/'package.json').read_bytes(),(folder/'package-lock.json').read_bytes())
                self.assertEqual(evidence['lock_sha256'],digest)
                self.assertEqual(evidence['package_count'],count)
                self.assertFalse(any(row['has_install_script'] for row in evidence['packages']))

    def test_exact_codex_platform_aliases(self):
        dep={'@openai/codex':'0.169.0'}
        self.manifest['dependencies']=dep
        self.lock['packages']['']['dependencies']=dep
        row=self.lock['packages'].pop('node_modules/foo')
        parent=dict(row,version='0.169.0',
                    resolved='https://registry.npmjs.org/@openai/codex/-/codex-0.169.0.tgz',
                    optionalDependencies={})
        self.lock['packages']['node_modules/@openai/codex']=parent
        for platform in ('darwin-arm64','darwin-x64','linux-arm64','linux-x64','win32-arm64','win32-x64'):
            alias='@openai/codex-'+platform
            version='0.169.0-'+platform
            parent['optionalDependencies'][alias]='npm:@openai/codex@'+version
            self.lock['packages']['node_modules/'+alias]=dict(row,name='@openai/codex',
                version=version,optional=True,
                resolved='https://registry.npmjs.org/@openai/codex/-/codex-'+version+'.tgz')
        evidence=self.validate()
        self.assertEqual(evidence['package_count'],7)
        self.assertEqual(evidence['status'],'REVIEW_REQUIRED')
        path='node_modules/@openai/codex-linux-x64'
        for key,value in [('name','@openai/other'),('name','@openai/codex-linux-x64'),
                          ('version','0.169.1-linux-x64'),('optional',False),
                          ('resolved','https://registry.npmjs.org/@openai/codex-linux-x64/-/codex-linux-x64-0.169.0-linux-x64.tgz'),
                          ('integrity','sha512-invalid')]:
            bad=copy.deepcopy(self.lock)
            bad['packages'][path][key]=value
            with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                self.validate(lock=bad)
        bad=copy.deepcopy(self.lock)
        del bad['packages']['node_modules/@openai/codex']['optionalDependencies']['@openai/codex-linux-x64']
        with self.assertRaises(ValueError): self.validate(lock=bad)
        bad=copy.deepcopy(self.lock)
        bad['packages']['node_modules/@openai/codex-unreviewed']=bad['packages'][path]
        with self.assertRaises(ValueError): self.validate(lock=bad)

    def test_reviewed_native_codex_lock(self):
        from pathlib import Path
        folder=Path(__file__).resolve().parent/'fixtures'/'native-codex'
        evidence=v.validate((folder/'package.json').read_bytes(),(folder/'package-lock.json').read_bytes())
        self.assertEqual(evidence['lock_sha256'],'27c036875e51b773fb5cf1324b458f6264b4a53a3e93d61a6990828d11e2710f')
        self.assertEqual(evidence['package_count'],7)
        self.assertFalse(any(row['has_install_script'] for row in evidence['packages']))

    def test_review_only_native_lifecycle_locks(self):
        from pathlib import Path
        root=Path(__file__).resolve().parent/'fixtures'
        for agent,digest,count,expected in (
            ('claude','9daf5fcd7507de0f527936fc239a0739ac4f460ad346a438c84dc6044214968c',9,{'node_modules/@anthropic-ai/claude-code'}),
            ('gemini','2afed1ebe66aa4443fd4007a6db7c2aae00c35bb72ef4e72dc2dad4b6ccc7234',12,{'node_modules/@github/keytar','node_modules/node-pty'})):
            with self.subTest(agent=agent):
                folder=root/('native-'+agent)
                evidence=v.validate((folder/'package.json').read_bytes(),(folder/'package-lock.json').read_bytes())
                self.assertEqual(evidence['lock_sha256'],digest)
                self.assertEqual(evidence['package_count'],count)
                self.assertEqual({r['path'] for r in evidence['packages'] if r['has_install_script']},expected)
                self.assertEqual(evidence['promotion'],'NOT_PERFORMED')
