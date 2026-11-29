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
