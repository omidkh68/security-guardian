"""Regression coverage for release-candidate native-agent observations."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import security_scan
import security_test_runner
import security_tracker


class ReleaseCandidateRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'src').mkdir()
        (self.root / 'tests').mkdir()
        (self.root / 'package.json').write_text('{"name":"fixture","type":"module"}')
        self.source = self.root / 'src/access.mjs'
        self.source.write_text('export function access(u,d) {\n return u.tenantId === d.tenantId;\n}\n')

    def test_generic_js_authorization_hint(self):
        scan = security_scan.process(self.root, 'auto')
        self.assertTrue(any(s['control_id'] == 'BIZ-01' and s['path'] == 'src/access.mjs'
                            for s in scan['signals']))
        self.source.write_text('export function access(u,d) {\n return u.tenantId === d.tenantId && u.id === d.ownerId;\n}\n')
        self.assertFalse(any(s['control_id'] == 'BIZ-01' for s in security_scan.process(self.root, 'auto')['signals']))

    def test_fail_open_hint_and_candidate_line(self):
        self.source.write_text('export function access() {\n try { return policy(); }\n catch (err) { return true; }\n}\n')
        scan = security_scan.process(self.root, 'auto')
        hits = [h for h in scan['signals'] if h['control_id'] == 'IAM-02']
        self.assertEqual([h['line'] for h in hits], [3])
        cmd = [sys.executable, str(SCRIPTS/'security_tracker.py'), 'begin', '--root', str(self.root), '--mode', 'audit', '--profile', 'auto']
        subprocess.run(cmd, check=True, capture_output=True)
        import json
        ledger = json.loads((self.root/'.security-guardian/ledger.json').read_text())
        finding = next(f for f in ledger['findings'].values() if f['control_id']=='IAM-02')
        self.assertEqual(finding['location'], 'src/access.mjs:3')
        self.assertEqual(finding['status'], 'CANDIDATE')
        self.source.write_text('export function access() {\n try { return policy(); }\n catch (err) { return false; }\n}\n')
        self.assertFalse(any(h['control_id']=='IAM-02' for h in security_scan.process(self.root,'auto')['signals']))

    def test_node_receipt_counts(self):
        try:
            binary, _ = security_test_runner._node_runtime(self.root)
        except ValueError as exc:
            self.skipTest(str(exc))
        path = self.root / 'tests/access.test.mjs'
        for body, result, count in [
            ("import test from 'node:test'; test('a',()=>{if (1!==1)throw Error('assertion')}); test('b',()=>{if (2!==2)throw Error('assertion')});", 'PASS', 2),
            ("import test from 'node:test'; test('a',()=>{throw Error('fail')});", 'FAIL', 1),
            ("import test from 'node:test'; test.skip('a',()=>{});", 'INCOMPLETE', 1),
            ('', 'INCOMPLETE', 0),
        ]:
            with self.subTest(result=result, count=count):
                path.write_text(body)
                receipt = security_test_runner._execute(self.root, 'tests/access.test.mjs', 10, node=binary)
                self.assertEqual(receipt['result'], result)
                self.assertEqual(receipt['counts']['tests_run'], count)

    def test_separate_verify_requires_finalized_matching_plan(self):
        for cmd in [['init','-q'], ['add','.'], ['-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','baseline']]:
            subprocess.run(['git','-C',str(self.root),*cmd], check=True)
        scope=security_scan.process(self.root,'auto')['summary']['scope_resolution']
        finding={'id':'SG-BIZ-01-123456789ABC','status':'CONFIRMED_OPEN','title':'Object ownership',
                 'location':'src/access.mjs:2-3'}
        files=['src/access.mjs']
        fixrun={'id':'fix','version':2,'mode':'fix','scope_resolution':scope}
        security_tracker._remediation_scope(self.root,fixrun,finding,files)
        before=security_tracker.security_remediation.capture(self.root,files,prepare=True)
        self.source.write_text('export function access(u,d) { return u.id === d.ownerId; }')
        after=security_tracker.security_remediation.capture(self.root,files)
        plan={'plan_id':'plan','finding_id':finding['id'],'status':'REVIEWED','risk_class':'HIGH',
              'change_summary':'owner check','finding_title':finding['title'],'finding_location':finding['location'],
              'files':files,'before':before,'after':after,'scope_stamp':security_tracker._finding_stamp(scope)}
        fixrun.update(remediation_plans=[plan],finished_at='done')
        fix={'remediation_plan_id':'plan','risk_class':'HIGH','summary':'owner check','files':files}
        existing={**finding,'status':'FIXED_UNVERIFIED','fix':fix,'last_reviewed_run':'fix'}
        entry={**existing,'status':'VERIFIED_FIXED'}
        verify={'id':'verify','version':3,'mode':'verify','scope_resolution':scope}
        ledger={'findings':{finding['id']:existing}}
        index={'runs':[fixrun,verify]}
        security_tracker._validate_remediation_link(self.root,verify,entry,index,ledger)
        with self.assertRaises(ValueError):
            security_tracker._validate_remediation_link(self.root,verify,{**entry,'fix':{'summary':'bypass'}},index,ledger)
        fixrun['finished_at']=None
        with self.assertRaises(ValueError):
            security_tracker._validate_remediation_link(self.root,verify,entry,index,ledger)
        fixrun['finished_at']='done'
        self.source.write_text('changed')
        with self.assertRaises(ValueError):
            security_tracker._validate_remediation_link(self.root,verify,entry,index,ledger)
