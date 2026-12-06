"""Bounded unrelated-work preservation in disposable Git checkouts."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import security_fingerprint as fp
import security_remediation as rem
import test_remediation_evidence as base

class UntrackedCaptureTests(base.RemediationTests):
    # Reuse only the fixture helpers; inherited lifecycle tests also exercise compatibility.
    def populate(self,n):
        for i in range(n):
            folder='.agents/skills/runtime' if i<164 else '.agents/skill-backups/runtime'
            p=self.root/folder/f'{i:04}.py';p.parent.mkdir(parents=True,exist_ok=True)
            p.write_text(f'# synthetic runtime {i}\n')
    def test_runtime_and_backup_boundary_and_selected_limit(self):
        for n in (164,255,256,257,328):
            self.populate(n)
            with self.subTest(untracked=n+1):
                evidence=rem.capture(self.root,['api/app.py'],prepare=True)
                self.assertEqual(evidence['untracked_fingerprint']['file_count'],n+1)
                self.assertEqual(evidence,rem.capture(self.root,['api/app.py'],prepare=True))
                if n<256:
                    self.assertEqual(evidence['untracked_fingerprint'],
                        fp.fingerprint(self.root,evidence['untracked_fingerprint']['files']))
        with self.assertRaisesRegex(ValueError,'256'):
            fp.fingerprint(self.root,[f'.agents/skills/runtime/{i:04}.py' for i in range(257)])
    def test_distinct_untracked_cap_and_bytes_fail_closed(self):
        self.populate(1023) # plus the existing unrelated fixture file
        before=rem.capture(self.root,['api/app.py'],prepare=True)
        self.assertEqual(before['untracked_fingerprint']['file_count'],1024)
        self.populate(1024)
        with self.assertRaisesRegex(ValueError,'1024'):
            rem.capture(self.root,['api/app.py'],prepare=True)
        p=self.root/'.agents/skill-backups/runtime/1023.py';p.unlink()
        (self.root/'.agents/skill-backups/runtime/1022.py').unlink()
        p=self.root/'large.py';p.write_bytes(b'x'*fp.MAX_FILE_BYTES)
        rem.capture(self.root,['api/app.py'])
        p.write_bytes(b'x'*(fp.MAX_FILE_BYTES+1))
        with self.assertRaisesRegex(ValueError,'byte budget'):rem.capture(self.root,['api/app.py'])
        p.unlink()
        # Small budgets prove aggregate consumption without allocating huge files.
        with patch.object(fp,'MAX_TOTAL_BYTES',40):
            with self.assertRaises(ValueError):rem.capture(self.root,['api/app.py'])
    def test_add_modify_delete_symlink_and_private_fail_closed(self):
        self.populate(328)
        before=rem.capture(self.root,['api/app.py'],prepare=True)
        self.source.write_text(self.safe)
        p=self.root/'.agents/skill-backups/runtime/0164.py';original=p.read_bytes()
        for operation in ('add','modify','delete','symlink','private'):
            with self.subTest(operation=operation):
                added=self.root/'extra.py';private=self.root/'.env.fixture'
                if operation=='add':added.write_text('# synthetic addition')
                elif operation=='modify':p.write_text('# tampered backup')
                elif operation=='delete':p.unlink()
                elif operation=='symlink':p.unlink();p.symlink_to(self.source)
                else:private.write_text('SYNTHETIC_PRIVATE_CANARY')
                with self.assertRaises(ValueError):
                    rem.compare(before,rem.capture(self.root,['api/app.py']))
                if added.exists():added.unlink()
                if private.exists():private.unlink()
                if p.is_symlink():p.unlink()
                p.write_bytes(original)
        rem.compare(before,rem.capture(self.root,['api/app.py']))
        for name in ('../outside.py','.agents/../outside.py','/absolute.py'):
            with self.assertRaises(ValueError):fp.fingerprint(self.root,[name])
    def test_changed_finding_invalidates_approval(self):
        self.populate(328)
        plan=self.prepare()['plan_id'];self.source.write_text(self.safe)
        self.call('record','--run',self.run,payload={**self.finding,'id':self.ident,
            'title':'Changed approval identity'})
        self.review(plan,expected=2)
        self.assertEqual(self.source.read_text(),self.safe)

    def test_plan_reuse_tampering_and_finalized_history(self):
        self.populate(328)
        audit=self.call('begin','--mode','audit','--profile','custom','--component','api')['run_id']
        self.call('finish','--run',audit,'--result','PARTIAL')
        def hashes(run):
            return {str(p.relative_to(self.root)):hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in (self.root/'.security-guardian/runs'/run).rglob('*') if p.is_file()}
        audit_before=hashes(audit)
        self.assertEqual(self.execute()['result'],'FAIL')
        plan=self.prepare()['plan_id'];self.source.write_text(self.safe)
        self.review(plan)
        self.record_fixed(plan)
        self.call('finish','--run',self.run,'--result','PARTIAL')
        origin=self.run;origin_before=hashes(origin)
        self.run=self.call('begin','--mode','verify','--profile','custom','--component','api')['run_id']
        passed=self.execute();self.assertEqual(passed['result'],'PASS')
        item={**self.finding,'id':self.ident,'status':'VERIFIED_FIXED',
            'fix':{'summary':'Restrict owner policy','risk_class':'HIGH','files':['api/app.py'],'remediation_plan_id':plan},
            'verification':{'executed':True,'result':'PASS','test_id':passed['test_id'],
               'evidence':['Synthetic owner/nonowner regression'],'security_assertion_review':'Reviewed positive and negative assertions'}}
        for change in ({'summary':'Unapproved summary'},{'files':['api/test_policy.py']},{'remediation_plan_id':'unknown'}):
            self.call('record','--run',self.run,payload={**item,'fix':{**item['fix'],**change}},expected=2)
        self.call('record','--run',self.run,payload=item)
        self.call('finish','--run',self.run,'--result','COMPLETED')
        self.assertEqual(hashes(audit),audit_before)
        self.assertEqual(hashes(origin),origin_before)
        ledger=json.loads((self.root/'.security-guardian/ledger.json').read_text())
        self.assertEqual(ledger['findings'][self.ident]['status'],'VERIFIED_FIXED')

if __name__=='__main__':unittest.main()
