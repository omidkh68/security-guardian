import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import security_report


class ReportReceiptAndApproverTests(unittest.TestCase):
    def _base_data(self, tests):
        run_id = 'run-20261219T000000Z-1'
        fid = 'SG-IAM-02-0123456789AB'
        run = {
            'id': run_id,
            'version': 1,
            'status': 'PARTIAL',
            'mode': 'audit',
            'started_at': '2026-12-19T00:00:00Z',
            'tests': tests,
        }
        ledger = {
            'findings': {
                fid: {
                    'id': fid,
                    'control_id': 'IAM-02',
                    'status': 'ACCEPTED_RISK',
                    'severity': 'MEDIUM',
                    'approver': 'sec-lead',
                    'fix': {'summary': 'added guard'},
                }
            }
        }
        return run, ledger, {'summary': {}}, run_id, fid

    def test_receipt_status_diagnostics_without_silent_downgrade(self):
        _, _, _, run_id, fid = self._base_data([])
        valid_receipt = {
            'schema_version': 1,
            'adapter': 'python-unittest-v1',
            'result': 'PASS',
            'execution_result': 'PASS',
            'run_id': run_id,
            'executed': True,
            'finding_id': fid,
            'exit_code': 0,
            'independently_verified_fix': False,
            'counts': {
                'tests_run': 2,
                'failures': 0,
                'errors': 0,
                'skipped': 0,
                'expected_failures': 0,
                'unexpected_successes': 0,
            },
        }
        invalid_receipt = dict(valid_receipt, exit_code=1)
        tests = [
            {'result': 'PASS', 'evidence_quality': 'LOCAL_EXECUTION', 'finding_ids': [fid], 'command_or_method': 'python-unittest-v1'},
            {'result': 'PASS', 'evidence_quality': 'LOCAL_EXECUTION', 'finding_ids': [fid], 'command_or_method': 'python-unittest-v1', 'execution_receipt': invalid_receipt},
            {'result': 'PASS', 'evidence_quality': 'LOCAL_EXECUTION', 'finding_ids': [fid], 'command_or_method': 'python-unittest-v1', 'execution_receipt': valid_receipt},
            {'result': 'PASS', 'evidence_quality': 'MANUAL_REPORTED', 'finding_ids': [fid], 'execution_receipt': valid_receipt},
            {'result': 'PASS', 'evidence_quality': 'MANUAL_REPORTED', 'finding_ids': [fid]},
        ]
        run, ledger, scan, _, _ = self._base_data(tests)
        export = security_report.build_export(run, ledger, scan, view='technical', private_details=False)
        got = [(r['evidence_quality'], r['receipt_status']) for r in export['tests']]
        self.assertEqual(
            got,
            [
                ('UNKNOWN', 'MISSING'),
                ('UNKNOWN', 'INVALID'),
                ('LOCAL_EXECUTION', 'VALID'),
                ('UNKNOWN', 'UNEXPECTED'),
                ('MANUAL_REPORTED', 'NOT_APPLICABLE'),
            ],
        )

    def test_private_approver_only_in_private_technical_export(self):
        run, ledger, scan, _, _ = self._base_data([])
        pub = security_report.build_export(run, ledger, scan, view='technical', private_details=False)
        mgmt = security_report.build_export(run, ledger, scan, view='management', private_details=True)
        priv = security_report.build_export(run, ledger, scan, view='technical', private_details=True)

        self.assertTrue(pub['findings'][0]['approver_recorded'])
        self.assertNotIn('private_approver', pub['findings'][0])
        self.assertNotIn('private_approver', mgmt['findings'][0])
        self.assertEqual(priv['findings'][0]['private_approver'], 'sec-lead')


if __name__ == '__main__':
    unittest.main()
