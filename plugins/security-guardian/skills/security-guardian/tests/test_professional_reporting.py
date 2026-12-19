"""Projection, privacy, historical export and actual PDF text/pagination tests."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import importlib.util

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import security_report as r

SECRET='PRIVATE_CANARY_UNLABELLED_8491'
STATES=list(r.STATUS_ACTIONS)[:-1]
def fixture(n=10):
    run={'id':'v0001-20261125T120000Z-abcdef','version':1,'mode':'audit','status':'PARTIAL',
         'scope':SECRET,'notes':SECRET,'git':{'branch':SECRET},'delta':{'new_findings_or_candidates':n},
         'scope_resolution':{'status':'RESOLVED','selected_profile':'custom','selected_roots':[SECRET],'excluded_components':[SECRET]},
         'tests':[{'test_id':'id-secret','name':SECRET,'command_or_method':SECRET,'reason':SECRET,'evidence':[SECRET],
                   'result':'PASS','executed':True,'evidence_quality':'MANUAL_REPORTED','finding_ids':['SG-API-07-000000000006']},
                  {'result':'BLOCKED','reason':SECRET,'evidence_quality':'LOCAL_EXECUTION','execution_receipt':{'log':SECRET}}]}
    findings={}
    for i in range(n):
        ident=f'SG-API-07-{i:012X}'
        findings[ident]={'id':ident,'control_id':'API-07','title':SECRET,'location':SECRET,'reason':SECRET,
            'next_action':SECRET,'severity':'HIGH','status':STATES[i%len(STATES)],'last_reviewed_run':run['id'],
            'evidence':[SECRET],'history':[{'reason':SECRET}],'fix':{'summary':SECRET},
            'verification':{'test_id':'id-secret','executed':True,'result':'PASS'} if i==6 else {},
            'owner':SECRET,'approver':SECRET}
    scan={'summary':{'scanned_source_files':42,'scan_coverage':{'read_files':40,'inspected_files':30,'truncated':True},
                    'signal_coverage':{'truncated':True}}}
    return run,{'findings':findings},scan

class ProfessionalReportTests(unittest.TestCase):
    def test_all_states_and_denominators(self):
        run,ledger,scan=fixture()
        d=r.build_export(run,ledger,scan)
        self.assertEqual(set(d['counts']['status']),set(STATES))
        self.assertEqual(d['counts']['residual_findings'],7)
        self.assertEqual(d['counts']['test_results'],{'BLOCKED':1,'PASS':1})
        self.assertIsNone(d['coverage']['verified_controls'])
        self.assertIsNone(d['coverage']['assessed_controls'])
        self.assertEqual(d['coverage']['controls_with_reviewed_findings'],1)
        self.assertTrue(d['coverage']['scan_truncated'])
        self.assertEqual(d['scope']['excluded_components'],1)
        for f in d['findings']:
            self.assertTrue(f['reason'] and f['next_action'] and f['verification_condition'])
            self.assertEqual(f['standard_verification'],'NOT_VERIFIED')
        self.assertIn('ASVS:1.2.4',d['standards']['references'])
    def test_coverage_gap_counts_and_unknown_metadata(self):
        run,ledger,scan=fixture()
        coverage=scan['summary']['scan_coverage']
        signals=scan['summary']['signal_coverage']
        coverage['skipped']={'outside_selected_scope':7,'unreadable_source':2,
                             'oversized_file':3,'excluded_directory':4}
        signals.update(omitted_global=5,omitted_per_control=8)
        for view in ('management','technical'):
            d=r.build_export(run,ledger,scan,view=view)
            result=d['coverage']
            self.assertEqual(result['skip_reason_metadata'],'RECORDED')
            self.assertEqual(result['skipped_file_or_directory_events'],16)
            self.assertEqual(result['skipped_outside_scope'],7)
            self.assertEqual(result['skipped_unreadable_or_invalid'],2)
            self.assertEqual(result['skipped_budget_limit'],3)
            self.assertEqual(result['signal_records_omitted_global'],5)
            self.assertEqual(result['signal_records_omitted_per_control'],8)
            self.assertEqual(result['optional_tool_execution_evidence'],'NOT_AVAILABLE_FROM_SCANNER_SNAPSHOT')
            self.assertIn('skipped\\_outside\\_scope: 7',r.markdown(d))
        coverage['skipped']={SECRET:1,'unreadable_source':True}
        signals['omitted_global']=-1
        d=r.build_export(run,ledger,scan)
        self.assertEqual(d['coverage']['skip_reason_metadata'],'PARTIAL_OR_UNRECORDED')
        self.assertIsNone(d['coverage']['skipped_file_or_directory_events'])
        self.assertIsNone(d['coverage']['skipped_unreadable_or_invalid'])
        self.assertIsNone(d['coverage']['signal_records_omitted_global'])
        self.assertNotIn(SECRET,json.dumps(d))
        del coverage['skipped']
        result=r.build_export(run,ledger,scan)['coverage']
        self.assertIsNone(result['skipped_outside_scope'])
        self.assertIsNone(result['skipped_budget_limit'])
        coverage['skipped']={}
        self.assertEqual(r.build_export(run,ledger,scan)['coverage']['skipped_file_or_directory_events'],0)

    def test_privacy_and_views(self):
        run,ledger,scan=fixture()
        for view in ('management','technical'):
            d=r.build_export(run,ledger,scan,view=view)
            self.assertNotIn(SECRET,json.dumps(d))
            self.assertNotIn(SECRET,r.markdown(d))
            self.assertNotIn('id-secret',json.dumps(d))
            self.assertEqual('implementation' in d['findings'][0],view=='technical')
        self.assertIn(SECRET,json.dumps(r.build_export(run,ledger,scan,private_details=True)))
    def test_inconsistent_privacy_projection_fails_closed(self):
        summary='STRUCTURED_SUMMARY_NO_PROJECT_PROSE'
        private='PRIVATE_DETAILS_REVIEW_REQUIRED'
        for invalid in (
            {},
            {'privacy':'UNKNOWN'},
            {'privacy':summary,'private_notes':'SYNTHETIC_PRIVATE'},
            {'privacy':summary,'tests':[{'private_name':'SYNTHETIC_PRIVATE'}]},
        ):
            with self.subTest(projection=invalid):
                with self.assertRaises(ValueError):
                    r.validate_report_privacy(invalid)
                with self.assertRaises(ValueError):
                    r.markdown(invalid)
                with tempfile.TemporaryDirectory() as tmp:
                    output=Path(tmp)/'report.pdf'
                    with self.assertRaises(ValueError):
                        r.render_pdf(invalid,output)
                    self.assertFalse(output.exists())
        r.validate_report_privacy({'privacy':summary,'notes':[]})
        r.validate_report_privacy({'privacy':private,'private_notes':'SYNTHETIC_PRIVATE'})

    def test_cover_metadata_privacy_and_label_validation(self):
        run,ledger,scan=fixture(0)
        d=r.build_export(run,ledger,scan)
        self.assertEqual(d['cover'],{'report_label':None,'run_id':run['id'],
            'run_started_utc':'2026-11-25 12:00:00 UTC'})
        self.assertNotIn(SECRET,json.dumps(d))
        label='Example Project & QA'
        d=r.build_export(run,ledger,scan,report_label=label)
        self.assertEqual(d['cover']['report_label'],label)
        self.assertIn(label,r.markdown(d))
        for bad in ('', 'a'*65, 'x\nprivate', '<tag>'):
            with self.assertRaises(ValueError):r.cover_metadata(run,bad)
        for invalid in (SECRET,'v0001-20260231T120000Z-abcdef'):
            self.assertIsNone(r.cover_metadata({'id':invalid})['run_id'])
        with tempfile.TemporaryDirectory() as tmp:
            store=Path(tmp)/'store';rd=store/'run';rd.mkdir(parents=True)
            (rd/'findings.json').write_text(json.dumps(ledger));(rd/'scanner.json').write_text(json.dumps(scan))
            for output in (None,rd/'RUN.json'):
                with self.assertRaisesRegex(ValueError,'explicit output outside'):
                    r.export_report(store,rd,run,format='json',output=output,report_label=label)
            out=Path(tmp)/'labelled.json'
            r.export_report(store,rd,run,format='json',output=out,report_label=label)
            self.assertEqual(json.loads(out.read_text())['cover']['report_label'],label)
            self.assertFalse((rd/'RUN.json').exists())

    @unittest.skipUnless(importlib.util.find_spec('reportlab') and importlib.util.find_spec('pypdf'),'optional PDF renderer/extractor')
    def test_cover_metadata_first_page(self):
        from pypdf import PdfReader
        run,ledger,scan=fixture(0)
        with tempfile.TemporaryDirectory() as tmp:
            for label in (None,'Example Project & QA'):
                path=Path(tmp)/'cover.pdf'
                r.render_pdf(r.build_export(run,ledger,scan,report_label=label),path)
                reader=PdfReader(path)
                cover=reader.pages[0].extract_text()
                self.assertIn(label or 'Not supplied (private by default)',cover)
                self.assertIn(run['id'],cover)
                self.assertIn('2026-11-25 12:00:00 UTC',cover)
                self.assertIn('Scope: RESOLVED',cover)
                self.assertIn('PARTIAL',cover)
                self.assertIn('CONFIDENTIAL',cover)
                self.assertNotIn(SECRET,cover)
                self.assertGreaterEqual(len(reader.pages[0].get('/Annots',[])),6)

    def test_linked_evidence_quality_and_prior_fix(self):
        run,ledger,scan=fixture()
        # fixture index 7 is VERIFIED_FIXED; link an exact current test.
        f=next(x for x in ledger['findings'].values() if x['status']=='VERIFIED_FIXED')
        run['tests'][0]['finding_ids']=[f['id']]
        f['verification']={'test_id':'id-secret','executed':True,'result':'PASS'}
        row=next(x for x in r.build_export(run,ledger,scan)['findings'] if x['id']==f['id'])
        self.assertEqual(row['verification_evidence'],'LINKED_PASS_IN_SELECTED_RUN')
        self.assertEqual(row['linked_test_quality'],'MANUAL_REPORTED')
        run['tests']=[]
        row=next(x for x in r.build_export(run,ledger,scan)['findings'] if x['id']==f['id'])
        self.assertEqual(row['verification_evidence'],'PRIOR_OR_UNAVAILABLE_LINK')
    def test_ambiguous_or_malformed_pass_never_links(self):
        run,ledger,scan=fixture()
        f=next(x for x in ledger['findings'].values() if x['status']=='VERIFIED_FIXED')
        test=run['tests'][0];test['finding_ids']=[f['id']]
        f['verification']={'test_id':test['test_id'],'executed':True,'result':'PASS'}
        def evidence(tests):
            run['tests']=tests
            return next(x for x in r.build_export(run,ledger,scan)['findings'] if x['id']==f['id'])
        self.assertEqual(evidence([test])['verification_evidence'],'LINKED_PASS_IN_SELECTED_RUN')
        for tests in ([test,dict(test)], [{**test,'evidence_quality':'UNKNOWN'}],
                      [{**test,'evidence_quality':'LOCAL_EXECUTION','execution_receipt':{'result':'FAIL'}}],
                      [{**test,'execution_receipt':{'result':'PASS'}}]):
            result=evidence(tests)
            self.assertEqual(result['verification_evidence'],'PRIOR_OR_UNAVAILABLE_LINK')
            self.assertIsNone(result['linked_test'])
        self.assertEqual(evidence([{k:v for k,v in test.items() if k!='evidence_quality'}])['linked_test_quality'],'MANUAL_REPORTED')

    def test_local_pass_receipt_must_match_exact_finding_and_counts(self):
        run,ledger,scan=fixture()
        f=next(x for x in ledger['findings'].values() if x['status']=='VERIFIED_FIXED')
        test=run['tests'][0]
        test.update(evidence_quality='LOCAL_EXECUTION',command_or_method='python-unittest-v1',finding_ids=[f['id']])
        f['verification']={'test_id':test['test_id'],'executed':True,'result':'PASS'}
        receipt={'schema_version':1,'run_id':run['id'],'finding_id':f['id'],
                 'adapter':'python-unittest-v1','result':'PASS','execution_result':'PASS',
                 'executed':True,'exit_code':0,'independently_verified_fix':False,
                 'counts':{'tests_run':1,'failures':0,'errors':0,'skipped':0,
                           'expected_failures':0,'unexpected_successes':0}}
        test['execution_receipt']=receipt
        def row():
            return next(x for x in r.build_export(run,ledger,scan)['findings'] if x['id']==f['id'])
        self.assertEqual(row()['linked_test_quality'],'LOCAL_EXECUTION')
        for bad in ({'finding_id':'SG-API-07-000000000099'},{'counts':{'tests_run':0}},
                    {'exit_code':1},{'adapter':'node-test-v1'},{'schema_version':True}):
            test['execution_receipt']={**receipt,**bad}
            self.assertEqual(row()['verification_evidence'],'PRIOR_OR_UNAVAILABLE_LINK')

    def test_verify_export_preserves_historical_partial_audit(self):
        audit, ledger, scan = fixture()
        audit['audit_completion'] = {'effective_result': 'PARTIAL', 'controls': [
            {'control_id': 'API-07', 'disposition': 'NOT_RUN', 'reason': SECRET}]}
        run = dict(audit, id='v0003-20261125T120002Z-abcdef', version=3,
                   mode='verify', status='COMPLETED', previous_run_id=audit['id'])
        del run['audit_completion']
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            for manifest in (audit, run):
                rd = store/'runs'/manifest['id']
                rd.mkdir(parents=True)
                (rd/'manifest.json').write_text(json.dumps(manifest))
            rd = store/'runs'/run['id']
            (rd/'findings.json').write_text(json.dumps(ledger))
            (rd/'scanner.json').write_text(json.dumps(scan))
            for view in ('management', 'technical'):
                result = json.loads(r.export_report(store, rd, run, format='json', view=view).read_text())
                self.assertEqual(result['run']['status'], 'COMPLETED')
                self.assertEqual(result['assessment_context'], {'status':'PARTIAL', 'run_version':1,
                    'controls_not_run':1, 'controls_unaccounted':144})
                self.assertNotIn(SECRET, json.dumps(result))
                self.assertIn('PARTIAL', r.markdown(result))
            (store/'runs'/audit['id']/'manifest.json').unlink()
            result = json.loads(r.export_report(store, rd, run, format='json').read_text())
            self.assertEqual(result['assessment_context']['status'], 'UNKNOWN')
            self.assertIsNone(result['assessment_context']['controls_not_run'])

    def test_historical_reexport_and_protected_outputs(self):
        run,ledger,scan=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            store=Path(tmp)/'.security-guardian';rd=store/'runs'/run['id'];rd.mkdir(parents=True)
            paths={rd/'findings.json':ledger,rd/'scanner.json':scan,rd/'manifest.json':run,store/'ledger.json':{'findings':{}},store/'index.json':{'runs':[run]}}
            for p,d in paths.items():p.write_text(json.dumps(d))
            (rd/'RUN.md').write_text('private original run')
            (store/'CURRENT.md').write_text('private original current')
            original={p:p.read_bytes() for p in [*paths,rd/'RUN.md',store/'CURRENT.md']}
            j=r.export_report(store,rd,run,format='json')
            m=r.export_report(store,rd,run,format='md',view='technical')
            self.assertEqual(json.loads(j.read_text())['counts']['findings'],10)
            self.assertIn('implementation',m.read_text())
            self.assertEqual(r.export_report(store,rd,run,format='md').name,'RUN-REPORT.md')
            self.assertEqual(r.export_report(store,rd,run,format='md',cumulative=True).name,'CURRENT-REPORT.md')
            with self.assertRaises(ValueError):r.export_report(store,rd,run,format='md',output=rd/'RUN.md')
            self.assertEqual(j.read_bytes(),r.export_report(store,rd,run,format='json').read_bytes())
            self.assertEqual(r.export_report(store,rd,run,format='json',cumulative=True).name,'CURRENT.json')
            with self.assertRaises(ValueError):r.export_report(store,rd,run,format='json',output=store/'ledger.json')
            with self.assertRaises(ValueError):r.export_report(store,rd,dict(run,status='IN_PROGRESS'),format='json')
            self.assertEqual(original,{p:p.read_bytes() for p in original})
    @unittest.skipUnless(importlib.util.find_spec('reportlab') and importlib.util.find_spec('pypdf'),'optional PDF renderer/extractor')
    def test_versioned_reports_preserve_synthetic_status_transitions(self):
        from pypdf import PdfReader
        first,old,scan=fixture(2)
        first['tests']=[]
        first['delta']={'new_findings_or_candidates':2}
        first_ids=sorted(old['findings'])
        for f in old['findings'].values():
            f['status']='CONFIRMED_OPEN'
            f['verification']={}
        second=copy.deepcopy(first)
        second.update(id='v0002-20261125T120001Z-abcdef',version=2,
                      previous_run_id=first['id'],
                      delta={'new_findings_or_candidates':1,'new_verified_fixes':1,'reclassified_findings':1})
        new=copy.deepcopy(old)
        _,third,_=fixture(3)
        new_id=next(k for k in third['findings'] if k not in new['findings'])
        new['findings'][new_id]=copy.deepcopy(third['findings'][new_id])
        new['findings'][first_ids[0]]['status']='VERIFIED_FIXED'
        new['findings'][first_ids[1]]['status']='SUPERSEDED'
        new['findings'][new_id]['status']='CONFIRMED_OPEN'
        for f in new['findings'].values():
            f['last_reviewed_run']=second['id']
            f['verification']={}
        with tempfile.TemporaryDirectory() as tmp:
            store=Path(tmp)/'store'
            snapshots={}
            for manifest,ledger in ((first,old),(second,new)):
                rd=store/'runs'/manifest['id']
                rd.mkdir(parents=True)
                for name,data in (('manifest.json',manifest),('findings.json',ledger),('scanner.json',scan)):
                    file=rd/name
                    file.write_text(json.dumps(data))
                    snapshots[file]=file.read_bytes()
            (store/'ledger.json').write_text('{"findings":{}}')
            old_dir=store/'runs'/first['id']
            new_dir=store/'runs'/second['id']
            old_json=r.export_report(store,old_dir,first,format='json')
            old_pdf=r.export_report(store,old_dir,first)
            original_reports={old_json:old_json.read_bytes(),old_pdf:old_pdf.read_bytes()}
            prior=json.loads(old_json.read_text())
            self.assertEqual(prior['counts']['status'],{'CONFIRMED_OPEN':2})
            self.assertEqual(prior['counts']['test_records'],0)
            current_json=r.export_report(store,new_dir,second,format='json',cumulative=True)
            current_pdf=r.export_report(store,new_dir,second,cumulative=True)
            current=json.loads(current_json.read_text())
            self.assertEqual(current['counts']['status'],
                             {'CONFIRMED_OPEN':1,'SUPERSEDED':1,'VERIFIED_FIXED':1})
            self.assertEqual(current['counts']['residual_findings'],1)
            self.assertEqual(current['counts']['test_records'],0)
            for name in ('new_findings_or_candidates','new_verified_fixes','reclassified_findings'):
                self.assertEqual(current['delta'][name],1)
            row=next(f for f in current['findings'] if f['status']=='VERIFIED_FIXED')
            self.assertEqual(row['verification_evidence'],'PRIOR_OR_UNAVAILABLE_LINK')
            self.assertIsNone(row['linked_test'])
            self.assertIn('NO EXECUTABLE TESTS RECORDED',r.markdown(current))
            for pdf,ids,missing in ((old_pdf,first_ids,new_id),(current_pdf,[*first_ids,new_id],None)):
                reader=PdfReader(pdf)
                self.assertGreater(len(reader.pages),1)
                text='\n'.join(page.extract_text() or '' for page in reader.pages)
                for ident in ids:self.assertIn(ident,text)
                if missing:self.assertNotIn(missing,text)
                self.assertNotIn(SECRET,text)
            self.assertEqual(original_reports,{p:p.read_bytes() for p in original_reports})
            self.assertEqual(snapshots,{p:p.read_bytes() for p in snapshots})
            self.assertEqual((store/'ledger.json').read_text(),'{"findings":{}}')

    @unittest.skipUnless(importlib.util.find_spec('reportlab') and importlib.util.find_spec('pypdf'),'optional PDF renderer/extractor')
    def test_management_owner_references_and_recorded_comparison(self):
        from pypdf import PdfReader
        first,old,scan=fixture(2)
        first['tests']=[]
        for f in old['findings'].values():f['status']='CONFIRMED_OPEN'
        second=copy.deepcopy(first)
        second.update(id='v0002-20261125T120001Z-abcdef',version=2,previous_run_id=first['id'])
        _,new,_=fixture(4)
        identifiers=sorted(new['findings'])
        for f in new['findings'].values():
            f['status']='CONFIRMED_OPEN'
            f['verification']={}
        new['findings'][identifiers[0]]['status']='VERIFIED_FIXED'
        new['findings'][identifiers[1]]['owner']=SECRET
        new['findings'][identifiers[2]]['owner']='OTHER_PRIVATE_OWNER_399'
        new['findings'][identifiers[3]]['owner']=''
        with tempfile.TemporaryDirectory() as tmp:
            store=Path(tmp)/'store'
            for run,ledger in ((first,old),(second,new)):
                rd=store/'runs'/run['id'];rd.mkdir(parents=True)
                for name,data in (('manifest.json',run),('findings.json',ledger),('scanner.json',scan)):
                    (rd/name).write_text(json.dumps(data))
            rd=store/'runs'/second['id']
            (store/'ledger.json').write_text('{"findings":{}}')
            original={p:p.read_bytes() for p in store.rglob('*.json')}
            result=json.loads(r.export_report(store,rd,second,format='json').read_text())
            by_id={f['id']:f for f in result['findings']}
            self.assertEqual(by_id[identifiers[0]]['owner_reference'],by_id[identifiers[1]]['owner_reference'])
            self.assertNotEqual(by_id[identifiers[1]]['owner_reference'],by_id[identifiers[2]]['owner_reference'])
            self.assertEqual(by_id[identifiers[3]]['owner_reference'],'UNASSIGNED')
            self.assertFalse(by_id[identifiers[3]]['owner_recorded'])
            comp=result['comparison']
            self.assertEqual(comp['status'],'RECORDED_PREDECESSOR')
            self.assertEqual(comp['prior_version'],1)
            self.assertEqual(comp['before']['findings'],2)
            self.assertEqual(comp['after']['findings'],4)
            self.assertEqual(comp['change']['findings'],2)
            self.assertEqual(comp['change']['residual_findings'],1)
            self.assertEqual(comp['change']['recorded_verified_fixed'],1)
            pdf=r.export_report(store,rd,second)
            text='\n'.join(page.extract_text() or '' for page in PdfReader(pdf).pages)
            for label in ('Before and after - recorded snapshots','OWNER-001','OWNER-002','UNASSIGNED'):
                self.assertIn(label,text)
            for secret in (SECRET,'OTHER_PRIVATE_OWNER_399'):
                self.assertNotIn(secret,text)
                self.assertNotIn(secret,json.dumps(result))
                self.assertNotIn(secret,r.markdown(result))
            self.assertEqual(original,{p:p.read_bytes() for p in original})
            (store/'runs'/first['id']/'findings.json').unlink()
            missing=json.loads(r.export_report(store,rd,second,format='json').read_text())['comparison']
            self.assertEqual(missing['status'],'PREDECESSOR_NOT_AVAILABLE')
            self.assertIsNone(missing['before']['findings'])
            self.assertIsNone(missing['change']['findings'])
            self.assertEqual(missing['after']['findings'],4)

    def test_visual_summary_uses_only_projected_snapshot_counts(self):
        run,ledger,scan=fixture(125)
        d=r.build_export(run,ledger,scan)
        summary=r.visual_summary(d)
        self.assertEqual(summary['total'],125)
        self.assertEqual(sum(summary['severity'].values()),125)
        self.assertEqual(sum(summary['status'].values()),125)
        self.assertEqual(summary['residual'],d['counts']['residual_findings'])
        self.assertEqual(len(summary['priorities']),5)
        self.assertTrue(all(f['residual_risk'] for f in summary['priorities']))
        self.assertNotIn(SECRET,json.dumps(summary))
        empty=r.visual_summary(r.build_export(run,{'findings':{}},scan))
        self.assertEqual(empty,{'severity':{},'status':{},'concentration':[],
                                'priorities':[],'total':0,'residual':0})

    @unittest.skipUnless(importlib.util.find_spec('reportlab') and importlib.util.find_spec('pypdf'),'optional PDF renderer/extractor')
    def test_visual_navigation_and_zero_findings(self):
        from pypdf import PdfReader
        run,ledger,scan=fixture(0)
        with tempfile.TemporaryDirectory() as tmp:
            for view in ('management','technical'):
                output=Path(tmp)/(view+'.pdf')
                r.render_pdf(r.build_export(run,ledger,scan,view=view),output)
                reader=PdfReader(output)
                text='\n'.join(page.extract_text() or '' for page in reader.pages)
                self.assertEqual(len(reader.outline),6)
                self.assertIn('Severity distribution',text)
                self.assertIn('Finding status',text)
                self.assertIn('No findings recorded',text)
                self.assertIn('Priority actions',text)
                self.assertIn('Test record outcomes' if view=='technical' else 'Partial relationships',text)
                self.assertNotIn(SECRET,text)
                self.assertTrue(all((page.extract_text() or '').strip() for page in reader.pages))
                self.assertGreaterEqual(len(reader.pages[0].get('/Annots',[])),6)

    def test_missing_renderer_does_not_leave_partial_artifact(self):
        run,ledger,scan=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            store=Path(tmp);rd=store/'run';rd.mkdir()
            (rd/'findings.json').write_text(json.dumps(ledger));(rd/'scanner.json').write_text(json.dumps(scan))
            import builtins
            original_import=builtins.__import__
            def without_reportlab(name,*args,**kwargs):
                if name=='reportlab' or name.startswith('reportlab.'):
                    raise ImportError('Simulated missing ReportLab')
                return original_import(name,*args,**kwargs)
            with patch('builtins.__import__',side_effect=without_reportlab):
                with self.assertRaisesRegex(RuntimeError,'PDF_UNAVAILABLE'):r.export_report(store,rd,run)
                self.assertFalse((rd/'RUN.pdf').exists())
                self.assertFalse(list(rd.glob('.sg-report-*')))
                self.assertTrue(r.export_report(store,rd,run,format='json').exists())
    @unittest.skipUnless(importlib.util.find_spec('reportlab') and importlib.util.find_spec('pypdf'),'optional PDF renderer/extractor')
    def test_pdf_text_and_long_pagination(self):
        from pypdf import PdfReader
        run,ledger,scan=fixture(125)
        with tempfile.TemporaryDirectory() as tmp:
            store=Path(tmp);rd=store/'run';rd.mkdir()
            (rd/'findings.json').write_text(json.dumps(ledger));(rd/'scanner.json').write_text(json.dumps(scan))
            for view in ('management','technical'):
                pdf=r.export_report(store,rd,run,view=view)
                reader=PdfReader(pdf)
                text='\n'.join(p.extract_text() for p in reader.pages)
                self.assertGreater(len(reader.pages),2)
                self.assertNotIn(SECRET,text)
                self.assertNotIn(SECRET,str(reader.metadata))
                for ident in ledger['findings']:self.assertIn(ident,text)
                self.assertIn('Page '+str(len(reader.pages)),text)
                self.assertIn('Standards references',text)
            # Private long unbroken content must paginate, not cause a giant table row.
            f=next(iter(ledger['findings'].values()));f['reason']='longword'*1000
            (rd/'findings.json').write_text(json.dumps({'findings':{f['id']:f}}))
            pdf=r.export_report(store,rd,run,view='technical',private_details=True)
            self.assertTrue(PdfReader(pdf).pages)
if __name__=='__main__':unittest.main()
