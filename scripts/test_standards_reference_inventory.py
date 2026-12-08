
"""Mapped identity reconciliation tests, not normative semantic review."""
import unittest
import standards_inventory as inv


class ReferenceInventoryTests(unittest.TestCase):
    def test_mobile_exact_identity_and_drift(self):
        row={'id':'MASVS-AUTH-1','path':'controls/MASVS-AUTH-1.md','blob_sha':'a'*40}
        ref={'standard':'MASVS','id':row['id'],'source_path':row['path'],'source_blob_sha':row['blob_sha']}
        data={'references':{'MASVS:MASVS-AUTH-1':ref}}
        inventory={'rows':[row],'crosswalk_ids_outside_inventory':[]}
        result=inv.validate_reference_inventory('MASVS',inventory,data)
        self.assertEqual(result['status'],'IDENTITIES_MATCHED')
        self.assertEqual(result['semantic_review'],'NOT_RUN')
        for key,value in [('path','other.md'),('blob_sha','b'*40)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                inv.validate_reference_inventory('MASVS',{**inventory,'rows':[{**row,key:value}]},data)
        with self.assertRaises(ValueError):
            inv.validate_reference_inventory('MASVS',{'rows':[],'crosswalk_ids_outside_inventory':[row['id']]},data)

    def test_wstg_preserves_publisher_conflict_and_missing_checklist_identity(self):
        a='WSTG-v42-INPV-13'
        b='WSTG-v42-INPV-99'
        data={'references':{k:{'standard':'WSTG','id':k} for k in (a,b)}}
        inventory={'rows':[{'id':a,'publisher_identity_conflict':True}],
                   'crosswalk_ids_outside_inventory':[b]}
        result=inv.validate_reference_inventory('WSTG',inventory,data)
        self.assertEqual(result['status'],'REVIEW_REQUIRED')
        self.assertEqual(result['publisher_identity_conflicts'],[a])
        self.assertEqual(result['outside_inventory'],[b])
        self.assertEqual(result['matched_identities'],1)

    def test_wstg_page_inventory_preserves_conflicts_and_no_execution_claim(self):
        prefix=inv.WSTG_PAGE_PREFIX+'07-Input_Validation_Testing/'
        a=b'# Format string\n|ID|\n|---|\n|WSTG-INPV-13|\n## Test Objectives\n## How to Test\n'
        b=b'# Removed\n|WSTG-INPV-13|\nThis content has been removed\n'
        c=b'# Index\nSee WSTG-INPV-99 in prose.\n'
        files={prefix+'01-A.md':a,prefix+'02-B.md':b,prefix+'README.md':c}
        tree={'sha':inv.s.REVISIONS['WSTG'],'truncated':False,'tree':[
            {'path':path,'type':'blob','sha':inv.s.git_blob(raw)} for path,raw in files.items()]}
        ref={'standard':'WSTG','id':'WSTG-v42-INPV-13','source_path':prefix+'01-A.md','source_blob_sha':inv.s.git_blob(a)}
        checklist={'rows':[{'id':ref['id']},{'id':'WSTG-v42-INPV-99'}]}
        report=inv.wstg_page_inventory(tree,checklist,{'references':{'one':ref}},lambda row:files[row['path']])
        self.assertEqual(report['page_count'],3)
        self.assertEqual(report['declared_unique_ids'],1)
        self.assertEqual(report['pages_without_declared_id'],1)
        self.assertEqual(report['publisher_duplicate_ids'][ref['id']],[prefix+'01-A.md',prefix+'02-B.md'])
        self.assertEqual(report['removed_page_paths'],[prefix+'02-B.md'])
        self.assertEqual(report['checklist_only_ids'],['WSTG-v42-INPV-99'])
        self.assertTrue(report['rows'][0]['procedure_heading_present'])
        self.assertTrue(all(row['execution_status']=='NOT_RUN' and row['automation_status']=='NOT_ASSESSED' for row in report['rows']))
        for bad in ({**tree,'truncated':True},{**tree,'sha':'0'*40},{**tree,'tree':tree['tree']*2}):
            with self.assertRaises(ValueError):inv.wstg_page_candidates(bad)
        with self.assertRaises(ValueError):inv.wstg_page_inventory(tree,checklist,{'references':{'one':{**ref,'id':'WSTG-v42-INPV-99'}}},lambda row:files[row['path']])
        row={'path':prefix+'01-A.md','blob_sha':inv.s.git_blob(a)}
        with self.assertRaises(ValueError):inv.wstg_page_metadata(row,a+b'changed')
        ambiguous=a+b'|WSTG-INPV-99|\n'
        with self.assertRaises(ValueError):inv.wstg_page_metadata({**row,'blob_sha':inv.s.git_blob(ambiguous)},ambiguous)

    def test_wstg_page_paths_include_publisher_subtests_and_root_readme(self):
        prefix=inv.WSTG_PAGE_PREFIX
        paths=[prefix+'README.md',prefix+'07-Input_Validation_Testing/05.1-Testing_for_Oracle.md']
        tree={'sha':inv.s.REVISIONS['WSTG'],'truncated':False,'tree':[
            {'path':path,'type':'blob','sha':'a'*40} for path in paths]}
        self.assertEqual({r['path'] for r in inv.wstg_page_candidates(tree)},set(paths))
        for bad in (prefix+'../outside.md',prefix+'section/../outside.md',
                    prefix+'section/a..b.md',prefix+'section/a%2fb.md',
                    prefix+'section/deeper/file.md'):
            with self.subTest(path=bad),self.assertRaises(ValueError):
                inv.wstg_page_candidates({**tree,'tree':[{'path':bad,'type':'blob','sha':'a'*40}]})

    def test_cwe_unknown_id_and_duplicate_fail(self):
        data={'references':{'CWE:89':{'standard':'CWE','id':'CWE-89'}}}
        row={'id':'CWE-89'}
        good={'rows':[row],'crosswalk_ids_outside_inventory':[]}
        self.assertEqual(inv.validate_reference_inventory('CWE',good,data)['validation_kind'],'IDENTIFIER_ONLY')
        for rows in ([],[row,row]):
            with self.assertRaises(ValueError):
                inv.validate_reference_inventory('CWE',{**good,'rows':rows},data)

    def test_mastg_pinned_method_metadata(self):
        raw=b'---\nid: MASTG-TEST-0251\nplatform: android\ntype: [dynamic, hooks, manual]\n---\nProcedure\n'
        ref={'id':'MASTG-TEST-0251','source_blob_sha':inv.s.git_blob(raw)}
        meta=inv.mastg_metadata(ref,raw)
        self.assertEqual(meta['publisher_type_tags'],['dynamic','hooks','manual'])
        self.assertEqual(meta['publisher_status'],'NOT_DECLARED')
        self.assertEqual(meta['execution_status'],'NOT_RUN')
        self.assertEqual(meta['automation_status'],'NOT_ASSESSED')
        self.assertTrue(meta['procedure_body_present'])
        for bad in (raw.replace(b'android',b'ios'),raw.replace(b'dynamic',b'static, dynamic'),
                    raw.replace(b'hooks, manual',b'hooks, hooks'),raw.replace(b'type:',b'id: other\ntype:')):
            with self.subTest(raw=bad),self.assertRaises(ValueError):
                inv.mastg_metadata({**ref,'source_blob_sha':inv.s.git_blob(bad)},bad)
        with self.assertRaises(ValueError):inv.mastg_metadata(ref,raw+b'changed')

    def test_mastg_mapped_metadata_does_not_imply_unmapped_review(self):
        raw=b'---\nid: MASTG-TEST-0251\nplatform: android\ntype: [dynamic, hooks, manual]\nstatus: placeholder\n---\n'
        ref={'standard':'MASTG','id':'MASTG-TEST-0251','source_path':'tests-beta/android/MASVS-PLATFORM/MASTG-TEST-0251.md','source_blob_sha':inv.s.git_blob(raw)}
        row={'id':ref['id'],'path':ref['source_path'],'blob_sha':ref['source_blob_sha'],'lifecycle':'NOT_INSPECTED'}
        other={'id':'MASTG-TEST-9999','lifecycle':'NOT_INSPECTED'}
        inventory={'rows':[row,other]}
        data={'references':{'MASTG:'+ref['id']:ref}}
        inv.annotate_mapped_mastg(inventory,data,lambda _:raw)
        self.assertEqual(row['publisher_metadata']['publisher_status'],'placeholder')
        self.assertFalse(row['publisher_metadata']['procedure_body_present'])
        self.assertEqual(other['lifecycle'],'NOT_INSPECTED')
        self.assertEqual(inventory['mapped_metadata_review']['inspected'],1)
        self.assertEqual(inventory['mapped_metadata_review']['not_inspected'],1)
        with self.assertRaises(ValueError):inv.annotate_mapped_mastg({'rows':[other]},data,lambda _:raw)

    def test_full_mobile_metadata_preserves_legacy_and_unknown_status(self):
        from unittest.mock import patch
        legacy=b'---\nplatform: android\nstatus: deprecated\n---\nBODY_CANARY\n'
        modern=b'---\nid: MASTG-TEST-0266\nplatform: ios\ntype: [static, code]\n---\n'
        unusual=b'---\nid: MASTG-TEST-0999\nplatform: [other]\ntype: [future]\n---\n'
        rows=[]
        raw_by_path={}
        for ident,platform,raw in [('0017','android',legacy),('0266','ios',modern),('0999','ios',unusual)]:
            path='tests/'+platform+'/MASVS-AUTH/MASTG-TEST-'+ident+'.md'
            rows.append({'id':'MASTG-TEST-'+ident,'path':path,'blob_sha':inv.s.git_blob(raw)})
            raw_by_path[path]=raw
        inventory={'rows':rows}
        with patch.dict(inv.MOBILE_EXPECTED_COUNTS,{'MASTG':3}):
            inv.annotate_full_mobile('MASTG',inventory,{'references':{}},lambda row:raw_by_path[row['path']])
            self.assertEqual(inventory['full_metadata_review']['inspected'],3)
            self.assertEqual(rows[0]['full_publisher_metadata']['identity_status'],'PATH_ONLY')
            self.assertEqual(rows[0]['full_publisher_metadata']['publisher_status'],'deprecated')
            self.assertEqual(rows[1]['full_publisher_metadata']['publisher_type_tags'],['static','code'])
            self.assertEqual(rows[2]['full_publisher_metadata']['platform_status'],'UNSUPPORTED_SYNTAX')
            self.assertEqual(rows[2]['full_publisher_metadata']['type_status'],'UNSUPPORTED_SYNTAX')
            self.assertNotIn('BODY_CANARY',str(inventory))
            self.assertTrue(all(r['full_publisher_metadata']['execution_status']=='NOT_RUN' for r in rows))
            with self.assertRaises(ValueError):
                inv.annotate_full_mobile('MASTG',{'rows':rows[:2]},{'references':{}},lambda row:legacy)
        with self.assertRaises(ValueError):
            inv.full_mobile_metadata('MASTG',rows[0],legacy+b'changed')
        bad=modern.replace(b'0266',b'0267')
        with self.assertRaises(ValueError):
            inv.full_mobile_metadata('MASTG',{**rows[1],'blob_sha':inv.s.git_blob(bad)},bad)

    def test_mastg_pinned_extended_metadata_vocabulary(self):
        for platform,tags in [('network','dynamic, network'),('android','dynamic, logs'),
                              ('ios','static, developer'),('android','static, config, code, manual'),
                              ('ios','static, package, manual')]:
            raw=('---\nid: MASTG-TEST-0236\nplatform: '+platform+'\ntype: ['+tags+']\n---\n').encode()
            row={'id':'MASTG-TEST-0236','blob_sha':inv.s.git_blob(raw)}
            meta=inv.full_mobile_metadata('MASTG',row,raw)
            self.assertEqual(meta['publisher_platforms'],[platform])
            self.assertEqual(meta['publisher_type_tags'],tags.split(', '))
            self.assertEqual(meta['platform_status'],'DECLARED')
            self.assertEqual(meta['type_status'],'DECLARED')
            self.assertEqual(meta['execution_status'],'NOT_RUN')
            self.assertEqual(meta['automation_status'],'NOT_ASSESSED')
            self.assertEqual(meta['project_applicability'],'NOT_ASSESSED')
        raw=b'---\nid: MASWE-0001\nplatform: network\ntype: [static, developer]\n---\n'
        meta=inv.full_mobile_metadata('MASWE',{'id':'MASWE-0001','blob_sha':inv.s.git_blob(raw)},raw)
        self.assertEqual(meta['platform_status'],'UNSUPPORTED_SYNTAX')
        self.assertEqual(meta['type_status'],'UNSUPPORTED_SYNTAX')

    def test_full_masvs_and_maswe_metadata_are_not_verification(self):
        raw=b'# MASVS-AUTH-2\n\n## Control\nPRIVATE_CANARY\n## Description\n'
        row={'id':'MASVS-AUTH-2','blob_sha':inv.s.git_blob(raw)}
        result=inv.full_mobile_metadata('MASVS',row,raw)
        self.assertTrue(result['control_heading_present'])
        self.assertEqual(result['execution_status'],'NOT_RUN')
        self.assertNotIn('PRIVATE_CANARY',str(result))
        with self.assertRaises(ValueError):
            inv.full_mobile_metadata('MASVS',{**row,'id':'MASVS-AUTH-1'},raw)
        weakness=b'---\nid: MASWE-0018\nplatform: [android, ios]\n---\n'
        result=inv.full_mobile_metadata('MASWE',{'id':'MASWE-0018','blob_sha':inv.s.git_blob(weakness)},weakness)
        self.assertEqual(result['publisher_platforms'],['android','ios'])
        self.assertEqual(result['publisher_status'],'NOT_DECLARED')
        self.assertEqual(result['project_applicability'],'NOT_ASSESSED')
        ambiguous=weakness.replace(b'platform:',b'id: MASWE-0018\nplatform:')
        with self.assertRaises(ValueError):
            inv.full_mobile_metadata('MASWE',{'id':'MASWE-0018','blob_sha':inv.s.git_blob(ambiguous)},ambiguous)

    def test_maswe_metadata_platform_status_and_integrity(self):
        raw=b'---\nid: MASWE-0032\nplatform: [android]\n---\nWeakness description\n'
        ref={'standard':'MASWE','id':'MASWE-0032','source_path':'weaknesses/MASVS-PLATFORM/MASWE-0032.md','source_blob_sha':inv.s.git_blob(raw)}
        meta=inv.maswe_metadata(ref,raw)
        self.assertEqual(meta['publisher_platforms'],['android'])
        self.assertEqual(meta['publisher_status'],'NOT_DECLARED')
        self.assertEqual(meta['project_applicability'],'NOT_ASSESSED')
        self.assertTrue(meta['body_present'])
        for bad in (raw.replace(b'[android]',b'[android, android]'),raw.replace(b'[android]',b'[other]'),
                    raw.replace(b'id: MASWE-0032',b'id: MASWE-0033'),raw.replace(b'platform:',b'id: MASWE-0032\nplatform:')):
            with self.subTest(raw=bad),self.assertRaises(ValueError):
                inv.maswe_metadata({**ref,'source_blob_sha':inv.s.git_blob(bad)},bad)
        with self.assertRaises(ValueError):inv.maswe_metadata(ref,raw+b'changed')
        row={'id':ref['id'],'path':ref['source_path'],'blob_sha':ref['source_blob_sha']}
        other={'id':'MASWE-9999'}
        inventory={'rows':[row,other]}
        data={'references':{'MASWE:'+ref['id']:ref}}
        inv.annotate_mapped_maswe(inventory,data,lambda _:raw)
        self.assertEqual(inventory['mapped_metadata_review']['inspected'],1)
        self.assertEqual(other['lifecycle'],'NOT_INSPECTED')
        self.assertNotIn('publisher_metadata',other)
        with self.assertRaises(ValueError):inv.annotate_mapped_maswe({'rows':[other]},data,lambda _:raw)

    def test_cwe_source_digest_pin_rejects_drift(self):
        import hashlib
        from unittest.mock import patch
        import verify_standards_sources as sources
        raw=b'<Weakness_Catalog Version="5.0"/>'
        self.assertEqual(sources.CWE_XML_SHA256,'47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d')
        with patch.object(sources,'CWE_XML_SHA256',hashlib.sha256(raw).hexdigest()):
            self.assertEqual(sources.require_cwe_xml_pin(raw),raw)
            for bad in (raw+b' ',b'',None):
                with self.subTest(raw=bad),self.assertRaises(ValueError):
                    sources.require_cwe_xml_pin(bad)

    def test_official_download_retries_only_transient_transport_failures(self):
        import contextlib
        import http.client
        import io
        import ssl
        import urllib.error
        from unittest.mock import patch
        import verify_standards_sources as source
        url='https://example.invalid/source'
        transient=[http.client.RemoteDisconnected('closed'),
                   urllib.error.URLError(TimeoutError('timeout')),
                   urllib.error.HTTPError(url,503,'unavailable',{},io.BytesIO())]
        for failure in transient:
            with self.subTest(kind=type(failure).__name__), \
                    patch.object(source.urllib.request,'urlopen',side_effect=[failure,io.BytesIO(b'valid')]) as request, \
                    patch.object(source.time,'sleep') as sleep,contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(source.fetch(url,10),b'valid')
                self.assertEqual(request.call_count,2)
                sleep.assert_called_once_with(1)
        for failure in (urllib.error.URLError(ssl.SSLCertVerificationError('invalid certificate')),
                        urllib.error.HTTPError(url,404,'not found',{},io.BytesIO())):
            with patch.object(source.urllib.request,'urlopen',side_effect=failure) as request, \
                    patch.object(source.time,'sleep') as sleep:
                with self.assertRaises(urllib.error.URLError):source.fetch(url,10)
                self.assertEqual(request.call_count,1)
                sleep.assert_not_called()
        with patch.object(source.urllib.request,'urlopen',side_effect=http.client.RemoteDisconnected('closed')) as request, \
                patch.object(source.time,'sleep') as sleep,contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(http.client.RemoteDisconnected):source.fetch(url,10)
            self.assertEqual(request.call_count,3)
            self.assertEqual([x.args[0] for x in sleep.call_args_list],[1,2])
        for raw in (b'',b'12345678901'):
            with patch.object(source.urllib.request,'urlopen',return_value=io.BytesIO(raw)) as request, \
                    patch.object(source.time,'sleep') as sleep:
                with self.assertRaises(ValueError):source.fetch(url,10)
                self.assertEqual(request.call_count,1)
                sleep.assert_not_called()

    def test_wstg_procedure_worklist_preserves_gaps_and_bounded_fixture(self):
        import copy
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        # Exercise the exact plan boundary with a synthetic complete 97-row checklist.
        names=list(inv.WSTG_REVIEW_SCOPE)
        ids=['WSTG-v42-'+suffix for suffix in names]
        refs={ident:{'standard':'WSTG','id':ident,'source_path':'publisher/'+ident+'.md',
                     'source_blob_sha':'a'*40} for ident in ids}
        rows=[{'id':ident,'mapping_status':'PARTIAL','control_ids':['API-01'],
               'publisher_identity_conflict':False} for ident in ids]
        rows.extend({'id':'WSTG-v42-FAKE-%02d'%i,'mapping_status':'UNMAPPED',
                     'control_ids':[],'publisher_identity_conflict':False} for i in range(97-len(ids)))
        pages=[{'id':ident,'path':ref['source_path'],'blob_sha':'a'*40,
                'publisher_removal_marker':False,'procedure_heading_present':True,
                'publisher_body':'PRIVATE_CANARY'} for ident,ref in refs.items()]
        data={'references':refs,'controls':[{'control_id':'API-01','mappings':[
            {'reference':'WSTG:'+ident,'relationship':'RELATED_TEST'} for ident in ids]}]}
        catalog={'controls':[{'id':'API-01','playbook':'test-playbook'}]}
        inventory={'rows':rows,'page_inventory':{'rows':pages}}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/'plugins/security-guardian/skills/security-guardian/references/playbooks/test-playbook.md'
            path.parent.mkdir(parents=True)
            path.write_text('PRIVATE_CANARY')
            for path,cases in inv.WSTG_FIXTURE_CASES.values():
                fixture=root/path
                fixture.parent.mkdir(parents=True,exist_ok=True)
                fixture.write_text('\n'.join("test('"+case+"',()=>{});" for case in cases))
            result=inv.wstg_procedure_worklist(inventory,data,catalog,root)
            self.assertEqual(result['review_mode_counts'],{
                'MANUAL_REVIEW_REQUIRED':21,'MANUAL_WITH_BOUNDED_AUTOMATED_FIXTURE':2,
                'UNSUPPORTED_UNMAPPED':74})
            self.assertEqual(result['relationship_count'],23)
            self.assertNotIn('PRIVATE_CANARY',str(result))
            self.assertTrue(all(row['execution_status']=='NOT_RUN' for row in result['rows']))
            for key,value in [('publisher_removal_marker',True),('blob_sha','b'*40),
                              ('procedure_heading_present',False)]:
                bad=copy.deepcopy(inventory)
                bad['page_inventory']['rows'][0][key]=value
                with self.subTest(key=key),self.assertRaises(ValueError):
                    inv.wstg_procedure_worklist(bad,data,catalog,root)
            bad=copy.deepcopy(inventory)
            bad['rows'].pop()
            with self.assertRaises(ValueError):inv.wstg_procedure_worklist(bad,data,catalog,root)
            bad=copy.deepcopy(data)
            bad['references'].pop(ids[0])
            with self.assertRaises(ValueError):inv.wstg_procedure_worklist(inventory,bad,catalog,root)
            bad=copy.deepcopy(inventory)
            bad['rows'][0]['control_ids']=['OTHER']
            with self.assertRaises(ValueError):inv.wstg_procedure_worklist(bad,data,catalog,root)
            fixture=root/next(iter(inv.WSTG_FIXTURE_CASES.values()))[0]
            fixture.write_text('no referenced test')
            with self.assertRaises(ValueError):inv.wstg_procedure_worklist(inventory,data,catalog,root)

    def test_mobile_publisher_link_chains_are_context_not_mappings(self):
        from unittest.mock import patch
        def meta(name,ident,raw):
            return inv.full_mobile_metadata(name,{'id':ident,'blob_sha':inv.s.git_blob(raw)},raw)
        test=meta('MASTG','MASTG-TEST-0203',b'---\nid: MASTG-TEST-0203\nplatform: android\ntype: [dynamic, hooks]\nweakness: MASWE-0001\n---\nPRIVATE_CANARY')
        weak=meta('MASWE','MASWE-0001',b'---\nid: MASWE-0001\nplatform: [android, ios]\nmappings:\n  masvs-v2: [MASVS-STORAGE-1, MASVS-STORAGE-2]\n  maswe-beta: [MASWE-0001]\n---\n')
        rows=[{'id':'MASTG-TEST-0203','mapping_status':'PARTIAL','control_ids':['MOB-01'],'full_publisher_metadata':test},
              {'id':'MASTG-TEST-0001','mapping_status':'UNMAPPED','control_ids':[],
               'full_publisher_metadata':{**test,'publisher_status':'deprecated','publisher_weakness_ids':[]}}]
        with patch.dict(inv.MOBILE_EXPECTED_COUNTS,{'MASTG':2,'MASWE':1,'MASVS':1}):
            result=inv.mastg_procedure_worklist({'rows':rows},{'rows':[{'id':'MASWE-0001','full_publisher_metadata':weak}]},
                                              {'rows':[{'id':'MASVS-STORAGE-1'}]})
            self.assertEqual(result['rows'][0]['publisher_link_chains'][0]['masvs'][1]['identity_status'],'OUTSIDE_PINNED_INVENTORY')
            self.assertEqual(result['rows'][0]['publisher_link_chains'][0]['weakness_status'],'EXPLICIT_BETA_BRIDGE')
            collision={**weak,'publisher_beta_ids':[],'beta_link_status':'NOT_DECLARED'}
            unresolved=inv.mastg_procedure_worklist({'rows':rows},{'rows':[{'id':'MASWE-0001','full_publisher_metadata':collision}]},{'rows':[{'id':'MASVS-STORAGE-1'}]})
            chain=unresolved['rows'][0]['publisher_link_chains'][0]
            self.assertEqual(chain['weakness_status'],'UNRESOLVED_BETA_BRIDGE')
            self.assertEqual(chain['masvs'],[])
            with patch.dict(inv.MOBILE_EXPECTED_COUNTS,{'MASWE':2}):
                stable=[{'id':'MASWE-0001','full_publisher_metadata':collision},{'id':'MASWE-0005','full_publisher_metadata':weak}]
                resolved=inv.mastg_procedure_worklist({'rows':rows},{'rows':stable},{'rows':[{'id':'MASVS-STORAGE-1'}]})
                self.assertEqual(resolved['rows'][0]['publisher_link_chains'][0]['stable_weakness_candidates'],['MASWE-0005'])
                stable[0]['full_publisher_metadata']=weak
                ambiguous=inv.mastg_procedure_worklist({'rows':rows},{'rows':stable},{'rows':[{'id':'MASVS-STORAGE-1'}]})
                chain=ambiguous['rows'][0]['publisher_link_chains'][0]
                self.assertEqual(chain['weakness_status'],'AMBIGUOUS_BETA_BRIDGE')
                self.assertEqual(chain['masvs'],[])
            self.assertEqual(result['rows'][0]['control_ids'],['MOB-01'])
            self.assertEqual(result['rows'][0]['automation_status'],'NOT_ASSESSED')
            self.assertEqual(result['rows'][1]['review_disposition'],'NON_CURRENT_OR_PLACEHOLDER')
            self.assertNotIn('PRIVATE_CANARY',str(result))
            self.assertEqual(result['runtime'],'NOT_RUN')
            with self.assertRaises(ValueError):inv.mastg_procedure_worklist({'rows':rows[:1]},{'rows':[]},{'rows':[]})
        unknown=meta('MASTG','MASTG-TEST-0203',b'---\nid: MASTG-TEST-0203\nweakness: other\n---\n')
        self.assertEqual(unknown['weakness_link_status'],'UNSUPPORTED_SYNTAX')
        self.assertEqual(unknown['publisher_weakness_ids'],[])
        with self.assertRaises(ValueError):
            meta('MASWE','MASWE-0001',b'---\nid: MASWE-0001\nmappings:\n  masvs-v2: [MASVS-STORAGE-1, MASVS-STORAGE-1]\n---\n')

    def test_masvs_platform_worklist_binds_gap_tools_without_device_claim(self):
        import copy
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        mapped='MASVS-STORAGE-1'
        gaps=list(inv.MASVS_GAP_TOOLS)
        rows=[{'id':mapped,'mapping_status':'PARTIAL','control_ids':['MOB-01'],
               'path':'controls/'+mapped+'.md','blob_sha':'a'*40}]
        rows.extend({'id':i,'mapping_status':'UNMAPPED','control_ids':[],'blob_sha':'b'*40} for i in gaps)
        inventory={'rows':rows,'gap_review':{'gaps':[
            {'id':i,'source_blob_sha':'b'*40,'disposition':'EXTENSION_REQUIRED',
             'acceptance_plan':'Authorized review'} for i in gaps]}}
        data={'references':{'MASVS:'+mapped:{'id':mapped,'standard':'MASVS',
                 'source_path':rows[0]['path'],'source_blob_sha':'a'*40}},
              'controls':[{'control_id':'MOB-01','mappings':[{'reference':'MASVS:'+mapped,
                 'relationship':'PARTIAL_REQUIREMENT','applicability':'MOBILE_WHERE_RELEVANT',
                 'rationale':'Storage aspect'}]}]}
        catalog={'controls':[{'id':'MOB-01','playbook':'storage'}]}
        chain={'weakness_status':'EXPLICIT_BETA_BRIDGE','masvs':[{'id':mapped,'identity_status':'PINNED_ID_PRESENT'}]}
        tests=[{'id':'MASTG-TEST-0001','publisher_status':'NOT_DECLARED','platforms':['android'],
                'publisher_link_chains':[chain]},
               {'id':'MASTG-TEST-0002','publisher_status':'deprecated','platforms':['ios'],
                'publisher_link_chains':[chain]}]
        mastg={'procedure_worklist':{'rows':tests}}
        with tempfile.TemporaryDirectory() as tmp,patch.dict(inv.MOBILE_EXPECTED_COUNTS,{'MASVS':8,'MASTG':2}):
            root=Path(tmp)/'plugins/security-guardian/skills/security-guardian'
            for file in ['references/playbooks/storage.md',*['scripts/'+v for v in inv.MASVS_GAP_TOOLS.values()]]:
                path=root/file
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text('PRIVATE_CANARY')
            contract=root/'tests/test_mobile_cli_contract.py'
            contract.parent.mkdir()
            contract.write_text('\n'.join(gaps))
            result=inv.masvs_platform_worklist(inventory,mastg,data,catalog,Path(tmp))
            self.assertEqual(result['gap_tools_bound'],7)
            self.assertEqual(result['relationship_count'],1)
            row=next(r for r in result['rows'] if r['id']==mapped)
            self.assertEqual(row['platform_review'][0]['publisher_context_test_ids'],['MASTG-TEST-0001'])
            self.assertEqual(row['platform_review'][1]['publisher_context_test_ids'],[])
            self.assertTrue(all(p['device_execution']=='NOT_RUN' for r in result['rows'] for p in r['platform_review']))
            self.assertEqual(result['runtime'],'NOT_RUN')
            self.assertNotIn('PRIVATE_CANARY',str(result))
            bad=copy.deepcopy(inventory)
            bad['rows'][0]['control_ids']=[]
            with self.assertRaises(ValueError):inv.masvs_platform_worklist(bad,mastg,data,catalog,Path(tmp))
            bad=copy.deepcopy(inventory)
            bad['gap_review']['gaps'].pop()
            with self.assertRaises(ValueError):inv.masvs_platform_worklist(bad,mastg,data,catalog,Path(tmp))
            contract.unlink()
            with self.assertRaises(FileNotFoundError):inv.masvs_platform_worklist(inventory,mastg,data,catalog,Path(tmp))
