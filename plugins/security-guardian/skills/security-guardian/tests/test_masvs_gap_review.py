import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import security_masvs as m
import security_standards as s

SAMPLE_GAP={
    'id':'MASVS-AUTH-2',
    'source_blob_sha':'1a7d6a671cafaf9185c1eeecc6f4e680555eaebc',
    'related_controls':['IAM-08','MOB-09'],
    'disposition':'NEW_CONTROL_REQUIRED',
    'rationale':'Synthetic gap fixture for fail-closed drift validation.',
    'acceptance_plan':'Verify local authentication lifecycle on an owned test device.'
}

class MASVSGapTests(unittest.TestCase):
    def setUp(self):
        self.data=s.load()
        self.review=m.load()
        self.inventory={'edition':s.VERSIONS['MASVS'],'revision':s.REVISIONS['MASVS'],'rows':[]}
        self.synthetic_review={**copy.deepcopy(self.review),'gaps':[copy.deepcopy(SAMPLE_GAP)]}
        self.synthetic_inventory={'edition':s.VERSIONS['MASVS'],'revision':s.REVISIONS['MASVS'],
            'rows':[{'id':SAMPLE_GAP['id'],'blob_sha':SAMPLE_GAP['source_blob_sha'],'mapping_status':'UNMAPPED',
                     'applicability':'NOT_ASSESSED','verification':'NOT_VERIFIED'}]}
    def test_all_masvs_controls_mapped_zero_gaps_and_no_verification_claim(self):
        result=m.enrich(self.inventory,self.data,self.review)
        self.assertEqual(result['gap_review']['reviewed_unmapped'],0)
        self.assertEqual(result['gap_review']['new_control_required'],0)
        self.assertEqual(result['gap_review']['extension_required'],0)
        self.assertEqual(result['rows'],self.inventory['rows'])
        self.assertEqual(result['gap_review']['independent_review'],'NOT_RUN')
        self.assertEqual(result['gap_review']['project_verification'],'NOT_RUN')
    def test_missing_duplicate_and_drift_fail_closed(self):
        for change in ('missing','duplicate','blob','edition','control','status'):
            r=copy.deepcopy(self.synthetic_review)
            if change=='missing':r['gaps'].pop()
            if change=='duplicate':r['gaps'].append(r['gaps'][0])
            if change=='blob':r['gaps'][0]['source_blob_sha']='0'*40
            if change=='edition':r['crosswalk_version']=1
            if change=='control':r['gaps'][0]['related_controls']=['UNKNOWN']
            if change=='status':r['review_status']='INDEPENDENTLY_APPROVED'
            with self.subTest(change=change),self.assertRaises(ValueError):m.enrich(self.synthetic_inventory,self.data,r)
    def test_crosswalk_revision_binding_rejects_previous_and_future_review(self):
        self.assertEqual(self.review['crosswalk_version'],self.data['crosswalk_version'])
        for delta in (-1,1):
            stale=copy.deepcopy(self.review)
            stale['crosswalk_version']=self.data['crosswalk_version']+delta
            with self.subTest(delta=delta),self.assertRaisesRegex(ValueError,'Stale or invalid MASVS gap review'):
                m.enrich(self.inventory,self.data,stale)
    def test_new_mapping_invalidates_gap(self):
        inv=copy.deepcopy(self.synthetic_inventory)
        inv['rows'][0]['mapping_status']='PARTIAL'
        with self.assertRaises(ValueError):m.enrich(inv,self.data,self.synthetic_review)

if __name__=='__main__':unittest.main()
