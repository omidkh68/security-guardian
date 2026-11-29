"""Offline source verifier boundary tests; publisher code never executes."""
import io
import unittest
from unittest.mock import patch
import zipfile
import verify_standards_sources as v

class StandardsSourceTests(unittest.TestCase):
    def test_exact_cwe_edition_and_ids(self):
        data={'references':{'CWE:CWE-89':{'standard':'CWE','id':'CWE-89'}}}
        good=b'<Weakness_Catalog Version="5.0"><Weakness ID="89"/></Weakness_Catalog>'
        self.assertEqual(v.verify_cwe(data,good),1)
        for bad in (good.replace(b'5.0',b'4.20'),good.replace(b'89',b'90'),b'<!DOCTYPE x>'+good):
            with self.assertRaises(ValueError):v.verify_cwe(data,bad)
        def archive(name,raw):
            output=io.BytesIO()
            with zipfile.ZipFile(output,'w') as f:f.writestr(name,raw)
            return output.getvalue()
        self.assertEqual(v.cwe_xml_from_zip(archive('cwec_v5.0.xml',good)),good)
        with self.assertRaises(ValueError):v.cwe_xml_from_zip(archive('cwec_v4.20.xml',good))

    def test_asvs_cumulative_evidence_preserves_gaps_and_rejects_drift(self):
        report={'edition':'5.0.0','source_revision':'publisher','source_blob_sha':'blob',
                'crosswalk_version':4,'requirements':[
                    {'requirement_id':str(n)+'.1.1','level':n,'chapter':'V'+str(n),
                     'mapping_status':'PARTIAL' if n==2 else 'UNMAPPED',
                     'controls':[{'control_id':'API-07'}] if n==2 else []} for n in (1,2,3)]}
        with patch.object(v.asvs,'EXPECTED_REQUIREMENTS',3):
            result=v.asvs_review_evidence(report,'a'*40)
            self.assertEqual([p['selected_requirements'] for p in result['plans']],[1,2,3])
            self.assertEqual(result['plans'][2]['unmapped'],2)
            self.assertEqual(result['runtime'],'NOT_RUN')
            self.assertEqual(result['assurance_level'],'NOT_ASSESSED')
            with self.assertRaises(ValueError):v.asvs_review_evidence(report,'wrong')
            original=v.asvs.review_plan
            for field,value in [('assurance_level','LEVEL_3'),('unmapped',0),('higher_level_not_selected',[])]:
                def altered(report,level):
                    plan=original(report,level)
                    if level==1:plan[field]=value
                    return plan
                with patch.object(v.asvs,'review_plan',side_effect=altered),self.assertRaises(ValueError):
                    v.asvs_review_evidence(report,'a'*40)
            with self.assertRaises(ValueError):
                v.asvs_review_evidence({**report,'requirements':[report['requirements'][0]]*3},'a'*40)

if __name__=='__main__':unittest.main()
