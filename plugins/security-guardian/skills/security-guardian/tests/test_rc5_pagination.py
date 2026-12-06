"""Actual rendered PDF pagination regressions with synthetic projections only."""
import copy
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import security_report as r
from test_professional_reporting import fixture

@unittest.skipUnless(importlib.util.find_spec('reportlab') and shutil.which('pdftotext'),
                     'Optional ReportLab and Poppler text extractor required')
class PaginationTests(unittest.TestCase):
    def projection(self,view,n=2):
        run,ledger,scan=fixture(n)
        for i,f in enumerate(ledger['findings'].values()):
            f['status']=('BLOCKED','FALSE_POSITIVE')[i%2]
        return r.build_export(run,ledger,scan,view=view)
    def render(self,data):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        dest=Path(tmp.name)/'report.pdf';r.render_pdf(data,dest)
        cp=subprocess.run(['pdftotext','-bbox',str(dest),'-'],capture_output=True,text=True,timeout=20)
        self.assertEqual(cp.returncode,0,cp.stderr)
        xml=ET.fromstring(cp.stdout);ns={'h':'http://www.w3.org/1999/xhtml'}
        pages=xml.findall('.//h:page',ns)
        words=[[w for w in page.findall('.//h:word',ns)] for page in pages]
        for page,row in zip(pages,words):
            self.assertTrue(row)
            for word in row:
                self.assertGreaterEqual(float(word.attrib['xMin']),45)
                self.assertLessEqual(float(word.attrib['xMax']),float(page.attrib['width'])-40)
                self.assertGreaterEqual(float(word.attrib['yMin']),0)
                self.assertLessEqual(float(word.attrib['yMax']),float(page.attrib['height'])-15)
        return [' '.join(w.text or '' for w in row) for row in words]
    def test_short_evidence_keeps_chart_counts_and_caveat_together(self):
        for view in ('management','technical'):
            with self.subTest(view=view):
                pages=self.render(self.projection(view))
                i=next(i for i,p in enumerate(pages) if 'Evidence at a glance' in p)
                for text in ('Test results:', 'Test evidence quality:', 'Test records:',
                             'A manual PASS is reported evidence.'):
                    self.assertIn(text,pages[i])
                self.assertIn('Test record outcomes' if view=='technical' else 'Partial relationships',pages[i])
    def test_key_value_rows_use_remaining_space_and_preserve_long_rows(self):
        for view in ('management','technical'):
            with self.subTest(view=view):
                data=self.projection(view)
                # Too big to keep as a whole; first rows must follow the preceding section.
                data['coverage']={f'row_{i}':f'ROWMARKER{i:03} '+('bounded synthetic value '*8) for i in range(50)}
                pages=self.render(data)
                scope=next(i for i,p in enumerate(pages) if 'Audit context' in p)
                self.assertIn('ROWMARKER000',pages[scope])
                alltext=' '.join(pages)
                for i in range(50):self.assertEqual(alltext.count(f'ROWMARKER{i:03}'),1)
                self.assertGreater(len(pages),5)
                # One very long value remains splittable, without clipping or loss.
                data['coverage']={'long_row':' '.join(f'LONGWORD{i:04}' for i in range(1200))}
                alltext=' '.join(self.render(data))
                for i in range(1200):self.assertEqual(alltext.count(f'LONGWORD{i:04}'),1)
    def test_findings_section_heading_stays_with_first_card(self):
        for view in ('management','technical'):
            for rows in range(1,13):
                with self.subTest(view=view,rows=rows):
                    data=self.projection(view)
                    data['delta']={f'change_{i}':i for i in range(rows)}
                    pages=self.render(data)
                    page=next(p for p in pages[1:] if 'Findings and residual risk' in p)
                    self.assertIn(data['findings'][0]['id'],page)

    def test_long_findings_and_disclosures_remain_complete(self):
        for view in ('management','technical'):
            with self.subTest(view=view):
                data=self.projection(view,25);pages=self.render(data)
                text=' '.join(pages)
                for f in data['findings']:self.assertIn(f['id'],text)
                for statement in data['limitations']:
                    self.assertIn(' '.join(statement.split()),text)
                self.assertIn('NOT_ASSESSED',text);self.assertIn('NOT_VERIFIED',text)
                self.assertGreater(len(pages),10)

if __name__=='__main__':unittest.main()
