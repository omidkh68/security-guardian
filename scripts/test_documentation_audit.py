"""Regression tests for bounded human documentation inventory."""
import tempfile
from pathlib import Path
import unittest
import audit_documentation as audit


class DocumentationAuditTests(unittest.TestCase):
    def test_local_link_targets_and_fences(self):
        text = "\n".join(["[good](guide-FA.md#intro)", "[bad](missing.md)",
                          "[outside](../../outside.md)", "[remote](https://example.invalid)",
                          "```bash", "[example](fake.md)", "```",
                          "```mermaid", "flowchart LR", "A --> B", "```"])
        r = audit.inspect("docs/guide.md", text, {"docs/guide-FA.md"})
        self.assertEqual(r["local_links_checked"], 3)
        self.assertEqual(r["mermaid_blocks"], 1)
        self.assertEqual([p["kind"] for p in r["problems"]],
                         ["MISSING_LOCAL_TARGET", "OUTSIDE_REPOSITORY"])

    def test_heading_anchor_report(self):
        headings="# Intro\n## Intro\n## راهنما فارسی\n\x60\x60\x60md\n# Hidden\n\x60\x60\x60"
        known=audit.heading_anchors(headings)
        self.assertEqual(known,{"intro","intro-1","راهنما-فارسی"})
        text="\n".join(["[same](#start)","[duplicate](guide-FA.md#intro-1)",
                        "[Persian](guide-FA.md#راهنما-فارسی)","[bad](guide-FA.md#hidden)",
                        "[external](https://example.invalid/#unknown)","[outside coverage](other.md#part)"])
        tracked={"docs/guide.md","docs/guide-FA.md","docs/other.md"}
        r=audit.inspect("docs/guide.md",text,tracked,{"docs/guide.md":{"start"},"docs/guide-FA.md":known})
        self.assertEqual(r["markdown_anchors_checked"],4)
        self.assertEqual(r["markdown_anchors_unassessed"],1)
        self.assertEqual(r['anchor_unassessed_details'],[{'line':6,'target':'other.md#part','reason':'TARGET_OUTSIDE_HEADING_MODEL'}])
        self.assertEqual([x["kind"] for x in r["anchor_review_candidates"]],["POSSIBLE_MISSING_HEADING_ANCHOR"])
        self.assertEqual(r["problems"],[])
        self.assertIsNone(audit.heading_anchors('<a id="custom"></a>\n# Intro'))

    def test_emoji_variation_selector_not_in_heading_anchor(self):
        text='## 🗂️ Versioned findings & audit history\n## راهنمایِ فارسی'
        known=audit.heading_anchors(text)
        self.assertIn('-versioned-findings--audit-history',known)
        self.assertIn('راهنمایِ-فارسی',known)
        r=audit.inspect('README.md','[Tracking](#-versioned-findings--audit-history)',
                        {'README.md'},{'README.md':known})
        self.assertEqual(r['anchor_review_candidates'],[])
        self.assertEqual(r['markdown_anchors_checked'],1)

    def test_literal_anchors_match_without_assuming_other_html(self):
        text='\n'.join(['<a id="intro"></a>',"<a id='guide'></a>",
                         '<a id="duplicate"></a>','<a id="duplicate"></a>',
                         '```html','<a id="fenced"></a>','```',
                         '<!--','<a id="commented"></a>','-->',
                         '<div id="complex"></div>'])
        literal=audit.literal_anchors(text)
        self.assertEqual(literal,{'intro','guide'})
        self.assertIsNone(audit.heading_anchors(text))
        links='[one](#intro) [two](#guide) [duplicate](#duplicate) [unknown](#complex)'
        r=audit.inspect('README-FA.md',links,{'README-FA.md'},
                        {'README-FA.md':None},{'README-FA.md':literal})
        self.assertEqual(r['markdown_anchors_checked'],2)
        self.assertEqual(r['literal_anchors_matched'],2)
        self.assertEqual(r['markdown_anchors_unassessed'],2)
        self.assertEqual(r['anchor_review_candidates'],[])
        self.assertEqual(r['problems'],[])

    def test_command_fence_pair_review_counts_only(self):
        left='\n'.join(['```bash','echo sample','```','```powershell','Write-Output sample','```',
                        '```text','not a command','```'])
        right='\n'.join(['```sh','echo sample','```','```pwsh','Write-Output translated','```'])
        texts={'docs/example.md':left,'docs/example-FA.md':right}
        review=audit.command_pair_review(texts,{'docs/example.md'})
        self.assertEqual(review,[{'english_document':'docs/example.md','persian_document':'docs/example-FA.md',
                                  'english_blocks':2,'persian_blocks':2,'literal_match':False,'review_positions':[2]}])
        self.assertNotIn('sample',str(review))
        self.assertNotIn('translated',str(review))
        texts['docs/example-FA.md']=left
        self.assertTrue(audit.command_pair_review(texts,{'docs/example.md'})[0]['literal_match'])
        texts['docs/example-FA.md']='```bash\necho sample\n```'
        self.assertEqual(audit.command_pair_review(texts,{'docs/example.md'})[0]['review_positions'],[2])
        self.assertEqual(audit.command_fences('```bash\nnever closed'),[])

    def test_reference_review_is_bounded_and_no_external_requests(self):
        text='\n'.join(['[guide][local] [local][] [remote][external] [bad][missing]',
                         '[direct](https://example.invalid)',
                         '[local]: guide-FA.md','[external]: https://example.invalid/docs',
                         '[broken]: absent.md','[outside]: ../../outside.md',
                         '[local]: duplicate.md','```md','[example]: ignored.md','```',
                         '<!--','[comment]: ignored.md','-->'])
        r=audit.reference_review('docs/guide.md',text,{'docs/guide-FA.md'})
        self.assertEqual(r['reference_definitions'],4)
        self.assertEqual(r['simple_reference_uses'],4)
        self.assertEqual(r['local_reference_targets_checked'],3)
        self.assertEqual(r['external_http_inline_occurrences'],1)
        self.assertEqual(r['external_http_reference_definitions'],1)
        self.assertEqual({x['kind'] for x in r['reference_review_candidates']},
                         {'DUPLICATE_REFERENCE_DEFINITION','UNRESOLVED_SIMPLE_REFERENCE',
                          'POSSIBLE_MISSING_REFERENCE_TARGET','REFERENCE_OUTSIDE_REPOSITORY'})
        self.assertNotIn('example.invalid',str(r))

    def test_anchor_candidates_report_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"README.md").write_text("# Intro\n[missing](#absent)",encoding="utf-8")
            (root/"README-FA.md").write_text("# راهنما",encoding="utf-8")
            r=audit.audit(root,{"README.md","README-FA.md"})
            self.assertEqual(r["markdown_anchors_checked"],1)
            self.assertEqual(len(r["anchor_review_candidates"]),1)
            self.assertTrue(audit.structural_ok(r))

    def test_empty_or_unclosed_mermaid(self):
        r = audit.inspect("README.md", "```mermaid\n```\n~~~mermaid\nA --> B", set())
        self.assertEqual(r["mermaid_blocks"], 2)
        self.assertEqual([p["kind"] for p in r["problems"]],
                         ["EMPTY_MERMAID", "UNCLOSED_FENCE"])

    def test_inventory_only_human_docs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for p in ("README.md", "README-FA.md", "AGENTS.md", "docs/guide.md"):
                path = root / p
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("# Example", encoding="utf-8")
            r = audit.audit(root, {"README.md", "README-FA.md", "AGENTS.md", "docs/guide.md"})
            self.assertEqual(r["documents"], 3)
            self.assertEqual(r["pairs"], 1)
            self.assertEqual(r["missing_persian"], ["docs/guide.md"])

    def test_structural_gate_rejects_each_defect_and_empty_inventory(self):
        baseline = dict(documents=2, pairs=1, missing_persian=[],
                        orphan_persian=[], problems=[])
        self.assertTrue(audit.structural_ok(baseline))
        for field, value in [('documents', 0), ('pairs', 0),
                             ('missing_persian', ['docs/a.md']),
                             ('orphan_persian', ['docs/b-FA.md']),
                             ('problems', [{'kind': 'UNCLOSED_FENCE'}])]:
            with self.subTest(field=field):
                self.assertFalse(audit.structural_ok({**baseline, field: value}))


if __name__ == "__main__":
    unittest.main()
