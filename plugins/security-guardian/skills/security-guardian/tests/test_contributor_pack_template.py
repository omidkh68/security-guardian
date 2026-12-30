"""Contributor review pack template and zero-core-edit extension tests (#33)."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / 'scripts'
REFS_DIR = Path(__file__).resolve().parents[1] / 'references'
sys.path.insert(0, str(SCRIPTS_DIR))

import security_packs as packs

spec = importlib.util.spec_from_file_location('contributor_pack_scan', SCRIPTS_DIR / 'security_scan.py')
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


class ContributorPackTemplateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'project'
        self.pack_dir = Path(self.tmp.name) / 'packs'
        self.root.mkdir()
        self.pack_dir.mkdir()
        catalog = json.loads((REFS_DIR / 'controls.json').read_text(encoding='utf-8'))['controls']
        self.control_ids = {c['id'] for c in catalog}

    def write(self, rel, data):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data, encoding='utf-8')

    def write_pack(self, filename, payload):
        p = self.pack_dir / filename
        p.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
        return p

    def sample_astro_pack(self):
        return {
            'schema_version': 1,
            'pack_id': 'astro-demo',
            'pack_version': 1,
            'display_name': 'Astro Demo Pack',
            'roles': ['frontend'],
            'frameworks': [],
            'package_dependencies': ['astro'],
            'file_suffixes': ['.astro', '.ts'],
            'rules': [
                {
                    'rule_id': 'ASTRO.DOM.SET_HTML',
                    'legacy_control_id': 'ANG-06',
                    'label': 'Astro set:html directive requires sanitization review',
                    'pattern': r'\bset:html\s*=',
                    'confidence': 'medium',
                    'severity': 'high',
                    'file_suffixes': ['.astro'],
                }
            ],
            'limitations': [
                'Text indicators only; no Astro compiler AST or taint proof.',
                'Absence of a match does not certify that the component is secure.',
            ],
        }

    def test_bundled_template_is_valid_and_not_auto_loaded(self):
        template_path = REFS_DIR / 'packs' / '_template.pack.json'
        self.assertTrue(template_path.is_file())
        raw = json.loads(template_path.read_text(encoding='utf-8'))
        validated = packs.validate_pack(raw, self.control_ids, allow_template_id=True)
        self.assertEqual(validated['pack_id'], 'example-pack-template')
        self.assertEqual(packs.load_packs(self.control_ids), ())

    def test_add_new_pack_without_touching_core(self):
        self.write_pack('astro-demo.pack.json', self.sample_astro_pack())
        self.write('web/package.json', json.dumps({'dependencies': {'astro': '5.0.0', 'react': '19.0.0'}}))
        self.write('web/src/Page.astro', '<div set:html={PRIVATE_ASTRO_CANARY} />\n<div>{safeText}</div>\n')
        self.write('web/tests/Page.astro', '<div set:html={testOnly} />\n')
        self.write('api/package.json', json.dumps({'dependencies': {'express': '5.0.0'}}))
        self.write('api/src/index.ts', 'const note = "set:html=ignored";\n')

        res = scan.process(self.root, 'frontend', pack_dirs=[self.pack_dir])
        hits = [s for s in res['signals'] if s.get('pack_id') == 'astro-demo']
        self.assertEqual([(h['path'], h['line'], h['rule_id'], h['control_id'], h['status']) for h in hits], [
            ('web/src/Page.astro', 1, 'ASTRO.DOM.SET_HTML', 'ANG-06', 'HEURISTIC_REVIEW_ONLY'),
        ])
        self.assertEqual(hits[0]['pack_version'], 1)
        self.assertEqual(hits[0]['control_mapping'], 'LEGACY_COMPATIBILITY')
        self.assertNotIn('PRIVATE_ASTRO_CANARY', json.dumps(res))
        self.assertEqual(res['summary']['custom_packs']['astro-demo']['selected_roots'], ['web'])
        self.assertEqual(res['summary']['custom_packs']['astro-demo']['inspected_eligible_files'], 1)
        self.assertEqual(res['summary']['custom_packs']['astro-demo']['rules'][0]['matches'], 1)

        # Scope isolation: backend profile must not execute frontend custom pack
        backend = scan.process(self.root, 'backend', pack_dirs=[self.pack_dir])
        self.assertFalse(any(s.get('pack_id') == 'astro-demo' for s in backend['signals']))
        self.assertEqual(backend['summary']['custom_packs']['astro-demo']['status'], 'NOT_SELECTED')

        # Legacy unscoped mode must not run custom packs
        legacy = scan.process(self.root, pack_dirs=[self.pack_dir])
        self.assertNotIn('custom_packs', legacy['summary'])
        self.assertFalse(any(s.get('pack_id') == 'astro-demo' for s in legacy['signals']))

    def test_safe_negative_fixture_never_certifies(self):
        self.write_pack('astro-demo.pack.json', self.sample_astro_pack())
        self.write('package.json', json.dumps({'dependencies': {'astro': '5.0.0', 'react': '19.0.0'}}))
        self.write('src/Safe.astro', '<main>{title}</main>\n')
        res = scan.process(self.root, 'frontend', pack_dirs=[self.pack_dir])
        self.assertFalse(any(s.get('pack_id') == 'astro-demo' for s in res['signals']))
        self.assertFalse(any(c['verification'] == 'VERIFIED_PASS' for c in res['controls']))

    def test_invalid_packs_fail_closed(self):
        base = self.sample_astro_pack()
        mutations = [
            ('bad_schema', lambda d: d.__setitem__('schema_version', 2)),
            ('builtin_collision', lambda d: d.__setitem__('pack_id', 'svelte-kit')),
            ('template_id_active', lambda d: d.__setitem__('pack_id', 'example-pack-template')),
            ('unknown_control', lambda d: d['rules'][0].__setitem__('legacy_control_id', 'NOPE-99')),
            ('invalid_regex', lambda d: d['rules'][0].__setitem__('pattern', '[unclosed')),
            ('bad_role', lambda d: d.__setitem__('roles', ['kernel'])),
            ('empty_limitations', lambda d: d.__setitem__('limitations', [])),
            ('bad_rule_suffix', lambda d: d['rules'][0].__setitem__('file_suffixes', ['.py'])),
            ('no_selectors', lambda d: (d.__setitem__('frameworks', []), d.__setitem__('package_dependencies', []))),
        ]
        for name, mutate in mutations:
            candidate = copy.deepcopy(base)
            mutate(candidate)
            with self.subTest(case=name), self.assertRaises(ValueError):
                packs.validate_pack(candidate, self.control_ids, allow_template_id=False)


if __name__ == '__main__':
    unittest.main()
