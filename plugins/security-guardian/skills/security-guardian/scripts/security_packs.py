"""Declarative, fail-closed loader for contributor review packs without core edits."""
import json
from pathlib import Path
import re

BUILTIN_PACK_IDS = frozenset({
    'web-core', 'backend-core', 'react-next', 'vue-nuxt', 'svelte-kit',
    'express-fastify', 'python-sql-flow', 'js-dom-flow', 'js-sql-flow',
    'js-ssr-flow', 'js-authz-flow',
})
VALID_ROLES = frozenset({'frontend', 'backend', 'mobile'})
VALID_CONFIDENCE = frozenset({'low', 'medium', 'high'})
VALID_SEVERITY = frozenset({'low', 'medium', 'high', 'critical'})
PACK_ID_RE = re.compile(r'^[a-z][a-z0-9-]{1,48}$')
RULE_ID_RE = re.compile(r'^[A-Z][A-Z0-9_]*(\.[A-Z][A-Z0-9_]*)+$')
SUFFIX_RE = re.compile(r'^\.[a-zA-Z0-9]{1,12}$')
DEFAULT_PACKS_DIR = Path(__file__).resolve().parent.parent / 'references' / 'packs'
MAX_PACK_BYTES = 256_000
MAX_PATTERN_CHARS = 500


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key in review pack: {key}')
        result[key] = value
    return result


def validate_pack(raw_data, valid_control_ids, allow_template_id=False):
    """Validate and compile a single declarative review pack fail-closed."""
    if not isinstance(raw_data, dict):
        raise ValueError('Review pack must be a JSON object')
    expected_keys = {
        'schema_version', 'pack_id', 'pack_version', 'display_name',
        'roles', 'frameworks', 'package_dependencies', 'file_suffixes',
        'rules', 'limitations',
    }
    extra = set(raw_data) - expected_keys
    missing = {'schema_version', 'pack_id', 'pack_version', 'display_name',
               'roles', 'file_suffixes', 'rules', 'limitations'} - set(raw_data)
    if extra or missing:
        raise ValueError(f'Invalid review pack fields: missing={sorted(missing)} extra={sorted(extra)}')
    if type(raw_data['schema_version']) is not int or raw_data['schema_version'] != 1:
        raise ValueError('Unsupported review pack schema_version')
    pack_id = raw_data['pack_id']
    if not isinstance(pack_id, str) or not PACK_ID_RE.fullmatch(pack_id):
        raise ValueError(f'Invalid pack_id: {pack_id!r}')
    if pack_id in BUILTIN_PACK_IDS:
        raise ValueError(f'pack_id collides with built-in pack: {pack_id}')
    if not allow_template_id and pack_id == 'example-pack-template':
        raise ValueError('Template pack_id must be renamed before activation')
    pack_version = raw_data['pack_version']
    if type(pack_version) is not int or pack_version < 1:
        raise ValueError('pack_version must be a positive integer')
    display_name = raw_data['display_name']
    if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 120:
        raise ValueError('display_name must be a non-empty string <= 120 chars')
    roles = raw_data['roles']
    if (not isinstance(roles, list) or not roles
            or any(not isinstance(r, str) or r not in VALID_ROLES for r in roles)):
        raise ValueError('roles must be a non-empty subset of frontend, backend, mobile')
    frameworks = raw_data.get('frameworks', [])
    deps = raw_data.get('package_dependencies', [])
    if (not isinstance(frameworks, list) or any(not isinstance(f, str) or not f.strip() for f in frameworks)
            or not isinstance(deps, list) or any(not isinstance(d, str) or not d.strip() for d in deps)
            or (not frameworks and not deps)):
        raise ValueError('Pack must declare at least one framework or package_dependencies selector')
    suffixes = raw_data['file_suffixes']
    if (not isinstance(suffixes, list) or not suffixes
            or any(not isinstance(s, str) or not SUFFIX_RE.fullmatch(s) for s in suffixes)):
        raise ValueError('file_suffixes must be a non-empty list of valid extensions')
    suffix_set = frozenset(suffixes)
    limitations = raw_data['limitations']
    if (not isinstance(limitations, list) or not limitations
            or any(not isinstance(item, str) or not item.strip() or len(item) > 500 for item in limitations)):
        raise ValueError('limitations must be a non-empty list of bounded strings')
    rules_in = raw_data['rules']
    if not isinstance(rules_in, list) or not rules_in:
        raise ValueError('rules must be a non-empty list')
    seen_rules = set()
    compiled_rules = []
    for row in rules_in:
        if not isinstance(row, dict):
            raise ValueError('Each rule must be a JSON object')
        allowed_rule_keys = {
            'rule_id', 'legacy_control_id', 'label', 'pattern',
            'confidence', 'severity', 'file_suffixes',
        }
        req_rule_keys = {'rule_id', 'legacy_control_id', 'label', 'pattern', 'confidence', 'severity'}
        if not req_rule_keys <= set(row) or not set(row) <= allowed_rule_keys:
            raise ValueError('Invalid rule fields')
        rid = row['rule_id']
        if not isinstance(rid, str) or not RULE_ID_RE.fullmatch(rid) or rid in seen_rules:
            raise ValueError(f'Invalid or duplicate rule_id: {rid!r}')
        seen_rules.add(rid)
        cid = row['legacy_control_id']
        if not isinstance(cid, str) or cid not in valid_control_ids:
            raise ValueError(f'Unknown legacy_control_id: {cid!r}')
        label = row['label']
        if not isinstance(label, str) or not label.strip() or len(label) > 200:
            raise ValueError('Rule label must be a non-empty string <= 200 chars')
        pattern = row['pattern']
        if not isinstance(pattern, str) or not pattern.strip() or len(pattern) > MAX_PATTERN_CHARS:
            raise ValueError('Rule pattern must be a non-empty bounded regex string')
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            raise ValueError(f'Invalid regex in {rid}: {exc}') from exc
        if row['confidence'] not in VALID_CONFIDENCE or row['severity'] not in VALID_SEVERITY:
            raise ValueError(f'Invalid confidence or severity in {rid}')
        rule_suffixes = row.get('file_suffixes')
        if rule_suffixes is not None:
            if (not isinstance(rule_suffixes, list) or not rule_suffixes
                    or any(not isinstance(s, str) or s not in suffix_set for s in rule_suffixes)):
                raise ValueError(f'Rule file_suffixes must be a non-empty subset of pack file_suffixes in {rid}')
            r_suffix_set = frozenset(rule_suffixes)
        else:
            r_suffix_set = suffix_set
        compiled_rules.append({
            'rule_id': rid,
            'legacy_control_id': cid,
            'label': label.strip(),
            'regex': regex,
            'confidence': row['confidence'],
            'severity': row['severity'],
            'file_suffixes': r_suffix_set,
        })
    return {
        'schema_version': 1,
        'pack_id': pack_id,
        'pack_version': pack_version,
        'display_name': display_name.strip(),
        'roles': frozenset(roles),
        'frameworks': frozenset(frameworks),
        'package_dependencies': frozenset(deps),
        'file_suffixes': suffix_set,
        'rules': tuple(compiled_rules),
        'limitations': tuple(item.strip() for item in limitations),
    }


def load_packs(valid_control_ids, pack_dirs=None):
    """Load all active *.pack.json files (ignoring _*.pack.json templates)."""
    dirs = [DEFAULT_PACKS_DIR] if pack_dirs is None else [Path(d) for d in pack_dirs]
    loaded = []
    seen_ids = set()
    for folder in dirs:
        if not folder.exists():
            if pack_dirs is not None:
                raise ValueError(f'Pack directory not found: {folder}')
            continue
        if not folder.is_dir():
            raise ValueError(f'Pack path is not a directory: {folder}')
        for path in sorted(folder.glob('*.pack.json')):
            if path.name.startswith('_'):
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError(f'Unsafe pack file: {path.name}')
            raw = path.read_bytes()
            if len(raw) > MAX_PACK_BYTES:
                raise ValueError(f'Pack file exceeds size bound: {path.name}')
            data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object)
            pack = validate_pack(data, valid_control_ids, allow_template_id=False)
            if pack['pack_id'] in seen_ids:
                raise ValueError(f"Duplicate pack_id: {pack['pack_id']}")
            seen_ids.add(pack['pack_id'])
            loaded.append(pack)
    return tuple(loaded)


def component_matches_pack(root, component, pack):
    """Check whether a selected component matches a custom pack's roles and selectors."""
    if not pack['roles'].intersection(component.get('roles', ())):
        return False
    if pack['frameworks'].intersection(component.get('frameworks', ())):
        return True
    if pack['package_dependencies']:
        comp_root = root if component['root'] == '.' else root / component['root']
        pkg = comp_root / 'package.json'
        if pkg.is_file() and not pkg.is_symlink():
            try:
                raw = pkg.read_bytes()
                if len(raw) <= MAX_PACK_BYTES:
                    manifest = json.loads(raw.decode('utf-8'))
                    if isinstance(manifest, dict):
                        deps = set()
                        for key in ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'):
                            block = manifest.get(key)
                            if isinstance(block, dict):
                                deps.update(block.keys())
                        if pack['package_dependencies'].intersection(deps):
                            return True
            except (OSError, UnicodeError, json.JSONDecodeError):
                return False
    return False
