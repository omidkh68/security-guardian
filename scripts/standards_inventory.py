#!/usr/bin/env python3
"""Read-only publisher identity inventories; no semantic or runtime verdict."""
import json
import os
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen
import xml.etree.ElementTree as ET
import sys

from verify_standards_sources import s, fetch, cwe_xml_from_zip, CWE_URL, MAX_CWE, require_cwe_xml_pin
import security_masvs as masvs

WSTG_BLOB='cb8b80e6edde0844d8ef3cb1e4a635cc2dd32476'
REPOS={'MASVS':'masvs','MASTG':'mastg','MASWE':'maswe'}
PATTERNS={
 'MASVS':r'controls/(MASVS-[A-Z]+-\d+)\.md',
 'MASTG':r'(tests(?:-beta)?)/[^/]+/(?:[^/]+/)*(MASTG-TEST-\d{4})\.md',
 'MASWE':r'weaknesses/[^/]+/(MASWE-\d{4})\.md',
}

def wstg(raw):
    if s.git_blob(raw)!=WSTG_BLOB:raise ValueError('WSTG checklist blob mismatch')
    d=json.loads(raw,object_pairs_hook=s.unique_object)
    occurrences=defaultdict(int)
    for category in d['categories'].values():
        for t in category['tests']:
            if not re.fullmatch(r'WSTG-[A-Z]{4}-\d{2}',t['id']):
                raise ValueError('Invalid WSTG ID')
            occurrences[t['id'].replace('WSTG-','WSTG-v42-',1)]+=1
    return [{'id':ident,'source_kind':'PUBLISHER_CHECKLIST',
             'publisher_occurrences':count,'publisher_identity_conflict':count>1}
            for ident,count in sorted(occurrences.items())]

WSTG_PAGE_PREFIX='document/4-Web_Application_Security_Testing/'
WSTG_PAGE_PATTERN=re.compile(r'document/4-Web_Application_Security_Testing/(?:README\.md|[A-Za-z0-9_-]+/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.md)')

def wstg_page_candidates(tree):
    if tree.get('truncated') is not False or tree.get('sha')!=s.REVISIONS['WSTG']:
        raise ValueError('Incomplete or unexpected WSTG publisher tree')
    candidates=[]
    seen=set()
    for entry in tree['tree']:
        path=entry['path']
        if entry['type']!='blob' or not path.startswith(WSTG_PAGE_PREFIX) or not path.endswith('.md'):
            continue
        if not WSTG_PAGE_PATTERN.fullmatch(path) or path in seen or not re.fullmatch(r'[a-f0-9]{40}',entry['sha']):
            raise ValueError('Invalid WSTG publisher page identity')
        seen.add(path)
        candidates.append({'path':path,'blob_sha':entry['sha']})
    if not 1<=len(candidates)<=160:
        raise ValueError('Unexpected WSTG page inventory size')
    return sorted(candidates,key=lambda x:x['path'])

def wstg_page_metadata(row,raw):
    if not raw or len(raw)>1_000_000 or s.git_blob(raw)!=row['blob_sha']:
        raise ValueError('WSTG page blob mismatch')
    lines=raw.decode('utf-8').splitlines()
    # The publisher declares the test ID in a one-column Markdown table.
    # Do not count cross-references in prose or derive IDs from filenames.
    ids=[match.group(1).replace('WSTG-','WSTG-v42-',1) for line in lines
         if (match:=re.fullmatch(r'\|\s*(WSTG-[A-Z]{4}-\d{2})\s*\|',line))]
    if len(ids)>1:
        raise ValueError('Ambiguous WSTG page identifier')
    removed=any(line.strip().rstrip('.').lower()=='this content has been removed' for line in lines)
    return {**row,'id':ids[0] if ids else None,
            'identity_status':'DECLARED' if ids else 'NO_DECLARED_ID',
            'publisher_removal_marker':removed,
            'procedure_heading_present':any(re.fullmatch(r'#{1,6}\s+How to Test\s*',line,re.I) for line in lines),
            'objective_heading_present':any(re.fullmatch(r'#{1,6}\s+Test Objectives\s*',line,re.I) for line in lines),
            'execution_status':'NOT_RUN','automation_status':'NOT_ASSESSED'}

def wstg_page_inventory(tree,checklist,crosswalk,read_artifact):
    candidates=wstg_page_candidates(tree)
    with ThreadPoolExecutor(max_workers=6) as pool:
        rows=list(pool.map(lambda row:wstg_page_metadata(row,read_artifact(row)),candidates))
    by_id=defaultdict(list)
    by_path={row['path']:row for row in rows}
    for row in rows:
        if row['id'] is not None:by_id[row['id']].append(row['path'])
    checklist_ids={row['id'] for row in checklist['rows']}
    for ref in crosswalk['references'].values():
        if ref['standard']!='WSTG':continue
        row=by_path.get(ref['source_path'])
        if row is None or row['id']!=ref['id'] or row['blob_sha']!=ref['source_blob_sha']:
            raise ValueError('Mapped WSTG page identity mismatch')
    return {'scope':'PINNED_CHAPTER_4_MARKDOWN_PAGES','page_count':len(rows),
            'declared_unique_ids':len(by_id),'pages_without_declared_id':sum(row['id'] is None for row in rows),
            'publisher_duplicate_ids':{k:v for k,v in sorted(by_id.items()) if len(v)>1},
            'checklist_only_ids':sorted(checklist_ids-set(by_id)),
            'page_only_ids':sorted(set(by_id)-checklist_ids),
            'removed_page_paths':[row['path'] for row in rows if row['publisher_removal_marker']],
            'rows':rows,'procedure_review':'NOT_RUN','semantic_review':'NOT_RUN','runtime':'NOT_RUN'}


def mobile(name,tree):
    if tree.get('truncated') is not False:raise ValueError('Incomplete upstream tree')
    rows=[]
    for e in tree['tree']:
        if e['type']!='blob':continue
        m=re.fullmatch(PATTERNS[name],e['path'])
        if not m:continue
        ident=m.groups()[-1]
        if not re.fullmatch(r'[a-f0-9]{40}',e['sha']):raise ValueError('Invalid source blob')
        row={'id':ident,'path':e['path'],'blob_sha':e['sha']}
        if name=='MASTG':
            row['source_collection']=m.group(1)
            row['platform_path']=e['path'].split('/')[1]
            row['lifecycle']='NOT_INSPECTED'
        rows.append(row)
    return rows

def cwe(raw):
    if len(raw)>MAX_CWE or b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
        raise ValueError('Unsafe CWE XML')
    root=ET.fromstring(raw)
    if root.attrib.get('Version')!=s.VERSIONS['CWE']:raise ValueError('Wrong CWE edition')
    return [{'id':'CWE-'+x.attrib['ID'],'abstraction':x.attrib.get('Abstraction','UNKNOWN'),
             'publisher_status':x.attrib.get('Status','UNKNOWN')}
            for x in root.iter() if x.tag.rsplit('}',1)[-1]=='Weakness']

def reconcile(name,rows,data):
    links=defaultdict(list)
    for c in data['controls']:
        for m in c['mappings']:
            if m['reference'].startswith(name+':'):
                links[m['reference'].split(':',1)[1]].append(c['control_id'])
    ids=[r['id'] for r in rows]
    if not ids or len(ids)!=len(set(ids)):raise ValueError('Empty or duplicate inventory: '+name)
    missing=sorted(set(links)-set(ids))
    # Do not manufacture a publisher ID when a checklist or tree does not include it.
    for row in rows:
        row['control_ids']=sorted(set(links.get(row['id'],[])))
        row['mapping_status']='PARTIAL' if row['control_ids'] else 'UNMAPPED'
        row['applicability']='NOT_ASSESSED'
        row['verification']='NOT_VERIFIED'
    mapped=sum(bool(r['control_ids']) for r in rows)
    return {'edition':s.VERSIONS[name],'revision':s.REVISIONS.get(name),
            'inventory_kind':'CHECKLIST' if name=='WSTG' else 'WEAKNESS_XML' if name=='CWE' else 'PINNED_FILE_PATHS',
            'total':len(rows),'partial':mapped,'unmapped':len(rows)-mapped,
            'crosswalk_ids_outside_inventory':missing,
            'rows':sorted(rows,key=lambda r:r['id'])}

def validate_reference_inventory(name, inventory, crosswalk):
    """Reconcile exact mapped publisher identities, without creating new mappings."""
    rows=inventory['rows']
    by_id={r['id']:r for r in rows}
    if len(rows)!=len(by_id):
        raise ValueError('Duplicate publisher ID')
    refs=[r for r in crosswalk['references'].values() if r['standard']==name]
    outside=[]
    checked=0
    conflicts=[]
    for ref in refs:
        ident=ref['id']
        row=by_id.get(ident)
        if row is None:
            outside.append(ident)
            continue
        if name in REPOS:
            if row['path']!=ref['source_path'] or row['blob_sha']!=ref['source_blob_sha']:
                raise ValueError('Mapped publisher file identity mismatch: '+ident)
        if name=='WSTG' and row['publisher_identity_conflict']:
            conflicts.append(ident)
        checked+=1
    if name!='WSTG' and outside:
        raise ValueError('Mapped ID outside publisher inventory: '+name)
    if sorted(outside)!=inventory['crosswalk_ids_outside_inventory']:
        raise ValueError('Crosswalk reference and relationship inventory disagreement')
    return {'mapped_references':len(refs),'matched_identities':checked,
            'outside_inventory':sorted(outside),'publisher_identity_conflicts':sorted(conflicts),
            'validation_kind':'EXACT_FILE_IDENTITY' if name in REPOS else 'IDENTIFIER_ONLY',
            'status':'REVIEW_REQUIRED' if outside or conflicts else 'IDENTITIES_MATCHED',
            'semantic_review':'NOT_RUN'}


def mastg_metadata(ref, raw):
    """Read a deliberately limited subset of pinned publisher front matter."""
    if not raw or len(raw)>1_000_000 or s.git_blob(raw)!=ref['source_blob_sha']:
        raise ValueError('MASTG metadata blob mismatch')
    lines=raw.decode('utf-8').splitlines()
    if not lines or lines[0]!='---' or '---' not in lines[1:]:
        raise ValueError('Missing MASTG front matter')
    end=lines.index('---',1)
    if end>200:
        raise ValueError('MASTG front matter exceeds bound')
    fields={}
    for line in lines[1:end]:
        match=re.fullmatch(r'(id|platform|type|status):\s*(.*)',line)
        if not match:continue
        key,val=match.groups()
        if key in fields:raise ValueError('Duplicate MASTG metadata')
        fields[key]=val
    if fields.get('id')!=ref['id'] or fields.get('platform')!='android':
        raise ValueError('Unexpected mapped MASTG identity/platform')
    kind=fields.get('type','')
    if not re.fullmatch(r'\[[a-z]+(?:, [a-z]+)*\]',kind):
        raise ValueError('Unsupported MASTG type syntax')
    tags=kind[1:-1].split(', ')
    allowed={'static','dynamic','code','hooks','network','filesystem','manual'}
    if len(tags)!=len(set(tags)) or not set(tags)<=allowed or len(set(tags)&{'static','dynamic'})!=1:
        raise ValueError('Invalid MASTG method tags')
    status=fields.get('status')
    if status is not None and not re.fullmatch(r'[a-z][a-z-]{0,39}',status):
        raise ValueError('Unsupported MASTG status syntax')
    return {'publisher_platform':fields['platform'],'publisher_type_tags':tags,
            'publisher_status':status or 'NOT_DECLARED',
            'procedure_body_present':any(line.strip() for line in lines[end+1:]),
            'execution_status':'NOT_RUN','automation_status':'NOT_ASSESSED'}


def annotate_mapped_mastg(inventory, crosswalk, read_artifact):
    refs={ref['id']:ref for ref in crosswalk['references'].values() if ref['standard']=='MASTG'}
    seen=set()
    for row in inventory['rows']:
        if row['id'] not in refs:continue
        ref=refs[row['id']]
        if row['path']!=ref['source_path'] or row['blob_sha']!=ref['source_blob_sha']:
            raise ValueError('MASTG mapped metadata identity mismatch')
        metadata=mastg_metadata(ref,read_artifact(ref))
        row['publisher_metadata']=metadata
        row['lifecycle']='METADATA_INSPECTED_NOT_ADJUDICATED'
        seen.add(row['id'])
    if seen!=set(refs):raise ValueError('Incomplete mapped MASTG metadata review')
    inventory['mapped_metadata_review']={'inspected':len(seen),'not_inspected':len(inventory['rows'])-len(seen),
                                         'scope':'MAPPED_REFERENCES_ONLY','runtime':'NOT_RUN'}


def maswe_metadata(ref, raw):
    """Inspect bounded mapped weakness front matter without inferring lifecycle."""
    if not raw or len(raw)>1_000_000 or s.git_blob(raw)!=ref['source_blob_sha']:
        raise ValueError('MASWE metadata blob mismatch')
    lines=raw.decode('utf-8').splitlines()
    if not lines or lines[0]!='---' or '---' not in lines[1:]:
        raise ValueError('Missing MASWE front matter')
    end=lines.index('---',1)
    if end>200:raise ValueError('MASWE front matter exceeds bound')
    fields={}
    for line in lines[1:end]:
        match=re.fullmatch(r'(id|platform|status):\s*(.*)',line)
        if not match:continue
        key,value=match.groups()
        if key in fields:raise ValueError('Duplicate MASWE metadata')
        fields[key]=value
    if fields.get('id')!=ref['id']:
        raise ValueError('Unexpected mapped MASWE identity')
    platform=fields.get('platform','')
    if not re.fullmatch(r'\[(?:android|ios)(?:, (?:android|ios))?\]',platform):
        raise ValueError('Unsupported mapped MASWE platform syntax')
    platforms=platform[1:-1].split(', ')
    if len(platforms)!=len(set(platforms)):
        raise ValueError('Duplicate MASWE platform')
    status=fields.get('status')
    if status is not None and not re.fullmatch(r'[a-z][a-z-]{0,39}',status):
        raise ValueError('Unsupported MASWE status syntax')
    return {'publisher_platforms':platforms,'publisher_status':status or 'NOT_DECLARED',
            'body_present':any(line.strip() for line in lines[end+1:]),
            'semantic_review':'NOT_RUN','project_applicability':'NOT_ASSESSED'}


def annotate_mapped_maswe(inventory,crosswalk,read_artifact):
    refs={ref['id']:ref for ref in crosswalk['references'].values() if ref['standard']=='MASWE'}
    seen=set()
    for row in inventory['rows']:
        row['lifecycle']='NOT_INSPECTED'
        if row['id'] not in refs:continue
        ref=refs[row['id']]
        if row['id'] in seen or row['path']!=ref['source_path'] or row['blob_sha']!=ref['source_blob_sha']:
            raise ValueError('MASWE mapped metadata identity mismatch')
        row['publisher_metadata']=maswe_metadata(ref,read_artifact(ref))
        row['lifecycle']='METADATA_INSPECTED_NOT_ADJUDICATED'
        seen.add(row['id'])
    if seen!=set(refs):raise ValueError('Incomplete mapped MASWE metadata review')
    inventory['mapped_metadata_review']={'inspected':len(seen),'not_inspected':len(inventory['rows'])-len(seen),
                                         'scope':'MAPPED_REFERENCES_ONLY','semantic_review':'NOT_RUN'}


MOBILE_EXPECTED_COUNTS={'MASVS':24,'MASTG':292,'MASWE':78}

def full_mobile_metadata(name,row,raw):
    """Inspect pinned metadata only; unknown syntax is an explicit review gap."""
    if not raw or len(raw)>1_000_000 or s.git_blob(raw)!=row['blob_sha']:
        raise ValueError('Mobile metadata blob mismatch')
    lines=raw.decode('utf-8').splitlines()
    base={'semantic_review':'NOT_RUN','project_applicability':'NOT_ASSESSED',
          'execution_status':'NOT_RUN','automation_status':'NOT_ASSESSED'}
    if name=='MASVS':
        headings=[m.group(1) for line in lines
                  if (m:=re.fullmatch(r'# (MASVS-[A-Z]+-\d+)\s*',line))]
        if headings!=[row['id']]:
            raise ValueError('MASVS heading identity mismatch')
        return {**base,'identity_status':'DECLARED_MATCHED',
                'control_heading_present':any(line.strip()=='## Control' for line in lines),
                'description_heading_present':any(line.strip()=='## Description' for line in lines)}
    if name not in ('MASTG','MASWE'):
        raise ValueError('Unexpected mobile metadata standard')
    if not lines or lines[0]!='---':
        return {**base,'identity_status':'PATH_ONLY','metadata_status':'NO_FRONT_MATTER',
                'publisher_platforms':[],'platform_status':'NOT_DECLARED',
                'publisher_status':'NOT_DECLARED','publisher_type_tags':[],
                'type_status':'NOT_DECLARED'}
    if '---' not in lines[1:]:
        raise ValueError('Unterminated mobile front matter')
    end=lines.index('---',1)
    if end>400:
        raise ValueError('Mobile front matter exceeds bound')
    fields={}
    for line in lines[1:end]:
        match=re.fullmatch(r'(id|platform|status|type|weakness):\s*(.*)',line)
        if not match:continue
        key,value=match.groups()
        if key in fields:raise ValueError('Duplicate mobile metadata field')
        fields[key]=value
    if 'id' in fields and fields['id']!=row['id']:
        raise ValueError('Mobile declared identity mismatch')
    platform=fields.get('platform')
    platforms=[]
    platform_status='NOT_DECLARED' if platform is None else 'UNSUPPORTED_SYNTAX'
    if platform in ('android','ios') or (name=='MASTG' and platform=='network'):
        platforms=[platform]
    elif platform is not None and re.fullmatch(r'\[(?:android|ios)(?:,\s*(?:android|ios))*\]',platform):
        platforms=[v.strip() for v in platform[1:-1].split(',')]
        if len(platforms)!=len(set(platforms)):
            raise ValueError('Duplicate mobile platform')
    if platforms:platform_status='DECLARED'
    status=fields.get('status')
    status=('NOT_DECLARED' if status is None else status
            if re.fullmatch(r'[a-z][a-z-]{0,39}',status) else 'UNSUPPORTED_SYNTAX')
    kind=fields.get('type')
    tags=[]
    type_status='NOT_DECLARED' if kind is None else 'UNSUPPORTED_SYNTAX'
    if kind is not None and re.fullmatch(r'\[[a-z]+(?:,\s*[a-z]+)*\]',kind):
        parsed=[v.strip() for v in kind[1:-1].split(',')]
        if len(parsed)!=len(set(parsed)):
            raise ValueError('Duplicate mobile method tag')
        allowed={'static','dynamic','code','hooks','network','filesystem','manual'}
        if name=='MASTG':
            allowed.update({'logs','developer','config','package'})
        if set(parsed)<=allowed:
            tags=parsed
            type_status='DECLARED'
    publisher_links={}
    if name=='MASTG':
        weakness=fields.get('weakness')
        weak_ids=[]
        link_status='NOT_DECLARED' if weakness is None else 'UNSUPPORTED_SYNTAX'
        if weakness is not None and re.fullmatch(r'MASWE-\d{4}',weakness):
            weak_ids=[weakness]
            link_status='DECLARED'
        elif weakness is not None and re.fullmatch(r'\[MASWE-\d{4}(?:,\s*MASWE-\d{4})*\]',weakness):
            weak_ids=[v.strip() for v in weakness[1:-1].split(',')]
            if len(set(weak_ids))!=len(weak_ids):raise ValueError('Duplicate publisher weakness')
            link_status='DECLARED'
        publisher_links={'publisher_weakness_ids':weak_ids,'weakness_link_status':link_status}
    elif name=='MASWE':
        # Only an explicit inline masvs-v2 field in the top-level mappings block.
        mapping=False
        seen=False
        control_ids=[]
        beta_ids=[]
        beta_status='NOT_DECLARED'
        status_link='NOT_DECLARED'
        for line in lines[1:end]:
            if re.fullmatch(r'mappings:\s*',line):
                if seen:raise ValueError('Duplicate publisher mappings block')
                seen=True
                mapping=True
                continue
            if line and not line[0].isspace() and not line.startswith('#'):
                mapping=False
            beta=re.fullmatch(r'  maswe-beta:\s*(.*)',line) if mapping else None
            if beta:
                if beta_status!='NOT_DECLARED':raise ValueError('Duplicate publisher beta links')
                beta_status='UNSUPPORTED_SYNTAX'
                value=beta.group(1)
                if re.fullmatch(r'\[MASWE-\d{4}(?:,\s*MASWE-\d{4})*\]',value):
                    beta_ids=[v.strip() for v in value[1:-1].split(',')]
                    if len(set(beta_ids))!=len(beta_ids):raise ValueError('Duplicate publisher beta ID')
                    beta_status='DECLARED'
            match=re.fullmatch(r'  masvs-v2:\s*(.*)',line) if mapping else None
            if match:
                if status_link!='NOT_DECLARED':raise ValueError('Duplicate publisher MASVS links')
                value=match.group(1)
                status_link='UNSUPPORTED_SYNTAX'
                if re.fullmatch(r'\[MASVS-[A-Z]+-\d+(?:,\s*MASVS-[A-Z]+-\d+)*\]',value):
                    control_ids=[v.strip() for v in value[1:-1].split(',')]
                    if len(set(control_ids))!=len(control_ids):raise ValueError('Duplicate publisher MASVS ID')
                    status_link='DECLARED'
        publisher_links={'publisher_masvs_ids':control_ids,'masvs_link_status':status_link,
                         'publisher_beta_ids':beta_ids,'beta_link_status':beta_status}
    return {**base,**publisher_links,'identity_status':'DECLARED_MATCHED' if 'id' in fields else 'PATH_ONLY',
            'metadata_status':'INSPECTED_NOT_ADJUDICATED','publisher_platforms':platforms,
            'platform_status':platform_status,'publisher_status':status,
            'publisher_type_tags':tags,'type_status':type_status,
            'body_present':any(line.strip() for line in lines[end+1:])}

def annotate_full_mobile(name,inventory,crosswalk,read_artifact):
    rows=inventory['rows']
    if len(rows)!=MOBILE_EXPECTED_COUNTS[name] or len({r['id'] for r in rows})!=len(rows):
        raise ValueError('Incomplete or duplicate mobile inventory')
    for row in rows:
        match=re.fullmatch(PATTERNS[name],row['path'])
        if (not match or match.groups()[-1]!=row['id']
            or not re.fullmatch(r'[A-Za-z0-9_/-]+\.md',row['path'])
            or not re.fullmatch(r'[a-f0-9]{40}',row['blob_sha'])):
            raise ValueError('Invalid pinned mobile page identity')
    with ThreadPoolExecutor(max_workers=6) as pool:
        artifacts=list(pool.map(read_artifact,rows))
    # Preserve existing strict mapped-reference validation and report shape.
    by_path={row['path']:raw for row,raw in zip(rows,artifacts)}
    if name=='MASTG':
        annotate_mapped_mastg(inventory,crosswalk,lambda ref:by_path[ref['source_path']])
    elif name=='MASWE':
        annotate_mapped_maswe(inventory,crosswalk,lambda ref:by_path[ref['source_path']])
    for row,raw in zip(rows,artifacts):
        row['full_publisher_metadata']=full_mobile_metadata(name,row,raw)
    metadata=[row['full_publisher_metadata'] for row in rows]
    from collections import Counter
    inventory['full_metadata_review']={
        'scope':'ALL_PINNED_INVENTORY_ROWS','inspected':len(metadata),
        'identity_status_counts':dict(sorted(Counter(x['identity_status'] for x in metadata).items())),
        'publisher_status_counts':dict(sorted(Counter(x.get('publisher_status','NOT_APPLICABLE') for x in metadata).items())),
        'platform_status_counts':dict(sorted(Counter(x.get('platform_status','NOT_APPLICABLE') for x in metadata).items())),
        'type_status_counts':dict(sorted(Counter(x.get('type_status','NOT_APPLICABLE') for x in metadata).items())),
        'semantic_review':'NOT_RUN','runtime':'NOT_RUN','independent_review':'NOT_RUN'}


def fetch_mobile_tree(name,repo,revision):
    # Fixed publisher endpoint only; never attach credentials to raw files,
    # MITRE or caller-provided URLs, and never forward them on redirects.
    if {**REPOS,'WSTG':'wstg'}.get(name)!=repo or s.REVISIONS.get(name)!=revision:
        raise ValueError('Unexpected publisher tree identity')
    url='https://api.github.com/repos/OWASP/'+repo+'/git/trees/'+revision+'?recursive=1'
    request=Request(url,headers={'User-Agent':'Security-Guardian-Standards-Inventory'})
    token=os.environ.get('SG_PUBLISHER_TREE_TOKEN')
    if token:request.add_unredirected_header('Authorization','Bearer '+token)
    with urlopen(request,timeout=20) as response:
        raw=response.read(16_000_001)
    if not raw or len(raw)>16_000_000:raise ValueError('Publisher tree exceeds bound')
    return raw


# Maintainer-delegated procedure review, at the pinned WSTG edition.
# These are authored scope boundaries, not copies of publisher instructions.
WSTG_REVIEW_SCOPE={
    'APIT-01':'Review GraphQL configuration, input policy and resolver authorization; query-cost tests alone do not cover this procedure.',
    'ATHN-03':'Review guessing limits and safe account recovery; require authorized lockout tests without harming other users.',
    'ATHZ-04':'Review object ownership and role boundaries; use isolated cross-user read/write/delete tests.',
    'BUSL-06':'Review allowed state transitions and rejection of skipped steps against approved business invariants.',
    'BUSL-08':'Review file allowlist, batch enforcement and rejection behavior using harmless synthetic files.',
    'BUSL-09':'Review file processing and isolation using authorized benign negative fixtures; broader parser safety remains separate.',
    'CLNT-01':'Review untrusted sources and DOM sinks; require browser-context evidence for executable behavior.',
    'CLNT-04':'Review redirect destinations and client routing against the approved destination policy.',
    'CLNT-07':'Review browser origin and credential policy; use authorized response and browser checks.',
    'CLNT-09':'Review framing policy and protected-view behavior in an authorized browser.',
    'CLNT-10':'Review WebSocket identity, origin, transport and message authorization; require protocol-specific tests.',
    'CONF-07':'Review HSTS policy and actual response behavior at the authorized edge.',
    'CONF-11':'Review object storage access and signed URL policy; cloud-wide permissions need separate evidence.',
    'CRYP-01':'Review TLS protocol, cipher and certificate policy at the authorized endpoint.',
    'ERRH-01':'Review error disclosure in normal and failure paths; fail-closed authorization is separate.',
    'IDNT-04':'Review identification response consistency using approved test accounts.',
    'INPV-05':'Review SQL query construction and parameter binding; require bounded negative regression evidence.',
    'INPV-17':'Review host and forwarded-host trust; SSR fixture covers only part of cache and host behavior.',
    'INPV-19':'Review outbound destination policy and redirect handling using isolated authorized fixtures.',
    'SESS-02':'Review cookie attributes, scope and prefixes against application policy and observed responses.',
    'SESS-05':'Review state-changing request protections for browser-carried credentials; require authorized negative tests.',
    'SESS-06':'Review logout and credential invalidation, including federated sessions where applicable.',
    'SESS-07':'Review idle and absolute expiry with controlled time and expired-session checks.',
}
WSTG_FIXTURE_CASES={
    'ATHZ-04':('scripts/fixtures/nest-http/api.test.mjs',
                ('same tenant nonowner and foreign tenant cannot change or read records',
                 'valid owners may read update and delete their own records')),
    'INPV-17':('scripts/fixtures/angular-ssr/ssr.test.mjs',
                ('invalid Host cannot populate a public cache',
                 'untrusted proxy headers cannot change request view')),
}

def wstg_procedure_worklist(inventory,crosswalk,catalog,repo_root):
    """Produce a bounded review plan, never an execution or compliance verdict."""
    import hashlib
    rows=inventory['rows']
    by_id={r['id']:r for r in rows}
    if len(by_id)!=len(rows) or len(rows)!=97:
        raise ValueError('Unexpected WSTG checklist identity count')
    refs={r['id']:r for r in crosswalk['references'].values() if r['standard']=='WSTG'}
    expected={'WSTG-v42-'+suffix for suffix in WSTG_REVIEW_SCOPE}
    if set(refs)!=expected:
        raise ValueError('WSTG procedure review requires explicit revision for mapping drift')
    pages={p['path']:p for p in inventory['page_inventory']['rows']}
    controls={c['id']:c for c in catalog['controls']}
    if len(controls)!=len(catalog['controls']):
        raise ValueError('Duplicate handbook controls')
    relations=defaultdict(list)
    for c in crosswalk['controls']:
        for m in c['mappings']:
            if not m['reference'].startswith('WSTG:'):continue
            ident=m['reference'].split(':',1)[1]
            if ident not in refs or m['relationship']!='RELATED_TEST':
                raise ValueError('Unknown WSTG relationship')
            ctrl=controls[c['control_id']]
            playbook=ctrl['playbook']
            if not re.fullmatch(r'[a-z0-9-]+',playbook):
                raise ValueError('Invalid handbook playbook')
            path='plugins/security-guardian/skills/security-guardian/references/playbooks/'+playbook+'.md'
            if not (repo_root/path).is_file():
                raise ValueError('Missing handbook playbook')
            relations[ident].append({'control_id':c['control_id'],'playbook':path,
                                     'relationship':'RELATED_TEST'})
    if set(relations)!=expected:
        raise ValueError('Incomplete WSTG relationship plan')
    output=[]
    for ident,row in sorted(by_id.items()):
        item={'id':ident,'mapping_status':row['mapping_status'],'execution_status':'NOT_RUN',
              'project_applicability':'NOT_ASSESSED','independent_review':'NOT_RUN',
              'publisher_procedure_validation':'NOT_RUN','fixture_candidates':[]}
        if ident not in refs:
            if row['control_ids'] or row['mapping_status']!='UNMAPPED':
                raise ValueError('Inconsistent unmapped WSTG row')
            item.update(review_mode='UNSUPPORTED_UNMAPPED',control_procedures=[])
        else:
            ref=refs[ident]
            page=pages.get(ref['source_path'])
            if (not page or page['id']!=ident or page['blob_sha']!=ref['source_blob_sha']
                or page['publisher_removal_marker'] or row['publisher_identity_conflict']
                or not page['procedure_heading_present']):
                raise ValueError('Mapped WSTG procedure source needs review: '+ident)
            linked=relations[ident]
            if sorted(set(r['control_id'] for r in linked))!=row['control_ids']:
                raise ValueError('WSTG procedure reverse link drift')
            suffix=ident.removeprefix('WSTG-v42-')
            item.update(review_mode='MANUAL_REVIEW_REQUIRED',scope=WSTG_REVIEW_SCOPE[suffix],
                        source_path=ref['source_path'],source_blob_sha=ref['source_blob_sha'],
                        control_procedures=sorted(linked,key=lambda x:x['control_id']))
            if suffix in WSTG_FIXTURE_CASES:
                path,cases=WSTG_FIXTURE_CASES[suffix]
                raw=(repo_root/path).read_bytes()
                if not raw or len(raw)>1_000_000:raise ValueError('Invalid fixture source')
                source=raw.decode('utf-8')
                if any("test('"+case+"'," not in source for case in cases):
                    raise ValueError('Missing referenced fixture case')
                item['review_mode']='MANUAL_WITH_BOUNDED_AUTOMATED_FIXTURE'
                item['fixture_candidates']=[{'path':path,'sha256':hashlib.sha256(raw).hexdigest(),
                                              'cases':list(cases),'execution_status':'NOT_RUN',
                                              'scope':'RELATED_FIXTURE_ONLY'}]
        output.append(item)
    from collections import Counter
    return {'scope':'ALL_PINNED_CHECKLIST_IDS','rows':output,
            'review_mode_counts':dict(sorted(Counter(r['review_mode'] for r in output).items())),
            'relationship_count':sum(len(r['control_procedures']) for r in output),
            'independent_review':'NOT_RUN','runtime':'NOT_RUN'}

def mastg_procedure_worklist(mastg,maswe,masvs):
    """Use only explicit pinned publisher links; retain unsupported/missing links."""
    from collections import Counter
    weakness={r['id']:r for r in maswe['rows']}
    controls={r['id'] for r in masvs['rows']}
    rows=mastg['rows']
    if (len(rows)!=MOBILE_EXPECTED_COUNTS['MASTG']
        or len({r['id'] for r in rows})!=len(rows)
        or len(weakness)!=MOBILE_EXPECTED_COUNTS['MASWE']
        or len(controls)!=MOBILE_EXPECTED_COUNTS['MASVS']):
        raise ValueError('Incomplete mobile worklist identity inventory')
    # MASTG 2.0 beta weakness IDs and MASWE 1.0 stable IDs are different
    # namespaces. Only a unique explicit publisher beta bridge may resolve.
    bridges=defaultdict(list)
    for stable_id, target in weakness.items():
        metadata=target['full_publisher_metadata']
        if metadata.get('beta_link_status')=='DECLARED':
            for beta_id in metadata.get('publisher_beta_ids',[]):
                bridges[beta_id].append(stable_id)
    result=[]
    for row in rows:
        m=row['full_publisher_metadata']
        platforms=m['publisher_platforms']
        tags=m['publisher_type_tags']
        state=m['publisher_status']
        if state in ('deprecated','placeholder'):
            disposition='NON_CURRENT_OR_PLACEHOLDER'
        elif not row['control_ids']:
            disposition='UNSUPPORTED_UNMAPPED'
        else:
            disposition='MANUAL_PROCEDURE_REVIEW_REQUIRED'
        # Method tags do not certify automation. Preserve unknown methods.
        mode=('MANUAL_TAG_DECLARED' if 'manual' in tags else
              'METHOD_TAGS_DECLARED_AUTOMATION_UNKNOWN' if tags else 'METHOD_NOT_DECLARED_OR_UNSUPPORTED')
        chains=[]
        for ident in m.get('publisher_weakness_ids',[]):
            candidates=sorted(bridges.get(ident,[]))
            target=weakness[candidates[0]] if len(candidates)==1 else None
            w=target['full_publisher_metadata'] if target else {}
            ids=w.get('publisher_masvs_ids',[])
            chains.append({'weakness_id':ident,
                           'weakness_status':('EXPLICIT_BETA_BRIDGE' if target else
                                              'AMBIGUOUS_BETA_BRIDGE' if candidates else 'UNRESOLVED_BETA_BRIDGE'),
                           'stable_weakness_candidates':candidates,
                           'masvs_link_status':w.get('masvs_link_status','NOT_DECLARED'),
                           'masvs':[{'id':cid,'identity_status':'PINNED_ID_PRESENT' if cid in controls else 'OUTSIDE_PINNED_INVENTORY'} for cid in ids]})
        result.append({'id':row['id'],'platforms':platforms,'publisher_status':state,
                       'method_tags':tags,'method_review':mode,'review_disposition':disposition,
                       'mapping_status':row['mapping_status'],'control_ids':row['control_ids'],
                       'weakness_link_status':m.get('weakness_link_status','NOT_DECLARED'),
                       'publisher_link_chains':chains,'project_applicability':'NOT_ASSESSED',
                       'automation_status':'NOT_ASSESSED','execution_status':'NOT_RUN',
                       'independent_review':'NOT_RUN'})
    return {'rows':result,'disposition_counts':dict(sorted(Counter(x['review_disposition'] for x in result).items())),
            'method_counts':dict(sorted(Counter(x['method_review'] for x in result).items())),
            'publisher_links_are_transitive_context_only':True,'runtime':'NOT_RUN','independent_review':'NOT_RUN'}

MASVS_GAP_TOOLS={
    'MASVS-AUTH-2':'security_mobile_observations.py',
    'MASVS-CODE-1':'security_mobile_policy.py',
    'MASVS-CODE-2':'security_mobile_update.py',
    'MASVS-PRIVACY-2':'security_mobile_observations.py',
    'MASVS-PRIVACY-3':'security_mobile_observations.py',
    'MASVS-PRIVACY-4':'security_mobile_control_review.py',
    'MASVS-RESILIENCE-4':'security_mobile_control_review.py',
}

def masvs_platform_worklist(inventory,mastg,crosswalk,catalog,repo_root):
    """Link existing review tools and publisher context, never assess device compliance."""
    import hashlib
    from collections import Counter
    rows=inventory['rows']
    ids={r['id'] for r in rows}
    if len(ids)!=len(rows) or len(rows)!=MOBILE_EXPECTED_COUNTS['MASVS']:
        raise ValueError('Incomplete MASVS inventory')
    refs={v['id']:v for v in crosswalk['references'].values() if v['standard']=='MASVS'}
    books={c['id']:c for c in catalog['controls']}
    if len(books)!=len(catalog['controls']):
        raise ValueError('Duplicate handbook controls')
    gaps={g['id']:g for g in inventory['gap_review']['gaps']}
    if (len(gaps)!=len(inventory['gap_review']['gaps']) or not set(gaps)<=set(MASVS_GAP_TOOLS)
        or set(gaps)!={r['id'] for r in rows if r['mapping_status']=='UNMAPPED'}
        or set(refs)!=ids-set(gaps)):
        raise ValueError('MASVS gap/reference review drift')
    prefix='plugins/security-guardian/skills/security-guardian/'
    def source(path):
        raw=(repo_root/path).read_bytes()
        if not raw or len(raw)>1_000_000:raise ValueError('Invalid review source')
        return hashlib.sha256(raw).hexdigest()
    links=defaultdict(dict)
    for c in crosswalk['controls']:
        for m in c['mappings']:
            if not m['reference'].startswith('MASVS:'):continue
            ident=m['reference'].split(':',1)[1]
            cid=c['control_id']
            if (ident not in refs or cid in links[ident] or m['relationship']!='PARTIAL_REQUIREMENT'
                or m['applicability']!='MOBILE_WHERE_RELEVANT' or not isinstance(m['rationale'],str)
                or not m['rationale'].strip() or len(m['rationale'])>2000):
                raise ValueError('Invalid MASVS relationship')
            book=books[cid]['playbook']
            if not re.fullmatch(r'[a-z0-9-]+',book):raise ValueError('Invalid playbook')
            path=prefix+'references/playbooks/'+book+'.md'
            links[ident][cid]={'control_id':cid,'rationale':m['rationale'],
                'relationship':'PARTIAL_REQUIREMENT','applicability_hint':m['applicability'],
                'playbook':path,'playbook_sha256':source(path)}
    if set(links)!=set(refs):raise ValueError('Missing MASVS relationships')
    context=defaultdict(lambda:defaultdict(set))
    tests=mastg['procedure_worklist']['rows']
    if len(tests)!=MOBILE_EXPECTED_COUNTS['MASTG'] or len({t['id'] for t in tests})!=len(tests):
        raise ValueError('Incomplete MASTG context')
    for test in tests:
        if test['publisher_status'] in ('deprecated','placeholder'):continue
        for chain in test['publisher_link_chains']:
            if chain['weakness_status']!='EXPLICIT_BETA_BRIDGE':continue
            for target in chain['masvs']:
                if target['identity_status']!='PINNED_ID_PRESENT':continue
                if target['id'] not in ids:raise ValueError('Invalid publisher target')
                for platform in test['platforms']:
                    if platform in ('android','ios','network'):
                        context[target['id']][platform].add(test['id'])
    output=[]
    for row in sorted(rows,key=lambda r:r['id']):
        ident=row['id']
        related=links.get(ident,{})
        if (sorted(related)!=row['control_ids']
            or row['mapping_status']!=('PARTIAL' if related else 'UNMAPPED')):
            raise ValueError('MASVS reverse link drift')
        if ident in refs and (refs[ident]['source_path']!=row['path']
                              or refs[ident]['source_blob_sha']!=row['blob_sha']):
            raise ValueError('MASVS reference source drift')
        item={'id':ident,'mapping_status':row['mapping_status'],
              'relationships':[related[k] for k in sorted(related)],
              'platform_review':[{'platform':p,'publisher_context_test_ids':sorted(context[ident][p]),
                                  'applicability':'NOT_ASSESSED','device_execution':'NOT_RUN'}
                                 for p in ('android','ios','network')],
              'gap_tool':None,'verification':'NOT_VERIFIED','independent_review':'NOT_RUN'}
        if ident in gaps:
            gap=gaps[ident]
            if gap['source_blob_sha']!=row['blob_sha']:raise ValueError('MASVS gap source drift')
            script=prefix+'scripts/'+MASVS_GAP_TOOLS[ident]
            contract=prefix+'tests/test_mobile_cli_contract.py'
            if ident not in (repo_root/contract).read_text(encoding='utf-8'):
                raise ValueError('Missing named gap contract')
            item['gap_tool']={'script':script,'script_sha256':source(script),
                              'contract':contract,'contract_sha256':source(contract),
                              'scope':'BOUNDED_CONFIGURATION_OR_SYNTHETIC_OBSERVATIONS',
                              'disposition':gap['disposition'],'acceptance_plan':gap['acceptance_plan'],
                              'execution_status':'NOT_RUN','device_evidence':'NOT_RUN'}
        output.append(item)
    return {'rows':output,'relationship_count':sum(len(r['relationships']) for r in output),
            'gap_tools_bound':sum(r['gap_tool'] is not None for r in output),
            'mapping_counts':dict(sorted(Counter(r['mapping_status'] for r in output).items())),
            'publisher_context_is_not_a_mapping':True,'runtime':'NOT_RUN','independent_review':'NOT_RUN'}

def main():
    data=s.load()
    out={}
    rev=s.REVISIONS['WSTG']
    out['WSTG']=reconcile('WSTG',wstg(fetch('https://raw.githubusercontent.com/OWASP/wstg/'+rev+'/checklist/checklist.json',8_000_000)),data)
    out['WSTG']['publisher_duplicate_ids']=[r['id'] for r in out['WSTG']['rows'] if r['publisher_identity_conflict']]
    out['WSTG']['publisher_checklist_entries']=sum(r['publisher_occurrences'] for r in out['WSTG']['rows'])
    wstg_tree=json.loads(fetch_mobile_tree('WSTG','wstg',rev),object_pairs_hook=s.unique_object)
    out['WSTG']['page_inventory']=wstg_page_inventory(wstg_tree,out['WSTG'],data,lambda row:fetch(
        'https://raw.githubusercontent.com/OWASP/wstg/'+rev+'/'+row['path'],1_000_000))
    root=Path(__file__).resolve().parents[1]
    catalog=json.loads((root/'plugins/security-guardian/skills/security-guardian/references/controls.json').read_bytes(),object_pairs_hook=s.unique_object)
    out['WSTG']['procedure_worklist']=wstg_procedure_worklist(out['WSTG'],data,catalog,root)
    for name,repo in REPOS.items():
        rev=s.REVISIONS[name]
        raw=fetch_mobile_tree(name,repo,rev)
        tree=json.loads(raw,object_pairs_hook=s.unique_object)
        if tree.get('sha')!=rev:raise ValueError('Unexpected mobile publisher tree revision')
        out[name]=reconcile(name,mobile(name,tree),data)
    out['MASVS']=masvs.enrich(out['MASVS'],data,masvs.load())
    raw=require_cwe_xml_pin(cwe_xml_from_zip(fetch(CWE_URL,MAX_CWE)))
    out['CWE']=reconcile('CWE',cwe(raw),data)
    for name,inventory in out.items():
        inventory['reference_identity_review']=validate_reference_inventory(name,inventory,data)
    for name,repo in REPOS.items():
        annotate_full_mobile(name,out[name],data,lambda row:fetch(
            'https://raw.githubusercontent.com/OWASP/'+repo+'/'+s.REVISIONS[name]+'/'+row['path'],1_000_000))
    out['MASTG']['procedure_worklist']=mastg_procedure_worklist(out['MASTG'],out['MASWE'],out['MASVS'])
    out['MASVS']['platform_worklist']=masvs_platform_worklist(out['MASVS'],out['MASTG'],data,catalog,root)
    import hashlib
    out['CWE']['source_xml_sha256']=hashlib.sha256(raw).hexdigest()
    print(json.dumps({'schema_version':1,'kind':'STANDARD_IDENTITY_INVENTORIES','standards':out,
                      'independent_semantic_review':'NOT_RUN',
                      'limitations':['WSTG checklist and pinned chapter 4 Markdown page identities/headings; mobile pinned file identities and CWE Weakness elements.',
                                     'All pinned mobile pages are inspected for bounded metadata; absent/unsupported fields remain explicit. No lifecycle adjudication or test execution.',
                                     'No new mapping, project assessment, compliance or coverage guarantee.']},indent=2,sort_keys=True))
if __name__=='__main__':main()
