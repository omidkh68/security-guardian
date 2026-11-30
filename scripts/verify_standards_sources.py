#!/usr/bin/env python3
"""Source revalidation of pinned official artifacts; no publisher code executes."""
import argparse
from collections import defaultdict, Counter
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import urllib.request
import urllib.error
import http.client
import ssl
import time
import xml.etree.ElementTree as ET
import zipfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'plugins/security-guardian/skills/security-guardian/scripts'))
import security_standards as s
import security_asvs as asvs

CWE_URL='https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip'
CWE_XML_SHA256='47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d'
MAX_OWASP=8_000_000
MAX_CWE=32_000_000
REPOS={'ASVS':'ASVS','WSTG':'wstg','MASVS':'masvs','MASTG':'mastg','MASWE':'maswe'}


def groups(data):
    result=defaultdict(list)
    for ref in data['references'].values():
        if ref['standard']!='CWE':
            result[ref['standard'],ref['source_path']].append(ref)
    return result


def transient_download_error(exc):
    # TLS/authentication and other permanent failures are never retried.
    if isinstance(exc,urllib.error.HTTPError):
        return exc.code in (408,429,500,502,503,504)
    if isinstance(exc,urllib.error.URLError):
        exc=exc.reason
    if isinstance(exc,ssl.SSLError):
        return False
    return isinstance(exc,(TimeoutError,ConnectionError,http.client.RemoteDisconnected,
                           http.client.IncompleteRead))


def fetch(url,limit):
    req=urllib.request.Request(url,headers={'User-Agent':'Security-Guardian-Standards-Revalidation'})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req,timeout=20) as response:
                raw=response.read(limit+1)
        except (urllib.error.URLError,OSError,http.client.HTTPException) as exc:
            if attempt==2 or not transient_download_error(exc):
                raise
            if isinstance(exc,urllib.error.HTTPError):
                exc.close()
            print('Transient official source download failure; retry '+str(attempt+1)+'/2',
                  file=sys.stderr)
            time.sleep(2**attempt)
            continue
        if not raw or len(raw)>limit:
            raise ValueError('Official source unavailable or exceeds bound')
        return raw
    raise AssertionError('Unreachable retry state')


def cwe_xml_from_zip(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries=[x for x in archive.infolist() if Path(x.filename).name=='cwec_v5.0.xml']
        if len(entries)!=1 or entries[0].file_size>MAX_CWE or entries[0].is_dir():
            raise ValueError('Unexpected CWE 5.0 archive contents')
        with archive.open(entries[0]) as h:xml=h.read(MAX_CWE+1)
    if len(xml)>MAX_CWE:raise ValueError('CWE XML exceeds bound')
    return xml


def require_cwe_xml_pin(raw):
    if not isinstance(raw,bytes) or not raw or len(raw)>MAX_CWE or hashlib.sha256(raw).hexdigest()!=CWE_XML_SHA256:
        raise ValueError('CWE 5.0 XML source digest mismatch')
    return raw


def verify_cwe(data,raw):
    if len(raw)>MAX_CWE or b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
        raise ValueError('Unexpected CWE XML')
    tree=ET.fromstring(raw)
    if tree.attrib.get('Version')!=s.VERSIONS['CWE']:raise ValueError('Wrong CWE edition')
    weaknesses=[x for x in tree.iter() if x.tag.rsplit('}',1)[-1]=='Weakness']
    ids={x.attrib.get('ID'):x.attrib.get('Status','UNKNOWN') for x in weaknesses}
    if len(ids)!=len(weaknesses):raise ValueError('Duplicate CWE weakness identity')
    cwe={r['id'][4:] for r in data['references'].values() if r['standard']=='CWE'}
    if not cwe<=ids.keys():raise ValueError('Unknown CWE weakness')
    if any(ids[i].casefold()=='deprecated' for i in cwe):
        raise ValueError('Deprecated CWE mapping requires replacement review')
    return len(cwe)


def verify(data,read_artifact,raw_cwe):
    checked=Counter()
    for (name,path),refs in sorted(groups(data).items()):
        raw=read_artifact(name,path)
        if len(raw)>MAX_OWASP:raise ValueError('Source file exceeds bound')
        s.verify_owasp_artifact(refs,raw)
        checked[name]+=len(refs)
    checked['CWE']=verify_cwe(data,raw_cwe)
    if sum(checked.values())!=len(data['references']):
        raise ValueError('Incomplete reference verification')
    return {'status':'OFFICIAL_REFERENCE_IDS_VALIDATED','references':sum(checked.values()),
            'owasp_artifacts':len(groups(data)),'per_standard':dict(sorted(checked.items())),
            'versions':s.VERSIONS,'cwe_xml_sha256':hashlib.sha256(raw_cwe).hexdigest(),
            'semantic_equivalence':'NOT_ASSESSED','independent_human_review':'NOT_RUN'}


def asvs_review_evidence(report, source_commit):
    """Reconcile all three existing review selections against the exact inventory."""
    import re
    if not re.fullmatch(r'[0-9a-f]{40}',source_commit):
        raise ValueError('Invalid ASVS evidence source commit')
    rows=report['requirements']
    ids=[row['requirement_id'] for row in rows]
    if len(ids)!=len(set(ids)) or len(ids)!=asvs.EXPECTED_REQUIREMENTS:
        raise ValueError('Incomplete or duplicate ASVS inventory')
    plans=[]
    previous=set()
    for level in (1,2,3):
        plan=asvs.review_plan(report,level)
        expected={row['requirement_id']:row for row in rows if row['level']<=level}
        selected=plan['requirements']
        selected_ids={row['requirement_id'] for row in selected}
        excluded=set(plan['higher_level_not_selected'])
        if (len(selected_ids)!=len(selected) or selected_ids!=set(expected)
            or len(excluded)!=len(plan['higher_level_not_selected'])
            or excluded!=set(ids)-selected_ids or not previous<=selected_ids
            or plan['selected_requirements']!=len(selected)
            or plan['partial']!=sum(row['mapping_status']=='PARTIAL' for row in selected)
            or plan['unmapped']!=sum(row['mapping_status']=='UNMAPPED' for row in selected)
            or plan['partial']+plan['unmapped']!=len(selected)
            or plan['assurance_level']!='NOT_ASSESSED' or plan['independent_review']!='NOT_RUN'):
            raise ValueError('ASVS cumulative selection mismatch')
        for row in selected:
            original=expected[row['requirement_id']]
            if (any(row[k]!=original[k] for k in ('level','chapter','mapping_status','controls'))
                or row['applicability']!='NOT_ASSESSED' or row['verification']!='NOT_VERIFIED'
                or row['next_action']!=('REVIEW_MAPPING_AND_APPLICABILITY' if row['controls'] else 'REVIEW_CATALOG_GAP_AND_APPLICABILITY')):
                raise ValueError('ASVS review row mismatch')
        previous=selected_ids
        plans.append(plan)
    return {'schema_version':1,'kind':'ASVS_CUMULATIVE_REVIEW_EVIDENCE',
            'source_commit':source_commit,'publisher_revision':report['source_revision'],
            'publisher_blob_sha':report['source_blob_sha'],'crosswalk_version':report['crosswalk_version'],
            'inventory_sha256':hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'plans':plans,'assurance_level':'NOT_ASSESSED','independent_review':'NOT_RUN',
            'runtime':'NOT_RUN'}


def asvs_relationship_worklist(report,crosswalk,catalog,repo_root):
    """Bind every existing advisory link to its rationale and handbook procedure."""
    import re
    controls={c['id']:c for c in catalog['controls']}
    if len(controls)!=len(catalog['controls']):
        raise ValueError('Duplicate handbook control')
    if report['crosswalk_version']!=crosswalk['crosswalk_version']:
        raise ValueError('ASVS crosswalk edition drift')
    links=defaultdict(dict)
    for control in crosswalk['controls']:
        for mapping in control['mappings']:
            if not mapping['reference'].startswith('ASVS:'):continue
            ident=mapping['reference'].split(':',1)[1]
            cid=control['control_id']
            if cid in links[ident] or mapping['relationship']!='PARTIAL_REQUIREMENT':
                raise ValueError('Invalid ASVS relationship')
            rationale=mapping['rationale']
            if (not isinstance(rationale,str) or not rationale.strip() or len(rationale)>2000
                or mapping['applicability']!='WEB_OR_API_WHERE_RELEVANT'):
                raise ValueError('Invalid ASVS rationale/applicability')
            book=controls[cid]
            if not re.fullmatch(r'[a-z0-9-]+',book['playbook']):
                raise ValueError('Invalid handbook playbook')
            path='plugins/security-guardian/skills/security-guardian/references/playbooks/'+book['playbook']+'.md'
            if not (repo_root/path).is_file():
                raise ValueError('Missing handbook playbook')
            links[ident][cid]={'control_id':cid,'relationship':'PARTIAL_REQUIREMENT',
                               'rationale':rationale,'applicability_hint':mapping['applicability'],
                               'playbook':path,'verification':'NOT_VERIFIED'}
    rows=report['requirements']
    ids={r['requirement_id'] for r in rows}
    if len(ids)!=len(rows) or not set(links)<=ids:
        raise ValueError('Incomplete ASVS relationship inventory')
    result=[]
    for row in rows:
        ident=row['requirement_id']
        related=links.get(ident,{})
        expected=[(m['control_id'],m['relationship']) for m in row['controls']]
        if (sorted(expected)!=sorted((cid,'PARTIAL_REQUIREMENT') for cid in related)
            or row['mapping_status']!=('PARTIAL' if related else 'UNMAPPED')):
            raise ValueError('ASVS relationship inventory drift')
        result.append({'requirement_id':ident,'mapping_status':row['mapping_status'],
                       'relationships':[related[k] for k in sorted(related)],
                       'project_applicability':'NOT_ASSESSED','verification':'NOT_VERIFIED'})
    return {'rows':result,'relationship_count':sum(len(r['relationships']) for r in result),
            'semantic_review':'NOT_RUN','independent_review':'NOT_RUN','runtime':'NOT_RUN'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-dir',type=Path)
    p.add_argument('--cwe-xml',type=Path)
    p.add_argument('--fetch-official',action='store_true',help='Explicit pinned public publisher source retrieval')
    p.add_argument('--asvs-inventory-output',type=Path,help='Write separate pinned ASVS inventory after successful official validation')
    p.add_argument('--asvs-review-evidence-output',type=Path,help='Write cumulative review plans from the verified inventory')
    p.add_argument('--source-commit',help='Repository checkout SHA for review evidence')
    a=p.parse_args()
    if bool(a.asvs_review_evidence_output)!=bool(a.source_commit) or (a.asvs_review_evidence_output and not a.asvs_inventory_output):
        p.error('Review evidence requires inventory output and source commit')
    if a.fetch_official and (a.source_dir or a.cwe_xml) or not a.fetch_official and not (a.source_dir and a.cwe_xml):
        p.error('Choose --fetch-official or both local artifact inputs')
    data=s.load()
    if a.fetch_official:
        def read_artifact(name,path):
            rev=data['sources'][name]['revision']
            return fetch(f'https://raw.githubusercontent.com/OWASP/{REPOS[name]}/{rev}/{path}',MAX_OWASP)
        raw_cwe=cwe_xml_from_zip(fetch(CWE_URL,MAX_CWE))
    else:
        def read_artifact(name,path):
            with (a.source_dir/name/path).open('rb') as h:return h.read(MAX_OWASP+1)
        with a.cwe_xml.open('rb') as h:raw_cwe=h.read(MAX_CWE+1)
    require_cwe_xml_pin(raw_cwe)
    captured={}
    def read_verified_artifact(name,path):
        raw=read_artifact(name,path)
        if name=='ASVS' and path==asvs.SOURCE_PATH:
            captured['asvs']=raw
        return raw
    result=verify(data,read_verified_artifact,raw_cwe)
    if a.asvs_inventory_output:
        report=asvs.inventory(data,captured['asvs'])
        # Exclusive creation prevents accidentally replacing an existing report.
        with a.asvs_inventory_output.open('x',encoding='utf-8') as h:
            json.dump(report,h,indent=2,sort_keys=True)
            h.write('\n')
        result['asvs_inventory_totals']=report['totals']
        if a.asvs_review_evidence_output:
            evidence=asvs_review_evidence(report,a.source_commit)
            root=Path(__file__).resolve().parents[1]
            catalog=json.loads((root/'plugins/security-guardian/skills/security-guardian/references/controls.json').read_bytes(),object_pairs_hook=s.unique_object)
            evidence['relationship_worklist']=asvs_relationship_worklist(report,data,catalog,root)
            with a.asvs_review_evidence_output.open('x',encoding='utf-8') as h:
                json.dump(evidence,h,indent=2,sort_keys=True)
                h.write('\n')
            result['asvs_review_plan_counts']={str(p['target_review_level']):p['selected_requirements'] for p in evidence['plans']}
    print(json.dumps(result,indent=2,sort_keys=True))

if __name__=='__main__':main()
