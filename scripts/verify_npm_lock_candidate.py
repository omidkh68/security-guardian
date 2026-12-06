#!/usr/bin/env python3
"""Review-only bounded npm lock inventory for CI fixtures, not publisher attestation."""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit, unquote

def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key]=value
    return result

def parse(raw):
    if len(raw)>8_000_000:
        raise ValueError('Lock evidence exceeds size bound')
    return json.loads(raw,object_pairs_hook=unique)

NAME=r'(?:@[a-z0-9._-]+/)?[a-z0-9._-]+'
VERSION=r'[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?'
PATH=re.compile(r'(?:node_modules/'+NAME+r'/)*node_modules/'+NAME)

# Exact platform aliases observed in Codex 0.169.0 candidate evidence.
CODEX='@openai/codex'
CODEX_VERSION='0.169.0'
CODEX_PLATFORMS={f'{os}-{arch}' for os in ('darwin','linux','win32') for arch in ('arm64','x64')}
CODEX_ALIASES={f'{CODEX}-{platform}': f'{CODEX_VERSION}-{platform}' for platform in CODEX_PLATFORMS}

def validate(manifest_raw,lock_raw):
    manifest,lock=parse(manifest_raw),parse(lock_raw)
    if manifest.get('private') is not True or lock.get('lockfileVersion')!=3:
        raise ValueError('Expected private manifest and npm lock v3')
    if any(manifest.get(k) for k in ('scripts','workspaces','devDependencies','optionalDependencies','peerDependencies','bundledDependencies','bundleDependencies','overrides')):
        raise ValueError('Unexpected candidate manifest scope')
    dependencies=manifest.get('dependencies')
    if not isinstance(dependencies,dict) or not dependencies or any(
        not re.fullmatch(NAME,name) or not re.fullmatch(VERSION,version)
        for name,version in dependencies.items()):
        raise ValueError('Direct versions must be exact')
    packages=lock['packages']
    if not isinstance(packages,dict) or not 2<=len(packages)<=2000:
        raise ValueError('Invalid package inventory size')
    root=packages['']
    for key in ('name','version'):
        if lock.get(key)!=manifest[key] or root.get(key)!=manifest[key]:
            raise ValueError('Lock root identity mismatch')
    if root.get('dependencies')!=dependencies or any(root.get(k) for k in
        ('devDependencies','optionalDependencies','peerDependencies','workspaces','hasInstallScript')):
        raise ValueError('Lock root scope mismatch')
    rows=[]
    for path,row in sorted(packages.items()):
        if path=='':
            continue
        if not PATH.fullmatch(path) or any(part in ('.','..') for part in path.split('/')):
            raise ValueError('Unsafe package path')
        if row.get('link') or row.get('inBundle') or not re.fullmatch(VERSION,row.get('version','')):
            raise ValueError('Unsupported lock entry')
        name=path.rsplit('node_modules/',1)[1]
        target=row.get('name',name)
        if target!=name or name in CODEX_ALIASES:
            parent=packages.get('node_modules/'+CODEX,{})
            expected=CODEX_ALIASES.get(name)
            if (dependencies!={CODEX:CODEX_VERSION} or path!='node_modules/'+name
                or not expected or target!=CODEX or row['version']!=expected
                or row.get('optional') is not True or parent.get('version')!=CODEX_VERSION
                or parent.get('name',CODEX)!=CODEX
                or parent.get('optionalDependencies',{}).get(name)!=f'npm:{CODEX}@{expected}'):
                raise ValueError('Alias package requires separate review')
            name=target
        url=row.get('resolved','')
        parsed=urlsplit(url)
        if (parsed.scheme!='https' or parsed.netloc!='registry.npmjs.org'
            or parsed.query or parsed.fragment or '%' in unquote(parsed.path)
            or unquote(parsed.path)!=f'/{name}/-/{name.rsplit("/",1)[-1]}-{row["version"]}.tgz'):
            raise ValueError('Noncanonical npm registry tarball')
        integrity=row.get('integrity','')
        if not integrity.startswith('sha512-'):
            raise ValueError('Expected SHA512 integrity')
        try:
            digest=base64.b64decode(integrity[7:],validate=True)
        except (ValueError,binascii.Error):
            raise ValueError('Invalid integrity encoding') from None
        if len(digest)!=64 or base64.b64encode(digest).decode()!=integrity[7:]:
            raise ValueError('Invalid SHA512 integrity length or encoding')
        rows.append({'path':path,'name':name,'version':row['version'],'resolved':url,'integrity':integrity,
                     'optional':row.get('optional') is True,'has_install_script':row.get('hasInstallScript') is True})
    for name,version in dependencies.items():
        if packages.get('node_modules/'+name,{}).get('version')!=version:
            raise ValueError('Direct dependency version drift')
    return {'schema_version':1,'kind':'NPM_CI_LOCK_CANDIDATE','status':'REVIEW_REQUIRED',
            'manifest_sha256':hashlib.sha256(manifest_raw).hexdigest(),
            'lock_sha256':hashlib.sha256(lock_raw).hexdigest(),
            'package_count':len(rows),'packages':rows,'publisher_signature':'NOT_VERIFIED',
            'production_dependency_change':False,'promotion':'NOT_PERFORMED'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    p.add_argument('output',type=Path)
    a=p.parse_args()
    report=validate((a.directory/'package.json').read_bytes(),(a.directory/'package-lock.json').read_bytes())
    with a.output.open('x',encoding='utf-8') as h:
        json.dump(report,h,indent=2,sort_keys=True)
    print('REVIEW_REQUIRED: '+str(report['package_count'])+' locked registry entries')

if __name__=='__main__':main()
