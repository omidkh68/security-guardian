#!/usr/bin/env python3
"""Reconcile a non-publishing stable-package candidate; caller verifies signatures/schemas."""
import hashlib
import json
import re
import sys
from pathlib import Path
from verify_preview_provenance import bind_statement,bounded_json
from verify_sbom_preview import archive_inventory,validate_release_receipt,validate_sbom_identity

def reconcile(archive,receipt_raw,spdx_raw,cdx_raw,sbom_raw,verification_raw,sha,run_id,version):
    if not re.fullmatch(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)',version):
        raise ValueError('Expected stable candidate version')
    if tuple(map(int,version.split('.')[:2]))<(1,3):
        raise ValueError('Expected first-release-or-later candidate')
    name='omidkh68-security-guardian-'+version+'.tgz'
    if archive.name!=name:raise ValueError('Unexpected tarball name')
    digest=lambda raw:hashlib.sha256(raw).hexdigest()
    artifact=digest(archive.read_bytes())
    manifest,inventory=archive_inventory(archive)
    receipt=bounded_json(receipt_raw)
    validate_release_receipt(receipt,archive,manifest,inventory,version,sha)
    required={'schema_version':1,'tarball':name,'runtime_files':receipt.get('runtime_files'),
              'smoke':'OFFLINE_INSTALL_UPGRADE_RECOVERY_DISCOVERY_PARTIAL_REPORT',
              'native_agent_verification':'NOT_RUN','registry_publication':'NOT_PERFORMED'}
    if any(receipt.get(k)!=v for k,v in required.items() if k!='runtime_files'):
        raise ValueError('Unexpected smoke evidence scope')
    # The current writer accepts runtime_files in metadata, not in the receipt.
    identity=validate_sbom_identity(manifest,bounded_json(spdx_raw),bounded_json(cdx_raw))
    sbom=bounded_json(sbom_raw)
    fields={'kind':'TESTED_RELEASE_SBOM_EVIDENCE','package':manifest['name'],'version':version,
            'source_commit':sha,'tested_artifact_receipt_sha256':digest(receipt_raw),
            'tarball_sha256':artifact,'spdx_sha256':digest(spdx_raw),'cyclonedx_sha256':digest(cdx_raw),
            'schemas':'VALIDATED','dependency_scope':'NPM_PACKAGE_ONLY','semantic_validation':identity,
            'declared_package_license':manifest['license'],'shipped_file_inventory':inventory}
    if not isinstance(sbom,dict) or any(sbom.get(k)!=v for k,v in fields.items()):
        raise ValueError('SBOM evidence differs from exact candidate')
    bind_statement(bounded_json(verification_raw),artifact,sha,run_id,
                   workflow='.github/workflows/npm-publish.yml',subject=name)
    return {'schema_version':1,'kind':'RELEASE_CANDIDATE_EVIDENCE','repository':'omidkh68/security-guardian',
            'version':version,'source_commit':sha,'source_ref':'refs/heads/main','workflow_run_id':run_id,
            'tarball':name,'artifact_sha256':artifact,'receipt_sha256':digest(receipt_raw),
            'spdx_sha256':fields['spdx_sha256'],'cyclonedx_sha256':fields['cyclonedx_sha256'],
            'sbom_evidence_sha256':digest(sbom_raw),'verification_sha256':digest(verification_raw),
            'file_count':inventory['file_count'],'statement_binding':'MATCHED',
            'signature_verification':'NOT_PERFORMED_BY_BINDING_HELPER',
            'independent_review':'NOT_RUN','slsa_level':'NOT_ASSESSED','publication':'NOT_PERFORMED'}

if __name__=='__main__':
    archive,sbom_dir,verification,sha,run_id,version=sys.argv[1:]
    archive,sbom_dir,verification=Path(archive),Path(sbom_dir),Path(verification)
    result=reconcile(archive,(archive.parent/'tested-artifact.json').read_bytes(),
        (sbom_dir/'spdx-sbom.json').read_bytes(),(sbom_dir/'cyclonedx-sbom.json').read_bytes(),
        (sbom_dir/'sbom-evidence.json').read_bytes(),verification.read_bytes(),sha,run_id,version)
    print(json.dumps(result,indent=2,sort_keys=True))
