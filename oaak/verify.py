import argparse
import hashlib
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse


WORKFLOW_PATH = '.github/workflows/ci.yml'
PREDICATE_TYPE = 'https://slsa.dev/provenance/v1'
AUTHORIZED_REPOSITORY = 'jensem84/oaak-independent'
AUTHORIZED_BRANCH = 'oaak-development'


def _digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _validate_local_cross_references(manifest, evidence_path, execution_metadata_path, junit_path):
    try:
        rows = [
            json.loads(line)
            for line in Path(evidence_path).read_text().splitlines()
            if line.strip()
        ]
        metadata = json.loads(Path(execution_metadata_path).read_text())
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError, json.JSONDecodeError) as error:
        raise ValueError('evidence, execution metadata, or JUnit results are unreadable') from error
    if not rows:
        raise ValueError('scenario evidence is empty')
    scenario_ids = [row.get('scenario') for row in rows]
    if (
        any(not isinstance(value, str) or not value for value in scenario_ids)
        or len(set(scenario_ids)) != len(scenario_ids)
        or any(row.get('passed') is not True or row.get('expected') != row.get('observed') for row in rows)
    ):
        raise ValueError('scenario evidence contains duplicate IDs or failed results')
    run_ids = {row.get('run_id') for row in rows}
    if run_ids != {manifest.get('run_id')} or metadata.get('source_commit') != manifest.get('source_commit'):
        raise ValueError('manifest run/source identity does not match local evidence metadata')
    execution_fields = (
        'workflow_run_id',
        'workflow_run_attempt',
        'workflow_ref',
        'workflow_sha',
        'branch',
        'event_name',
        'python_version',
        'dependency_versions',
        'started_at',
        'completed_at',
    )
    manifest_execution = {
        'workflow_run_id': manifest.get('workflow_run_id'),
        'workflow_run_attempt': str(manifest.get('workflow_run_attempt')),
        'workflow_ref': manifest.get('workflow_ref'),
        'workflow_sha': manifest.get('workflow_sha'),
        'branch': manifest.get('branch'),
        'event_name': manifest.get('event_name'),
        'python_version': manifest.get('python_version'),
        'dependency_versions': manifest.get('dependency_versions'),
        'started_at': manifest.get('execution_started_at'),
        'completed_at': manifest.get('execution_completed_at'),
    }
    if any(metadata.get(field) != manifest_execution[field] for field in execution_fields):
        raise ValueError('manifest execution context does not match execution metadata')
    cases = list(root.iter('testcase'))
    if not cases or any(
        case.find(tag) is not None
        for case in cases
        for tag in ('failure', 'error', 'skipped')
    ):
        raise ValueError('JUnit results are empty or contain failures, errors, or skipped tests')
    if len(cases) != manifest.get('tests_passed'):
        raise ValueError('manifest test count does not match JUnit results')
    if len(rows) != manifest.get('scenarios_matched'):
        raise ValueError('manifest scenario count does not match scenario evidence')
    try:
        started = datetime.fromisoformat(metadata['started_at'].replace('Z', '+00:00'))
        completed = datetime.fromisoformat(metadata['completed_at'].replace('Z', '+00:00'))
        evidence_times = [
            datetime.fromisoformat(row['executed_at'].replace('Z', '+00:00'))
            for row in rows
        ]
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError('execution timestamps are missing or malformed') from error
    if (
        started.tzinfo is None
        or completed.tzinfo is None
        or completed < started
        or any(timestamp.tzinfo is None or not started <= timestamp <= completed for timestamp in evidence_times)
    ):
        raise ValueError('evidence timestamps fall outside the execution interval')


def _validate_trust_inputs(repository, commit, branch, signer_workflow):
    if not re.fullmatch(r'[^/]+/[^/]+', repository or ''):
        raise ValueError('expected repository must be owner/name')
    if repository != AUTHORIZED_REPOSITORY:
        raise ValueError('expected repository is outside the approved verification policy')
    if not re.fullmatch(r'[0-9a-f]{40}', commit or ''):
        raise ValueError('expected source commit must be a full lowercase Git SHA')
    if not re.fullmatch(r'[A-Za-z0-9._/-]+', branch or ''):
        raise ValueError('expected source branch is invalid')
    if branch != AUTHORIZED_BRANCH:
        raise ValueError('expected source branch is outside the approved verification policy')
    expected_workflow = f'{repository}/{WORKFLOW_PATH}'
    if signer_workflow != expected_workflow:
        raise ValueError('signer workflow must be supplied as the trusted repository workflow')


def _verified_subjects(stdout, artifact_digest):
    try:
        results = json.loads(stdout)
    except (TypeError, json.JSONDecodeError) as error:
        raise ValueError('gh attestation verify returned invalid JSON') from error
    if isinstance(results, dict):
        results = [results]
    if not isinstance(results, list) or not results:
        raise ValueError('gh attestation verify returned no verified attestations')
    found = False
    for result in results:
        verification = result.get('verificationResult', result.get('verification_result'))
        if not isinstance(verification, dict):
            raise ValueError('gh output omitted verification result')
        statement = verification.get('statement')
        if not isinstance(statement, dict) or statement.get('predicateType') != PREDICATE_TYPE:
            raise ValueError('verified attestation has an unexpected predicate type')
        subjects = statement.get('subject')
        if not isinstance(subjects, list):
            raise ValueError('verified attestation omitted subject digests')
        found = found or any(
            isinstance(subject, dict)
            and subject.get('digest', {}).get('sha256') == artifact_digest
            for subject in subjects
        )
    if not found:
        raise ValueError('verified attestation does not cover the expected artifact digest')
    return len(results)


def _verify_one(
    artifact_path,
    repository,
    commit,
    branch,
    signer_workflow,
    command='gh',
    run=subprocess.run,
):
    identity = (
        f'https://github.com/{repository}/{WORKFLOW_PATH}'
        f'@refs/heads/{branch}'
    )
    args = [
        command,
        'attestation',
        'verify',
        str(artifact_path),
        '--repo',
        repository,
        '--signer-workflow',
        signer_workflow,
        '--cert-identity',
        identity,
        '--source-digest',
        commit,
        '--source-ref',
        f'refs/heads/{branch}',
        '--predicate-type',
        PREDICATE_TYPE,
        '--format',
        'json',
    ]
    try:
        result = run(args, check=False, capture_output=True, text=True)
    except FileNotFoundError as error:
        raise RuntimeError('GitHub CLI is unavailable; cryptographic verification failed closed') from error
    if result.returncode:
        raise RuntimeError(
            f'GitHub attestation verification failed for {artifact_path}: '
            f'{result.stderr.strip()}'
        )
    return _verified_subjects(result.stdout, _digest(artifact_path))


def verify_attestations(
    evidence_path,
    manifest_path,
    execution_metadata_path,
    pytest_results_path,
    *,
    expected_repository,
    expected_commit,
    expected_branch,
    expected_signer_workflow,
    expected_run_attestation_reference,
    command='gh',
    run=subprocess.run,
):
    _validate_trust_inputs(
        expected_repository,
        expected_commit,
        expected_branch,
        expected_signer_workflow,
    )
    if not expected_run_attestation_reference:
        raise ValueError('expected run evidence attestation reference is required')
    reference = urlparse(expected_run_attestation_reference)
    if (
        reference.scheme != 'https'
        or reference.netloc != 'github.com'
        or not re.fullmatch(
            rf'/{re.escape(expected_repository)}/attestations/[0-9]+',
            reference.path,
        )
        or reference.query
        or reference.fragment
    ):
        raise ValueError('expected run evidence attestation reference is malformed')

    manifest = json.loads(Path(manifest_path).read_text())
    if manifest.get('repository') != expected_repository:
        raise ValueError('manifest repository does not match independently supplied trust')
    if manifest.get('source_commit') != expected_commit:
        raise ValueError('manifest source commit does not match independently supplied trust')
    if manifest.get('branch') != expected_branch:
        raise ValueError('manifest branch does not match independently supplied trust')
    expected_ref = (
        f'{expected_repository}/{WORKFLOW_PATH}@refs/heads/{expected_branch}'
    )
    if manifest.get('workflow_ref') != expected_ref:
        raise ValueError('manifest workflow ref does not match trusted signer identity')
    if manifest.get('workflow_sha') != expected_commit:
        raise ValueError('manifest workflow SHA does not match independently supplied trust')
    if manifest.get('event_name') != 'push':
        raise ValueError('manifest does not claim an authorized push execution')
    if manifest.get('attestation_reference') != expected_run_attestation_reference:
        raise ValueError('manifest run attestation reference does not match supplied reference')
    evidence_digest = _digest(evidence_path)
    if manifest.get('evidence_sha256') != evidence_digest:
        raise ValueError('manifest does not bind the supplied run evidence digest')
    if manifest.get('execution_metadata_sha256') != _digest(execution_metadata_path):
        raise ValueError('manifest does not bind the supplied execution metadata digest')
    if manifest.get('pytest_results_sha256') != _digest(pytest_results_path):
        raise ValueError('manifest does not bind the supplied pytest results digest')
    _validate_local_cross_references(
        manifest,
        evidence_path,
        execution_metadata_path,
        pytest_results_path,
    )

    evidence_attestations = _verify_one(
        evidence_path,
        expected_repository,
        expected_commit,
        expected_branch,
        expected_signer_workflow,
        command,
        run,
    )
    manifest_attestations = _verify_one(
        manifest_path,
        expected_repository,
        expected_commit,
        expected_branch,
        expected_signer_workflow,
        command,
        run,
    )
    return {
        'evidence_sha256': evidence_digest,
        'manifest_sha256': _digest(manifest_path),
        'execution_metadata_sha256': _digest(execution_metadata_path),
        'pytest_results_sha256': _digest(pytest_results_path),
        'evidence_attestations_verified': evidence_attestations,
        'manifest_attestations_verified': manifest_attestations,
        'run_attestation_reference': expected_run_attestation_reference,
        'verification': 'cryptographic verification performed by gh attestation verify',
    }


def main():
    parser = argparse.ArgumentParser(
        description='Cryptographically verify OAAK evidence; trust inputs must come independently.'
    )
    parser.add_argument('evidence')
    parser.add_argument('manifest')
    parser.add_argument('execution_metadata')
    parser.add_argument('pytest_results')
    parser.add_argument('--repo', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--branch', required=True)
    parser.add_argument('--signer-workflow', required=True)
    parser.add_argument('--run-attestation-reference', required=True)
    args = parser.parse_args()
    result = verify_attestations(
        args.evidence,
        args.manifest,
        args.execution_metadata,
        args.pytest_results,
        expected_repository=args.repo,
        expected_commit=args.commit,
        expected_branch=args.branch,
        expected_signer_workflow=args.signer_workflow,
        expected_run_attestation_reference=args.run_attestation_reference,
    )
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
