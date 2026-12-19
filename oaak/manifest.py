import hashlib
import json
import os
import re
import subprocess
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from .execution import DEPENDENCIES, EXECUTION_FIELDS
from .runner import BASELINE


AUTHORIZED_REPOSITORY = 'jensem84/oaak-independent'
AUTHORIZED_BRANCH = 'oaak-development'
WORKFLOW_PATH = '.github/workflows/ci.yml'
SOURCE_FILES = {
    'scenarios/policy.json': 'scenarios/policy.json',
    'scenarios/cases.json': 'scenarios/cases.json',
    'oaak/engine.py': 'oaak/engine.py',
    'oaak/runner.py': 'oaak/runner.py',
    'oaak/manifest.py': 'oaak/manifest.py',
    'oaak/execution.py': 'oaak/execution.py',
    'oaak/verify.py': 'oaak/verify.py',
    'tests/test_engine.py': 'tests/test_engine.py',
    '.github/workflows/ci.yml': '.github/workflows/ci.yml',
}
SCENARIO_COUNT_KEY = 'scenarios_matched'


def _sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path):
    return _sha256_bytes(Path(path).read_bytes())


def _parse_utc(value, name):
    if not isinstance(value, str):
        raise ValueError(f'{name} must be an ISO-8601 UTC timestamp')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as error:
        raise ValueError(f'{name} must be an ISO-8601 UTC timestamp') from error
    if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError(f'{name} must include a UTC timezone')
    return parsed.astimezone(timezone.utc)


def _passed_test_count(junit_path):
    root = ET.parse(junit_path).getroot()
    cases = list(root.iter('testcase'))
    if not cases:
        raise ValueError('pytest results contain no test cases')
    if any(
        case.find(tag) is not None
        for case in cases
        for tag in ('failure', 'error', 'skipped')
    ):
        raise ValueError('pytest results contain failures, errors, or skipped tests')
    return len(cases)


def _load_execution_metadata(path):
    metadata_bytes = Path(path).read_bytes()
    metadata = json.loads(metadata_bytes)
    if metadata.get('schema_version') != '1.0':
        raise ValueError('unsupported execution metadata schema')
    for field in EXECUTION_FIELDS:
        if not isinstance(metadata.get(field), str) or not metadata[field]:
            raise ValueError(f'execution metadata missing {field}')
    if metadata['repository'] != AUTHORIZED_REPOSITORY:
        raise ValueError('execution metadata repository is not authorized')
    if metadata['branch'] != AUTHORIZED_BRANCH or metadata['event_name'] != 'push':
        raise ValueError('signed execution evidence requires an authorized branch push')
    if not re.fullmatch(r'[0-9a-f]{40}', metadata['source_commit']):
        raise ValueError('invalid execution source commit')
    if metadata['workflow_sha'] != metadata['source_commit']:
        raise ValueError('workflow SHA does not match the source commit')
    if not re.fullmatch(r'[0-9]+', metadata['workflow_run_id']):
        raise ValueError('invalid workflow run ID')
    if not re.fullmatch(r'[1-9][0-9]*', metadata['workflow_run_attempt']):
        raise ValueError('invalid workflow run attempt')
    expected_ref = (
        f"{metadata['repository']}/{WORKFLOW_PATH}"
        f"@refs/heads/{AUTHORIZED_BRANCH}"
    )
    if metadata['workflow_ref'] != expected_ref:
        raise ValueError('workflow ref does not identify the authorized workflow')
    python_version = metadata.get('python_version')
    dependencies = metadata.get('dependency_versions')
    if not isinstance(python_version, str) or not isinstance(dependencies, dict):
        raise ValueError('execution environment versions are missing')
    if set(dependencies) != set(DEPENDENCIES) or not all(
        isinstance(value, str) and value for value in dependencies.values()
    ):
        raise ValueError('execution dependency versions are incomplete')
    if not all(isinstance(value, str) and value for value in dependencies.values()):
        raise ValueError('execution dependency versions are invalid')
    started = _parse_utc(metadata.get('started_at'), 'execution started_at')
    completed = _parse_utc(metadata.get('completed_at'), 'execution completed_at')
    if completed < started:
        raise ValueError('execution completion predates execution start')
    return metadata, metadata_bytes, started, completed


def _validate_scenarios(evidence_records, case_path, started, completed):
    definitions = json.loads(Path(case_path).read_text())
    if not isinstance(definitions, list) or not definitions:
        raise ValueError('authoritative scenarios must be a nonempty list')
    definition_ids = [case.get('id') for case in definitions]
    if any(not isinstance(scenario_id, str) or not scenario_id for scenario_id in definition_ids):
        raise ValueError('authoritative scenario IDs must be nonempty strings')
    if len(set(definition_ids)) != len(definition_ids):
        raise ValueError('authoritative scenario IDs must be unique')
    records_by_id = {}
    for record in evidence_records:
        scenario_id = record.get('scenario')
        if not isinstance(scenario_id, str) or not scenario_id:
            raise ValueError('evidence scenario IDs must be nonempty strings')
        if scenario_id in records_by_id:
            raise ValueError(f'duplicate scenario ID in evidence: {scenario_id}')
        records_by_id[scenario_id] = record
    if set(records_by_id) != set(definition_ids):
        missing = sorted(set(definition_ids) - set(records_by_id))
        unexpected = sorted(set(records_by_id) - set(definition_ids))
        raise ValueError(f'scenario coverage mismatch; missing={missing}, unexpected={unexpected}')

    for case in definitions:
        record = records_by_id[case['id']]
        expected = case.get('expected')
        if record.get('expected') != expected:
            raise ValueError(f"scenario {case['id']}: expected decision differs from source")
        if record.get('observed') != expected or record.get('passed') is not True:
            raise ValueError(f"scenario {case['id']}: recorded outcome does not match source")
        evaluation_value = case.get('now', BASELINE)
        try:
            evaluation_time = datetime.fromisoformat(evaluation_value)
        except (TypeError, ValueError) as error:
            raise ValueError(f"scenario {case['id']}: invalid authoritative evaluation time") from error
        if evaluation_time.tzinfo is None:
            raise ValueError(f"scenario {case['id']}: authoritative evaluation time needs timezone")
        try:
            recorded_evaluation = datetime.fromisoformat(record['evaluation_time'])
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"scenario {case['id']}: invalid recorded evaluation time") from error
        if recorded_evaluation.tzinfo is None or recorded_evaluation != evaluation_time:
            raise ValueError(f"scenario {case['id']}: evaluation time differs from source")
        actual_timestamp = _parse_utc(record.get('executed_at'), 'evidence executed_at')
        if not started <= actual_timestamp <= completed:
            raise ValueError('evidence timestamp falls outside the execution interval')
    return len(definitions)


def _validate_context(metadata, expected):
    for key in EXECUTION_FIELDS:
        if expected.get(key) != metadata.get(key):
            raise ValueError(f'execution metadata {key} does not match trusted workflow context')


def _validate_clean_source_tree():
    try:
        status = subprocess.run(
            ['git', 'status', '--porcelain', '--untracked-files=all', '--', '.', ':!evidence'],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise ValueError('cannot verify source worktree cleanliness') from error
    if status.strip():
        raise ValueError('source worktree differs from the attested commit')


def _build_manifest(
    evidence_path,
    junit_path,
    execution_metadata_path,
    expected_context,
    require_clean_tree,
):
    metadata, metadata_bytes, started, completed = _load_execution_metadata(
        execution_metadata_path
    )
    _validate_context(metadata, expected_context)
    try:
        head = subprocess.run(
            ['git', 'rev-parse', 'HEAD'],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise ValueError('cannot verify checked-out source commit') from error
    if head != metadata['source_commit']:
        raise ValueError('checked-out source commit differs from execution metadata')
    if require_clean_tree:
        _validate_clean_source_tree()

    evidence_bytes = Path(evidence_path).read_bytes()
    evidence_records = [
        json.loads(line) for line in evidence_bytes.splitlines() if line.strip()
    ]
    if not evidence_records:
        raise ValueError('evidence must contain at least one record')
    run_ids = {record.get('run_id') for record in evidence_records}
    if len(run_ids) != 1 or not isinstance(next(iter(run_ids)), str):
        raise ValueError('evidence records must share one run ID')
    execution_timestamps = {record.get('executed_at') for record in evidence_records}
    if len(execution_timestamps) != 1:
        raise ValueError('evidence records must share one actual execution timestamp')
    try:
        canonical_run_id = str(uuid.UUID(next(iter(run_ids))))
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError('evidence run ID must be a canonical UUID') from error
    if canonical_run_id != next(iter(run_ids)):
        raise ValueError('evidence run ID must be a canonical UUID')

    matched_scenarios = _validate_scenarios(
        evidence_records,
        'scenarios/cases.json',
        started,
        completed,
    )
    fingerprints = {name: _sha256_file(path) for name, path in SOURCE_FILES.items()}
    record_fingerprint_fields = {
        'policy_sha256': 'scenarios/policy.json',
        'cases_sha256': 'scenarios/cases.json',
        'engine_sha256': 'oaak/engine.py',
    }
    for record in evidence_records:
        for field, name in record_fingerprint_fields.items():
            if record.get(field) != fingerprints[name]:
                raise ValueError(f'evidence fingerprint mismatch: {name}')

    pytest_results_path = Path(junit_path)
    return {
        'schema_version': '3.0',
        **{key: metadata[key] for key in EXECUTION_FIELDS},
        'run_id': canonical_run_id,
        'execution_started_at': metadata['started_at'],
        'execution_completed_at': metadata['completed_at'],
        'python_version': metadata['python_version'],
        'pytest_version': metadata['dependency_versions']['pytest'],
        'dependency_versions': metadata['dependency_versions'],
        'source_fingerprints': fingerprints,
        'execution_metadata_sha256': _sha256_bytes(metadata_bytes),
        'pytest_results_sha256': _sha256_file(pytest_results_path),
        'evidence_sha256': _sha256_bytes(evidence_bytes),
        'tests_passed': _passed_test_count(pytest_results_path),
        SCENARIO_COUNT_KEY: matched_scenarios,
        'attestation_reference': None,
    }


def _build_expected_context_from_environment():
    mapping = {
        'repository': 'GITHUB_REPOSITORY',
        'source_commit': 'GITHUB_SHA',
        'workflow_run_id': 'GITHUB_RUN_ID',
        'workflow_run_attempt': 'GITHUB_RUN_ATTEMPT',
        'workflow_ref': 'GITHUB_WORKFLOW_REF',
        'workflow_sha': 'GITHUB_WORKFLOW_SHA',
        'branch': 'GITHUB_REF_NAME',
        'event_name': 'GITHUB_EVENT_NAME',
    }
    return {field: os.environ[key] for field, key in mapping.items()}


def create_manifest(
    evidence_path,
    junit_path,
    execution_metadata_path,
    attestation_reference,
    *,
    expected_context=None,
    output_path='evidence/manifest.json',
    require_clean_tree=True,
):
    if not isinstance(attestation_reference, str) or not attestation_reference:
        raise ValueError('run.jsonl attestation reference is required')
    reference = urlparse(attestation_reference)
    if (
        reference.scheme != 'https'
        or reference.netloc != 'github.com'
        or not re.fullmatch(
            rf'/{re.escape(AUTHORIZED_REPOSITORY)}/attestations/[0-9]+',
            reference.path,
        )
        or reference.query
        or reference.fragment
    ):
        raise ValueError('run.jsonl attestation reference is malformed or for another repository')
    built = _build_manifest(
        evidence_path,
        junit_path,
        execution_metadata_path,
        expected_context or _build_expected_context_from_environment(),
        require_clean_tree,
    )
    built['attestation_reference'] = attestation_reference
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(built, indent=2, sort_keys=True) + '\n')
    return built


def verify_manifest_local(
    manifest_path,
    evidence_path,
    junit_path,
    execution_metadata_path,
    *,
    require_clean_tree=True,
):
    """Check local consistency only; this does not verify a cryptographic signature."""
    manifest = json.loads(Path(manifest_path).read_text())
    expected = _build_manifest(
        evidence_path,
        junit_path,
        execution_metadata_path,
        {key: manifest.get(key) for key in EXECUTION_FIELDS},
        require_clean_tree,
    )
    expected['attestation_reference'] = manifest.get('attestation_reference')
    if manifest != expected:
        raise ValueError('local manifest metadata or digest mismatch')
    return manifest


def main():
    create_manifest(
        'evidence/run.jsonl',
        'evidence/pytest-results.xml',
        'evidence/execution-metadata.json',
        os.environ['OAAK_ATTESTATION_REFERENCE'],
    )


if __name__ == '__main__':
    main()
