import hashlib
import json
import subprocess
from datetime import datetime
from pathlib import Path
import pytest
from oaak.engine import evaluate
from oaak.execution import complete, start
from oaak.manifest import create_manifest, verify_manifest_local
from oaak.runner import run, BASELINE
from oaak.verify import verify_attestations

POLICY=json.loads(Path('scenarios/policy.json').read_text())
CASES=json.loads(Path('scenarios/cases.json').read_text())
@pytest.mark.parametrize('case',CASES,ids=[c['id'] for c in CASES])
def test_scenario(case):
    assert list(evaluate(POLICY,case['request'],datetime.fromisoformat(case.get('now',BASELINE))))==case['expected']

def test_negative_control(tmp_path):
    case=dict(CASES[0],expected=['DENY','no_permission']); p=tmp_path/'cases.json'; p.write_text(json.dumps([case]))
    assert run('scenarios/policy.json',p,tmp_path/'out.jsonl')==1
    assert json.loads((tmp_path/'out.jsonl').read_text())['passed'] is False

def test_empty_suite(tmp_path):
    p=tmp_path/'empty.json'; p.write_text('[]')
    with pytest.raises(ValueError): run('scenarios/policy.json',p,tmp_path/'out.jsonl')

def test_evidence(tmp_path):
    p=tmp_path/'out.jsonl'; assert run('scenarios/policy.json','scenarios/cases.json',p)==0
    records=[json.loads(x) for x in p.read_text().splitlines()]
    assert len(records)==18 and len({r['run_id'] for r in records})==1
    assert all(len(r['engine_sha256'])==64 and r['passed'] for r in records)

def _execution_context():
    commit = subprocess.run(
        ['git', 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True
    ).stdout.strip()
    return {
        'repository': 'jensem84/oaak-independent',
        'source_commit': commit,
        'workflow_run_id': '12345',
        'workflow_run_attempt': '1',
        'workflow_ref': (
            'jensem84/oaak-independent/.github/workflows/ci.yml'
            '@refs/heads/oaak-development'
        ),
        'workflow_sha': commit,
        'branch': 'oaak-development',
        'event_name': 'push',
    }


def _fresh_bundle(tmp_path, monkeypatch):
    monkeypatch.chdir(Path(__file__).parents[1])
    evidence = tmp_path / 'run.jsonl'
    junit = tmp_path / 'pytest-results.xml'
    metadata = tmp_path / 'execution-metadata.json'
    start(metadata, _execution_context())
    assert run('scenarios/policy.json', 'scenarios/cases.json', evidence) == 0
    junit.write_text(
        '<testsuites><testsuite><testcase/><testcase/><testcase/></testsuite></testsuites>'
    )
    complete(metadata, _execution_context())
    return evidence, junit, metadata


def _create_manifest(evidence, junit, metadata, output, context=None, reference=None):
    return create_manifest(
        evidence,
        junit,
        metadata,
        reference or 'https://github.com/jensem84/oaak-independent/attestations/67890',
        expected_context=context or _execution_context(),
        output_path=output,
        require_clean_tree=False,
    )


def test_manifest_binds_machine_readable_results_and_provenance(tmp_path, monkeypatch):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    output = tmp_path / 'manifest.json'
    manifest = _create_manifest(evidence, junit, metadata, output)
    saved = verify_manifest_local(output, evidence, junit, metadata, require_clean_tree=False)
    assert manifest == saved
    assert manifest['tests_passed'] == 3
    assert manifest['scenarios_matched'] == 18
    assert manifest['pytest_results_sha256'] == hashlib.sha256(junit.read_bytes()).hexdigest()
    assert manifest['evidence_sha256'] == hashlib.sha256(evidence.read_bytes()).hexdigest()
    assert manifest['execution_metadata_sha256'] == hashlib.sha256(metadata.read_bytes()).hexdigest()
    assert manifest['workflow_run_id'] == '12345'
    assert manifest['source_commit'] == manifest['workflow_sha'] == _execution_context()['source_commit']
    assert len(manifest['source_fingerprints']) == 9
    metadata_values = json.loads(metadata.read_text())
    assert manifest['python_version'] == metadata_values['python_version']
    assert manifest['dependency_versions'] == metadata_values['dependency_versions']


@pytest.mark.parametrize(
    ('mutation', 'message'),
    [
        ('missing', 'coverage mismatch'),
        ('duplicate', 'duplicate scenario'),
        ('unexpected', 'coverage mismatch'),
        ('expected-decision', 'expected decision differs'),
        ('expected-reason', 'expected decision differs'),
        ('evaluation-time', 'evaluation time differs'),
        ('execution-time', 'execution timestamp'),
    ],
)
def test_manifest_reconciles_every_authoritative_scenario(
    tmp_path, monkeypatch, mutation, message
):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    records = [json.loads(line) for line in evidence.read_text().splitlines()]
    if mutation == 'missing':
        records.pop()
    elif mutation == 'duplicate':
        records.append(dict(records[0]))
    elif mutation == 'unexpected':
        records[-1]['scenario'] = 'S-UNEXPECTED'
    elif mutation == 'expected-decision':
        records[0]['expected'][0] = 'DENY'
    elif mutation == 'expected-reason':
        records[0]['expected'][1] = 'changed_reason'
    elif mutation == 'evaluation-time':
        records[0]['evaluation_time'] = '2030-01-01T00:00:00+00:00'
    elif mutation == 'execution-time':
        records[-1]['executed_at'] = '2030-01-01T00:00:00+00:00'
    evidence.write_text(''.join(json.dumps(record) + '\n' for record in records))
    with pytest.raises(ValueError, match=message):
        _create_manifest(evidence, junit, metadata, tmp_path / 'manifest.json')


@pytest.mark.parametrize(
    ('field', 'value'),
    [
        ('repository', 'attacker/fork'),
        ('source_commit', 'invalid'),
        ('workflow_sha', 'b' * 40),
        ('branch', 'main'),
        ('event_name', 'pull_request'),
        ('workflow_ref', 'attacker/repo/ci.yml@refs/heads/main'),
        ('workflow_run_attempt', '0'),
    ],
)
def test_manifest_rejects_missing_or_invalid_metadata(tmp_path, monkeypatch, field, value):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    context = _execution_context()
    context[field] = value
    with pytest.raises(ValueError):
        _create_manifest(evidence, junit, metadata, tmp_path / 'manifest.json', context)


@pytest.mark.parametrize(
    'reference',
    [
        '',
        'not-a-url',
        'https://github.com/other/repo/attestations/123',
        'https://github.com/jensem84/oaak-independent/attestations/no-id',
    ],
)
def test_manifest_rejects_invalid_attestation_reference(tmp_path, monkeypatch, reference):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    with pytest.raises(ValueError):
        create_manifest(
            evidence,
            junit,
            metadata,
            reference,
            expected_context=_execution_context(),
            output_path=tmp_path / 'manifest.json',
            require_clean_tree=False,
        )


@pytest.mark.parametrize('mutation', ['missing-dependency', 'tampered-version', 'run-attempt'])
def test_manifest_rejects_invalid_execution_environment_metadata(tmp_path, monkeypatch, mutation):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    values = json.loads(metadata.read_text())
    if mutation == 'missing-dependency':
        del values['dependency_versions']['pytest']
    elif mutation == 'tampered-version':
        values['dependency_versions']['pytest'] = ''
    else:
        values['workflow_run_attempt'] = '2'
    metadata.write_text(json.dumps(values))
    with pytest.raises(ValueError):
        _create_manifest(evidence, junit, metadata, tmp_path / 'manifest.json')


@pytest.mark.parametrize(
    'which',
    ['start-after-end', 'evidence-before-start', 'evidence-after-end', 'naive', 'missing-end'],
)
def test_manifest_rejects_invalid_execution_boundaries(tmp_path, monkeypatch, which):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    execution = json.loads(metadata.read_text())
    records = [json.loads(line) for line in evidence.read_text().splitlines()]
    actual = datetime.fromisoformat(records[0]['executed_at'])
    if which == 'start-after-end':
        execution['started_at'] = '2999-01-01T00:00:00Z'
        execution['completed_at'] = '2000-01-01T00:00:00Z'
    elif which == 'evidence-before-start':
        execution['started_at'] = '2999-01-01T00:00:00Z'
        execution['completed_at'] = '2999-01-01T00:00:01Z'
    elif which == 'evidence-after-end':
        execution['completed_at'] = '2000-01-01T00:00:00Z'
    elif which == 'missing-end':
        del execution['completed_at']
    else:
        execution['started_at'] = '2029-01-01T00:00:00'
    metadata.write_text(json.dumps(execution))
    with pytest.raises(ValueError):
        _create_manifest(evidence, junit, metadata, tmp_path / 'manifest.json')


@pytest.mark.parametrize('modified_file', ['evidence', 'junit'])
def test_manifest_verification_rejects_digest_mismatch(tmp_path, monkeypatch, modified_file):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    manifest_path = tmp_path / 'manifest.json'
    _create_manifest(evidence, junit, metadata, manifest_path)
    target = evidence if modified_file == 'evidence' else junit
    target.write_bytes(target.read_bytes() + b'\n')
    with pytest.raises(ValueError, match='digest mismatch'):
        verify_manifest_local(
            manifest_path, evidence, junit, metadata, require_clean_tree=False
        )


def test_manifest_rejects_evidence_source_fingerprint_mismatch(tmp_path, monkeypatch):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    records = [json.loads(line) for line in evidence.read_text().splitlines()]
    records[0]['engine_sha256'] = '0' * 64
    evidence.write_text(''.join(json.dumps(record) + '\n' for record in records))
    with pytest.raises(ValueError, match='fingerprint mismatch'):
        _create_manifest(evidence, junit, metadata, tmp_path / 'manifest.json')


@pytest.mark.parametrize('missing_source', ['oaak/manifest.py', '.github/workflows/ci.yml'])
def test_manifest_inventory_covers_complete_pipeline_and_requires_each_digest(
    tmp_path, monkeypatch, missing_source
):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    manifest_path = tmp_path / 'manifest.json'
    manifest = _create_manifest(evidence, junit, metadata, manifest_path)
    expected_sources = {
        'scenarios/policy.json',
        'scenarios/cases.json',
        'oaak/engine.py',
        'oaak/runner.py',
        'oaak/manifest.py',
        'oaak/execution.py',
        'oaak/verify.py',
        'tests/test_engine.py',
        '.github/workflows/ci.yml',
    }
    assert set(manifest['source_fingerprints']) == expected_sources
    for source, digest in manifest['source_fingerprints'].items():
        assert digest == hashlib.sha256(Path(source).read_bytes()).hexdigest()
    manifest['source_fingerprints'].pop(missing_source)
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='digest mismatch'):
        verify_manifest_local(
            manifest_path, evidence, junit, metadata, require_clean_tree=False
        )


@pytest.mark.parametrize(
    'modified_source',
    ['oaak/manifest.py', '.github/workflows/ci.yml', 'oaak/verify.py'],
)
def test_manifest_verification_rejects_changed_pipeline_source(
    tmp_path, monkeypatch, modified_source
):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    manifest_path = tmp_path / 'manifest.json'
    _create_manifest(evidence, junit, metadata, manifest_path)
    import oaak.manifest as manifest_module

    original_hash = manifest_module._sha256_file

    def changed_hash(path):
        digest = original_hash(path)
        return '0' * 64 if str(path) == modified_source else digest

    monkeypatch.setattr(manifest_module, '_sha256_file', changed_hash)
    with pytest.raises(ValueError, match='digest mismatch'):
        verify_manifest_local(
            manifest_path, evidence, junit, metadata, require_clean_tree=False
        )


def test_manifest_rejects_failed_test_results(tmp_path, monkeypatch):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    junit.write_text('<testsuites><testsuite><testcase><failure/></testcase></testsuite></testsuites>')
    with pytest.raises(ValueError, match='failures'):
        _create_manifest(evidence, junit, metadata, tmp_path / 'manifest.json')


def _mock_attestation_result(path):
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return json.dumps(
        [
            {
                'verificationResult': {
                    'statement': {
                        'predicateType': 'https://slsa.dev/provenance/v1',
                        'subject': [{'digest': {'sha256': digest}}],
                    }
                }
            }
        ]
    )


def _attestation_fixture(tmp_path, monkeypatch):
    evidence, junit, metadata = _fresh_bundle(tmp_path, monkeypatch)
    manifest_path = tmp_path / 'manifest.json'
    reference = 'https://github.com/jensem84/oaak-independent/attestations/67890'
    manifest = _create_manifest(evidence, junit, metadata, manifest_path, reference=reference)
    return evidence, manifest_path, manifest, reference, metadata, junit


def test_cryptographic_verifier_uses_explicit_trust_and_checks_both_subjects(
    tmp_path, monkeypatch
):
    evidence, manifest_path, _, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)
    commands = []

    def verified(args, **kwargs):
        commands.append(args)
        assert '--repo' in args and args[args.index('--repo') + 1] == 'jensem84/oaak-independent'
        assert '--source-digest' in args
        assert '--source-ref' in args and args[args.index('--source-ref') + 1] == 'refs/heads/oaak-development'
        assert '--signer-workflow' in args
        return type('Result', (), {
            'returncode': 0,
            'stdout': _mock_attestation_result(args[3]),
            'stderr': '',
        })()

    result = verify_attestations(
        evidence,
        manifest_path,
        metadata,
        junit,
        expected_repository='jensem84/oaak-independent',
        expected_commit=_execution_context()['source_commit'],
        expected_branch='oaak-development',
        expected_signer_workflow='jensem84/oaak-independent/.github/workflows/ci.yml',
        expected_run_attestation_reference=reference,
        run=verified,
    )
    assert len(commands) == 2
    assert result['evidence_attestations_verified'] == 1
    assert result['manifest_attestations_verified'] == 1


@pytest.mark.parametrize(
    ('field', 'value'),
    [
        ('expected_repository', 'other/repository'),
        ('expected_commit', 'b' * 40),
        ('expected_branch', 'main'),
        ('expected_signer_workflow', 'other/repo/.github/workflows/ci.yml'),
    ],
)
def test_cryptographic_verifier_rejects_unexpected_trust_identity(
    tmp_path, monkeypatch, field, value
):
    evidence, manifest_path, _, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)
    trusted = {
        'expected_repository': 'jensem84/oaak-independent',
        'expected_commit': _execution_context()['source_commit'],
        'expected_branch': 'oaak-development',
        'expected_signer_workflow': 'jensem84/oaak-independent/.github/workflows/ci.yml',
        'expected_run_attestation_reference': reference,
    }
    trusted[field] = value
    with pytest.raises(ValueError):
        verify_attestations(
            evidence, manifest_path, metadata, junit, **trusted, run=lambda *a, **k: None
        )


def test_cryptographic_verifier_rejects_signature_failure_and_modified_artifacts(
    tmp_path, monkeypatch
):
    evidence, manifest_path, _, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)
    kwargs = {
        'expected_repository': 'jensem84/oaak-independent',
        'expected_commit': _execution_context()['source_commit'],
        'expected_branch': 'oaak-development',
        'expected_signer_workflow': 'jensem84/oaak-independent/.github/workflows/ci.yml',
        'expected_run_attestation_reference': reference,
    }

    def invalid_signature(*args, **kwargs):
        return type('Result', (), {'returncode': 1, 'stdout': '', 'stderr': 'bad signature'})()

    with pytest.raises(RuntimeError, match='verification failed'):
        verify_attestations(
            evidence, manifest_path, metadata, junit, **kwargs, run=invalid_signature
        )

    evidence.write_bytes(evidence.read_bytes() + b'\n')
    with pytest.raises(ValueError, match='does not bind'):
        verify_attestations(
            evidence, manifest_path, metadata, junit, **kwargs, run=invalid_signature
        )


def test_cryptographic_verifier_rejects_attestation_for_wrong_subject(tmp_path, monkeypatch):
    evidence, manifest_path, _, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)

    def wrong_subject(args, **kwargs):
        return type('Result', (), {
            'returncode': 0,
            'stdout': json.dumps([{
                'verificationResult': {
                    'statement': {
                        'predicateType': 'https://slsa.dev/provenance/v1',
                        'subject': [{'digest': {'sha256': '0' * 64}}],
                    }
                }
            }]),
            'stderr': '',
        })()

    with pytest.raises(ValueError, match='does not cover'):
        verify_attestations(
            evidence,
            manifest_path,
            metadata,
            junit,
            expected_repository='jensem84/oaak-independent',
            expected_commit=_execution_context()['source_commit'],
            expected_branch='oaak-development',
            expected_signer_workflow='jensem84/oaak-independent/.github/workflows/ci.yml',
            expected_run_attestation_reference=reference,
            run=wrong_subject,
        )


def test_cryptographic_verifier_rejects_modified_manifest(tmp_path, monkeypatch):
    evidence, manifest_path, manifest, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)
    manifest['event_name'] = 'pull_request'
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='authorized push'):
        verify_attestations(
            evidence,
            manifest_path,
            metadata,
            junit,
            expected_repository='jensem84/oaak-independent',
            expected_commit=_execution_context()['source_commit'],
            expected_branch='oaak-development',
            expected_signer_workflow='jensem84/oaak-independent/.github/workflows/ci.yml',
            expected_run_attestation_reference=reference,
        )


def test_cryptographic_verifier_rejects_manifest_count_not_bound_to_junit(
    tmp_path, monkeypatch
):
    evidence, manifest_path, manifest, reference, metadata, junit = _attestation_fixture(
        tmp_path, monkeypatch
    )
    manifest['tests_passed'] += 1
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='test count'):
        verify_attestations(
            evidence,
            manifest_path,
            metadata,
            junit,
            expected_repository='jensem84/oaak-independent',
            expected_commit=_execution_context()['source_commit'],
            expected_branch='oaak-development',
            expected_signer_workflow='jensem84/oaak-independent/.github/workflows/ci.yml',
            expected_run_attestation_reference=reference,
        )


@pytest.mark.parametrize('changed_file', ['execution_metadata', 'pytest_results'])
def test_cryptographic_verifier_rejects_changed_execution_inputs(
    tmp_path, monkeypatch, changed_file
):
    evidence, manifest_path, _, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)
    target = metadata if changed_file == 'execution_metadata' else junit
    target.write_bytes(target.read_bytes() + b'\n')
    with pytest.raises(ValueError, match='does not bind'):
        verify_attestations(
            evidence,
            manifest_path,
            metadata,
            junit,
            expected_repository='jensem84/oaak-independent',
            expected_commit=_execution_context()['source_commit'],
            expected_branch='oaak-development',
            expected_signer_workflow='jensem84/oaak-independent/.github/workflows/ci.yml',
            expected_run_attestation_reference=reference,
        )


def test_cryptographic_verifier_fails_closed_when_gh_is_unavailable(tmp_path, monkeypatch):
    evidence, manifest_path, _, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)

    def missing_tool(*args, **kwargs):
        raise FileNotFoundError('gh')

    with pytest.raises(RuntimeError, match='unavailable'):
        verify_attestations(
            evidence,
            manifest_path,
            metadata,
            junit,
            expected_repository='jensem84/oaak-independent',
            expected_commit=_execution_context()['source_commit'],
            expected_branch='oaak-development',
            expected_signer_workflow='jensem84/oaak-independent/.github/workflows/ci.yml',
            expected_run_attestation_reference=reference,
            run=missing_tool,
        )


def test_cryptographic_verifier_rejects_missing_attestation(tmp_path, monkeypatch):
    evidence, manifest_path, _, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match='reference'):
        verify_attestations(
            evidence,
            manifest_path,
            metadata,
            junit,
            expected_repository='jensem84/oaak-independent',
            expected_commit=_execution_context()['source_commit'],
            expected_branch='oaak-development',
            expected_signer_workflow='jensem84/oaak-independent/.github/workflows/ci.yml',
            expected_run_attestation_reference='',
        )


def test_cryptographic_verifier_rejects_reference_for_other_attestation(tmp_path, monkeypatch):
    evidence, manifest_path, _, reference, metadata, junit = _attestation_fixture(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match='reference'):
        verify_attestations(
            evidence,
            manifest_path,
            metadata,
            junit,
            expected_repository='jensem84/oaak-independent',
            expected_commit=_execution_context()['source_commit'],
            expected_branch='oaak-development',
            expected_signer_workflow='jensem84/oaak-independent/.github/workflows/ci.yml',
            expected_run_attestation_reference=reference.rsplit('/', 1)[0] + '/99999',
        )
