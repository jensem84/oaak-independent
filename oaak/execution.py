import json
import os
import platform
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path


DEPENDENCIES = ('pytest', 'pluggy', 'packaging', 'iniconfig')
EXECUTION_FIELDS = (
    'repository',
    'source_commit',
    'workflow_run_id',
    'workflow_run_attempt',
    'workflow_ref',
    'workflow_sha',
    'branch',
    'event_name',
)


def _now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def _metadata_from_environment():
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
    metadata = {field: os.environ[key] for field, key in mapping.items()}
    if not all(metadata.values()):
        raise ValueError('missing GitHub execution metadata')
    return metadata


def start(output_path, context=None):
    context = _metadata_from_environment() if context is None else dict(context)
    if set(context) != set(EXECUTION_FIELDS) or not all(context.values()):
        raise ValueError('execution context is incomplete')
    packages = {name: version(name) for name in DEPENDENCIES}
    metadata = {
        'schema_version': '1.0',
        **context,
        'python_version': platform.python_version(),
        'dependency_versions': packages,
        'started_at': _now(),
    }
    Path(output_path).write_text(json.dumps(metadata, indent=2, sort_keys=True) + '\n')
    return metadata


def complete(output_path, context=None):
    path = Path(output_path)
    metadata = json.loads(path.read_text())
    expected_context = _metadata_from_environment() if context is None else dict(context)
    if any(metadata.get(field) != expected_context.get(field) for field in EXECUTION_FIELDS):
        raise ValueError('execution metadata does not match the current workflow context')
    completed_at = _now()
    started = datetime.fromisoformat(metadata['started_at'].replace('Z', '+00:00'))
    completed = datetime.fromisoformat(completed_at.replace('Z', '+00:00'))
    if started.tzinfo is None or completed < started:
        raise ValueError('invalid execution time boundaries')
    metadata['completed_at'] = completed_at
    path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + '\n')
    return metadata


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument('phase', choices=('start', 'complete'))
    parser.add_argument('--output', default='evidence/execution-metadata.json')
    args = parser.parse_args()
    if args.phase == 'start':
        start(args.output)
    else:
        complete(args.output)


if __name__ == '__main__':
    main()
