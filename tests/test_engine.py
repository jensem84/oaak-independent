import json
from datetime import datetime
from pathlib import Path
import pytest
from oaak.engine import evaluate
from oaak.runner import run, BASELINE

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
