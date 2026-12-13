import argparse, hashlib, json, sys, uuid
from datetime import datetime, timezone
from pathlib import Path
from .engine import evaluate

BASELINE = '2029-01-01T00:00:00+00:00'

def run(policy_path, cases_path, output):
    policy_bytes = Path(policy_path).read_bytes()
    case_bytes = Path(cases_path).read_bytes()
    policy, cases = json.loads(policy_bytes), json.loads(case_bytes)
    if not isinstance(cases, list) or not cases or len({c['id'] for c in cases}) != len(cases):
        raise ValueError('nonempty unique scenario IDs required')
    run_id = str(uuid.uuid4())
    provenance = dict(run_id=run_id, executed_at=datetime.now(timezone.utc).isoformat(), policy_sha256=hashlib.sha256(policy_bytes).hexdigest(), cases_sha256=hashlib.sha256(case_bytes).hexdigest(), engine_sha256=hashlib.sha256(Path(__file__).with_name('engine.py').read_bytes()).hexdigest())
    records=[]
    for case in cases:
        now=datetime.fromisoformat(case.get('now', BASELINE))
        if now.tzinfo is None:
            raise ValueError(f"scenario {case['id']}: 'now' must include a timezone")
        expected=case['expected']
        if not isinstance(expected,list) or len(expected)!=2 or expected[0] not in ('ALLOW','DENY','ESCALATE') or not isinstance(expected[1],str):
            raise ValueError('invalid expected decision')
        observed=list(evaluate(policy,case['request'],now))
        records.append(dict(**provenance, scenario=case['id'], evaluation_time=now.isoformat(), expected=expected, observed=observed, passed=observed==expected))
    path=Path(output); path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in records))
    passed=sum(r['passed'] for r in records)
    print(f'{passed}/{len(records)} scenarios matched; evidence: {path}')
    return 0 if passed==len(records) else 1

def main():
    p=argparse.ArgumentParser(); p.add_argument('--policy',default='scenarios/policy.json'); p.add_argument('--cases',default='scenarios/cases.json'); p.add_argument('--output',default='evidence/run.jsonl'); a=p.parse_args()
    try: return run(a.policy,a.cases,a.output)
    except (ValueError,TypeError,KeyError,OSError,AttributeError) as e:
        print(f'Invalid run: {e}',file=sys.stderr); return 2

if __name__=='__main__': sys.exit(main())
