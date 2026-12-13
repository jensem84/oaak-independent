# Open Agent Accountability Kit

Pre-alpha public-interest research prototype for small organizations. This standalone Python implementation was generated with AI assistance under founder direction from a new specification using fictional calendar and archive resources. It contains no academic coursework and no proprietary company code.

## Run locally
Python 3.12 recommended. From the repository root:

```sh
python -m pip install pytest==8.3.5
python -m pytest -q
python -m oaak.runner
```

The standard-library runner evaluates 18 synthetic scenarios against configurable JSON grants, comparing both decision and reason. It writes JSONL evidence with input and engine fingerprints, run ID, actual execution timestamp and simulated evaluation time. Exit codes: 0 matched, 1 mismatch, 2 invalid input. Do not reuse stale evidence after a failed invocation. CI runs the same tests and the runner on every push. An example evidence file from a local run is in [docs/example-evidence.jsonl](docs/example-evidence.jsonl).

## Scope
The model checks fictional organization membership, active status, expiry and explicit permissions. ESCALATE is a decision, not an enforced approval workflow. No real authentication, database isolation, external agent integration, cryptographic evidence integrity or independent review is implemented. No customers, pilots or external users are claimed. The test oracle and engine were authored together; passing tests establish internal consistency only.

See [roadmap](ROADMAP.md), [threat model](docs/threat-model.md), and [local validation](docs/local-validation.txt). Use synthetic data only. Do not test external systems without explicit authorization. Released under the [MIT License](LICENSE).
