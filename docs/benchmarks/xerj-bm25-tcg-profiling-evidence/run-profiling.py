"""Run one frozen strict-log experiment and require exact retrieval parity."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path('scripts/benchmarks/xerj').resolve()))
import run
from analyze import analyze

label, mode, workers = sys.argv[1:]
workers = int(workers)
record = run.CACHE / f'profiling-{label}.json'
if record.exists():
    raise RuntimeError('Refusing to overwrite an experiment')
before = set((run.CACHE / 'runs').iterdir())
run.prepare('message-filter')
run.run(1, 1024, 'nehalem', mode, workers)
created = set((run.CACHE / 'runs').iterdir()) - before
assert len(created) == 1
directory = created.pop()
summary = analyze(directory)
r = summary['runs'][0]
assert r['integration_checks_passed'] and r['strict_log_quality']['passed']
reference = json.loads(Path('docs/benchmarks/xerj-bm25-tcg-latency-evidence/control-1/run-1/first-pass-responses.json').read_text(encoding='utf-8'))
def hits(response):
    assert 'error' not in response and not response.get('timed_out') and not response.get('_shards', {}).get('failed', 0)
    return [(h['_index'], h['_id'], h['_score']) for h in response['hits']['hits']]
count = 0
for q, response in reference.items():
    names = [f'query-{n}-{q}.json' for n in range(6)]
    if mode != 'off':
        names.append(f'engine-{q}.json')
    for name in names:
        current = json.loads((directory / 'run-1/guest' / name).read_text(encoding='utf-8'))
        assert hits(current) == hits(response), name
        count += 1
acceptance = {'reference': 'latency-evidence/control-1', 'queries': 48, 'responses_compared': count,
              'top5_id_order_score_changes': [], 'strict_log_quality': r['strict_log_quality'], 'passed': True}
run.write_json(directory / 'retrieval-acceptance.json', acceptance)
run.write_json(record, {'label': label, 'mode': mode, 'server_workers': workers, 'raw_directory': directory.relative_to(run.ROOT).as_posix(),
    'guest_bench_sha256': summary['metadata']['guest_bench_sha256'], 'acceptance': acceptance})
print('PROFILE RUN COMPLETE', record, flush=True)
