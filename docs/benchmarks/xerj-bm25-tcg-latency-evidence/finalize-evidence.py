"""Verify all repeated top-five results, then retain the six-VM comparison."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

root = Path.cwd()
base = root / 'docs/benchmarks/xerj-bm25-tcg-latency-evidence'
order = json.loads((root / '.cache/xerj-spike/latency-ab-order.json').read_text())
assert [e['label'] for e in order] == ['control-1', 'optimized-1', 'optimized-2', 'control-2', 'control-3', 'optimized-3']

def read(path):
    return json.loads(path.read_text(encoding='utf-8'))

def hits(response):
    assert 'error' not in response and not response.get('timed_out')
    assert not response.get('_shards', {}).get('failed', 0)
    return [(h['_index'], h['_id'], h['_score']) for h in response['hits']['hits']]

reference_dir = root / order[0]['raw_directory'] / 'run-1/guest'
reference = {p.stem.removeprefix('query-0-'): hits(read(p)) for p in reference_dir.glob('query-0-*.json')}
assert len(reference) == 48
for entry in order:
    raw = root / entry['raw_directory']
    guest = raw / 'run-1/guest'
    changes = []
    for round_number in range(6):
        for query_id, expected in reference.items():
            if hits(read(guest / f'query-{round_number}-{query_id}.json')) != expected:
                changes.append({'round': round_number, 'id': query_id})
    assert not changes, (entry['label'], changes)
    result = {'reference': order[0]['raw_directory'], 'queries': 48, 'rounds': 6,
              'responses_compared': 288, 'top5_id_order_score_changes': changes, 'passed': True}
    (raw / 'repeat-acceptance.json').write_text(json.dumps(result, indent=2) + '\n')

args = [e['label'] + '=' + Path(e['raw_directory']).name for e in order]
subprocess.run([sys.executable, '.cache/xerj-spike/curate-latency-evidence.py', *args], check=True)
for entry in order:
    for name in ['retrieval-acceptance.json', 'repeat-acceptance.json']:
        shutil.copyfile(root / entry['raw_directory'] / name, base / entry['label'] / name)
for source, target in [
    ('latency-ab-order.json', 'run-order.json'),
    ('run-latency-ab.py', 'run-comparison.py'),
    ('latency-driver-build.log', 'guest-driver-build.log'),
    ('latency-harness-tests.log', 'harness-tests.log'),
]:
    shutil.copyfile(root / '.cache/xerj-spike' / source, base / target)
shutil.copyfile(__file__, base / 'finalize-evidence.py')
shutil.copyfile(root / '.cache/xerj-spike/curate-latency-evidence.py', base / 'curate-evidence.py')
print('All 1728 responses preserve top-five IDs, order and scores across six VMs.')
