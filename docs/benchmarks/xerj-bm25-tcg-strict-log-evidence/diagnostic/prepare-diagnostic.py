"""Compare strict-log query shapes with baseline using identical query text."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path('scripts/benchmarks/xerj').resolve()))
import run

run.prepare('message-rrf')
manifest = json.loads((run.CACHE / 'corpus-manifest.json').read_text())
original = json.loads((run.HERE / 'queries.json').read_text(encoding='utf-8'))
cases = [{**q, 'message_prefix': q['query'] if q['category'] == 'synthetic_log' else None} for q in original] + list(manifest['validation_queries'])
for profile in ['message-filter', 'baseline']:
    for case in cases:
        query_id = profile + '-' + case['id']
        body = run.search_request(case['query'], profile)
        path = run.CACHE / 'payload/requests' / f'{query_id}.json'
        run.write_json(path, body)
        manifest['requests'][query_id] = body
        manifest['request_hashes'][query_id] = run.sha(path.read_bytes())
        manifest['validation_queries'].append({**case, 'id': query_id, 'variant': profile})
(run.CACHE / 'payload/query-ids.txt').write_text('\n'.join(manifest['requests']) + '\n')
run.write_json(run.CACHE / 'corpus-manifest.json', manifest)
