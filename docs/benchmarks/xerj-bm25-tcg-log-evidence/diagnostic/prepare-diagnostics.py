"""Prepare a diagnostic request matrix; retain exact requests in run metadata."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path('scripts/benchmarks/xerj').resolve()))
import run

run.prepare('baseline')
manifest = json.loads((run.CACHE / 'corpus-manifest.json').read_text())
queries = json.loads((run.HERE / 'queries.json').read_text(encoding='utf-8'))
for q in [q for q in queries if q['category'] == 'synthetic_log']:
    for variant in ['match-message', 'boost-message', 'mapped-boost', 'bool-and']:
        body = run.search_request(q['query'], 'baseline')
        message = {'match': {'message': {'query': q['query'], 'operator': 'and', 'boost': 8}}}
        if variant == 'match-message':
            body['query'] = message
        elif variant == 'bool-and':
            body['query']['multi_match']['fields'].remove('message')
            body['query'] = {'bool': {'should': [body['query'], message], 'minimum_should_match': 1}}
        else:
            body['query']['multi_match']['fields'][-1] = 'message^8'
            if variant == 'mapped-boost':
                body['query']['multi_match']['fields'].remove('text')
        query_id = f"d-{q['id']}-{variant}"
        path = run.CACHE / 'payload/requests' / f'{query_id}.json'
        run.write_json(path, body)
        manifest['requests'][query_id] = body
        manifest['request_hashes'][query_id] = run.sha(path.read_bytes())
        manifest['validation_queries'].append({'id': query_id, 'query': q['query'], 'message_prefix': q['query'], 'variant': variant})
(run.CACHE / 'payload/query-ids.txt').write_text('\n'.join(manifest['requests']) + '\n')
run.write_json(run.CACHE / 'corpus-manifest.json', manifest)
