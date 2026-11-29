import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path('scripts/benchmarks/xerj').resolve()))
from analyze import score, quality, score_log, log_quality

raw = Path(sys.argv[1])
guest = raw / 'run-1/guest'
queries = json.loads(Path('scripts/benchmarks/xerj/queries.json').read_text(encoding='utf-8'))
checks = [dict(id=q['id'], query=q['query'], message_prefix=q['query']) for q in queries if q['category']=='synthetic_log']
for filename in ['log-validation.json','strict-log-validation.json']:
    checks += json.loads((Path('scripts/benchmarks/xerj') / filename).read_text())
def response(prefix, id):
    return json.loads((guest/f'query-0-{prefix}{id}.json').read_text(encoding='utf-8'))
baseline = [score(q, response('baseline-',q['id'])) for q in queries]
result = {}
for name, prefix in [('message-rrf',''),('message-filter','message-filter-'),('baseline','baseline-')]:
    scored = [score(q, response(prefix,q['id'])) for q in queries]
    logs = [score_log(q,response(prefix,q['id'])) for q in checks]
    changes=[]
    orders=[]
    for old, new in zip(baseline,scored):
        if old['category']=='synthetic_log':
            continue
        if old['rank_at_5']!=new['rank_at_5'] or old['empty']!=new['empty']:
            changes.append({'id':old['id'],'before':old['rank_at_5'],'after':new['rank_at_5'],'empty_before':old['empty'],'empty_after':new['empty']})
        if [(h['index'],h['id']) for h in old['hits']] != [(h['index'],h['id']) for h in new['hits']]:
            orders.append(old['id'])
    result[name]={'quality':quality(scored),'strict_log_quality':log_quality(logs),'log_checks':logs,
                  'nonlog_rank_changes':changes,'nonlog_top5_order_changes':orders,'queries':scored}
(raw/'diagnostic-comparison.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({name:{k:v for k,v in r.items() if k not in {'log_checks','queries'}} for name,r in result.items()},indent=2))
