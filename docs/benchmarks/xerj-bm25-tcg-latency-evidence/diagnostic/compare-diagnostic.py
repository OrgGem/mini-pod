import csv,json,sys
from pathlib import Path
sys.path.insert(0,str(Path('scripts/benchmarks/xerj').resolve()))
from analyze import score,quality,score_log,log_quality,percentiles
raw=Path(sys.argv[1]); guest=raw/'run-1/guest'
queries=json.loads(Path('scripts/benchmarks/xerj/queries.json').read_text(encoding='utf-8'))
extra=[]
for name in ['log-validation.json','strict-log-validation.json']:
    extra+=json.loads((Path('scripts/benchmarks/xerj')/name).read_text())
cases=[dict(id=q['id'],query=q['query'],message_prefix=q['query']) for q in queries if q['category']=='synthetic_log']+extra
all_ids=[q['id'] for q in queries+extra]
def response(prefix,id):
    return json.loads((guest/f'query-0-{prefix}{id}.json').read_text(encoding='utf-8'))
def hits(r):
    return [(h.get('_index'),h.get('_id'),h.get('_score')) for h in r['hits']['hits']]
with (guest/'queries.tsv').open() as f: timings=list(csv.DictReader(f,delimiter='\t'))
out={}
for profile in ['message-filter','message-filter-topk','message-index-topk','message-mapped-topk']:
    prefix='' if profile=='message-filter' else profile+'-'
    ids={prefix+q['id'] for q in queries}
    changes=[id for id in all_ids if hits(response('',id))!=hits(response(prefix,id))]
    out[profile]={'quality':quality([score(q,response(prefix,q['id'])) for q in queries]),
                  'strict_log_quality':log_quality([score_log(q,response(prefix,q['id'])) for q in cases]),
                  'top5_id_order_score_changes':changes,
                  'first_ms':percentiles([float(r['elapsed_ms']) for r in timings if r['round']=='0' and r['id'] in ids]),
                  'warm_ms':percentiles([float(r['elapsed_ms']) for r in timings if r['round']!='0' and r['id'] in ids])}
(raw/'diagnostic-comparison.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:{n:v for n,v in val.items() if n!='quality'} for k,val in out.items()},indent=2))
