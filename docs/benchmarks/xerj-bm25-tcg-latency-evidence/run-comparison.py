"""Counterbalanced six-VM comparison with one driver and frozen quality gates."""
import contextlib
import hashlib
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path('scripts/benchmarks/xerj').resolve()))
import run
from analyze import analyze

order_path=run.CACHE/'latency-ab-order.json'
if order_path.exists():
    raise RuntimeError('Run order already exists; do not silently overwrite an experiment')
reference_path=Path('docs/benchmarks/xerj-bm25-tcg-strict-log-evidence/diagnostic/diagnostic-comparison.json')
reference=json.loads(reference_path.read_text(encoding='utf-8'))['baseline']['queries']
order=[]
sequence=[('control-1','message-filter'),('optimized-1','message-mapped-topk'),
          ('optimized-2','message-mapped-topk'),('control-2','message-filter'),
          ('control-3','message-filter'),('optimized-3','message-mapped-topk')]
for label,profile in sequence:
    print(f'Starting {label}: {profile}',flush=True)
    before=set((run.CACHE/'runs').iterdir())
    with (run.CACHE/f'latency-{label}.log').open('w',encoding='utf-8') as log, contextlib.redirect_stdout(log):
        run.prepare(profile)
        run.run(1,1024,'nehalem')
        created=set((run.CACHE/'runs').iterdir())-before
        if len(created)!=1:
            raise RuntimeError('Ambiguous output directory')
        output=created.pop()
        summary=analyze(output)
    r=summary['runs'][0]
    changes=[]
    for old,new in zip(reference,r['queries'],strict=True):
        assert old['id']==new['id'] and old['relevant']==new['relevant']
        if old['category']=='synthetic_log':
            continue
        if [(h['index'],h['id'],h['score']) for h in old['hits']] != [(h['index'],h['id'],h['score']) for h in new['hits']]:
            changes.append(old['id'])
        assert old['rank_at_5']==new['rank_at_5'] and old['empty']==new['empty']
    assert not changes,changes
    assert r['strict_log_quality']=={'positive_n':12,'correct_record_at_1':12,'negative_n':8,'negative_without_log_hits':8,'passed':True}
    assert r['rank_changes_across_warm_rounds']==0 and r['log_changes_across_warm_rounds']==0
    assert r['integration_checks_passed']
    assert summary['metadata']['guest_bench_sha256']=='423c30c9ecd42b278cb9de4edffbbf5ac3e6e8877ba2395fc2208913410bc637'
    acceptance={'baseline_reference':str(reference_path),'nonlog_queries_compared':28,
                'nonlog_top5_rank_order_score_changes':changes,'strict_log_quality':r['strict_log_quality'],'passed':True}
    run.write_json(output/'retrieval-acceptance.json',acceptance)
    entry={'label':label,'profile':profile,'raw_directory':output.relative_to(run.ROOT).as_posix(),
           'guest_bench_sha256':summary['metadata']['guest_bench_sha256'],'acceptance':acceptance,
           'first_pass_ms':r['first_pass_ms'],'warm_ms':r['warm_ms'],'all_warm_ms':r['all_warm_ms'],
           'all_warm_over_100ms':r['all_warm_over_100ms']}
    order.append(entry)
    run.write_json(order_path,order)
    print(f"Completed {label}: first p95={r['first_pass_ms']['p95']:.3f} ms; warm p95={r['warm_ms']['p95']:.3f} ms; all warm max={r['all_warm_ms']['max']:.3f} ms; quality PASS",flush=True)
