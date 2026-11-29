"""Verify final retrieval against the original-query control in the diagnostic VM."""
import json
import sys
from pathlib import Path

candidate = Path(sys.argv[1])
reference = Path(sys.argv[2])
baseline = json.loads(reference.read_text(encoding='utf-8'))['baseline']['queries']
summary = json.loads((candidate/'summary.json').read_text(encoding='utf-8'))
report = []
for run in summary['runs']:
    changes=[]
    for old,new in zip(baseline,run['queries'],strict=True):
        assert old['id']==new['id'] and old['relevant']==new['relevant']
        if old['category']=='synthetic_log':
            continue
        old_hits=[(h['index'],h['id'],h['score']) for h in old['hits']]
        new_hits=[(h['index'],h['id'],h['score']) for h in new['hits']]
        if old_hits!=new_hits or old['rank_at_5']!=new['rank_at_5'] or old['empty']!=new['empty']:
            changes.append(old['id'])
    entry={'run':run['run'],'nonlog_top5_rank_order_score_changes':changes,
           'nonlog_queries_compared':28, 'strict_log_quality':run['strict_log_quality'],
           'rank_changes_across_warm_rounds':run['rank_changes_across_warm_rounds'],
           'log_changes_across_warm_rounds':run['log_changes_across_warm_rounds']}
    report.append(entry)
    assert not changes, entry
    assert run['strict_log_quality']=={'positive_n':12,'correct_record_at_1':12,'negative_n':8,'negative_without_log_hits':8,'passed':True}, entry
    assert run['rank_changes_across_warm_rounds']==0 and run['log_changes_across_warm_rounds']==0, entry
    assert run['integration_checks_passed'], entry
result={'baseline_reference':str(reference),'runs':report}
(candidate/'retrieval-acceptance.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(report,indent=2))
