import json,csv,statistics
from pathlib import Path
cache=Path('.cache/xerj-spike'); out=[]
for label in ['default-1','two-1','two-2','default-2','default-3','two-3']:
    record=json.loads((cache/f'profiling-{label}.json').read_text())
    raw=Path(record['raw_directory'])
    r=json.loads((raw/'summary.json').read_text())['runs'][0]
    values={k:r[k] for k in ['first_pass_ms','warm_ms','all_warm_ms','all_warm_over_100ms','server_peak_hwm_kib','server_query_peak_rss_kib','combined_sampled_peak_rss_kib','guest_min_available_kib','host_qemu_peak_rss_bytes','host_sandbox_peak_allocated_bytes','measurements','incremental_probes']}
    names=list(csv.DictReader((raw/'run-1/guest/thread-names.tsv').open(),delimiter='\t'))
    values.update(label=label,workers=record['server_workers'],threads=len(names))
    out.append(values)
    print('|',label,'|',r['first_pass_ms']['p95'],'|',r['first_pass_ms']['max'],'|',r['warm_ms']['p95'],'|',r['all_warm_ms']['p95'],'|',r['all_warm_ms']['max'],'|',r['all_warm_over_100ms'],'|')
groups={}
for prefix in ['default','two']:
    rows=[r for r in out if r['label'].startswith(prefix)]
    groups[prefix]={
        'median_first_p95':statistics.median(r['first_pass_ms']['p95'] for r in rows),
        'median_warm_p95':statistics.median(r['warm_ms']['p95'] for r in rows),
        'all_warm_max':max(r['all_warm_ms']['max'] for r in rows),
        'all_warm_over_100ms':sum(r['all_warm_over_100ms'] for r in rows),
    }
print('groups',groups)
for key in ['server_peak_hwm_kib','server_query_peak_rss_kib','combined_sampled_peak_rss_kib','guest_min_available_kib','host_qemu_peak_rss_bytes','host_sandbox_peak_allocated_bytes']:
    scale=1024 if key.endswith('kib') else 1024**2
    print(key,round(min(r[key] for r in out)/scale,3),round(max(r[key] for r in out)/scale,3))
for key in out[0]['measurements']:
    print(key,min(r['measurements'][key] for r in out),max(r['measurements'][key] for r in out))
print('reindex',[(r['label'],r['incremental_probes']) for r in out])
(cache/'profiling-comparison.json').write_text(json.dumps({'runs':out,'groups':groups},indent=2)+'\n')
