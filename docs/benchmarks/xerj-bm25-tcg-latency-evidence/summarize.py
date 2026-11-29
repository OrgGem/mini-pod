"""Print per-VM metrics without treating repeated queries as independent labels."""
import json
import statistics
from pathlib import Path

order = json.loads(Path('.cache/xerj-spike/latency-ab-order.json').read_text())
runs = [(e['label'], json.loads((Path(e['raw_directory']) / 'summary.json').read_text(encoding='utf-8'))['runs'][0]) for e in order]
print('| VM | First p50 | First p95 | First max | Warm p95 | Warm p99 | Warm max | All warm max | All warm >100 ms |')
print('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |')
for label, r in runs:
    print('| ' + label + ' | ' + ' | '.join(f'{v:.2f}' for v in [r['first_pass_ms']['p50'], r['first_pass_ms']['p95'], r['first_pass_ms']['max'], r['warm_ms']['p95'], r['warm_ms']['p99'], r['warm_ms']['max'], r['all_warm_ms']['max']]) + f" | {r['all_warm_over_100ms']} |")
print('\n| VM | Index s | Reindex unchanged s | Reindex changed s | Server HWM MiB | Query RSS MiB | Indexer HWM MiB | Combined RSS MiB | Host QEMU peak MiB |')
print('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |')
for label, r in runs:
    probes = {p['probe']: float(p['elapsed_ms']) / 1000 for p in r['incremental_probes']}
    print('| ' + label + ' | ' + ' | '.join(f'{v:.2f}' for v in [r['measurements']['index_ms'] / 1000, probes['unchanged-index'], probes['changed-index'], r['server_peak_hwm_kib'] / 1024, r['server_query_peak_rss_kib'] / 1024, r['indexer_observed_peak_hwm_kib'] / 1024, r['combined_sampled_peak_rss_kib'] / 1024, r['host_qemu_peak_rss_bytes'] / 1048576]) + ' |')
for prefix in ['control', 'optimized']:
    subset = [r for label, r in runs if label.startswith(prefix)]
    print(prefix, json.dumps({'first_p95_median': statistics.median(r['first_pass_ms']['p95'] for r in subset), 'warm_p95_median': statistics.median(r['warm_ms']['p95'] for r in subset), 'all_warm_over_100ms': sum(r['all_warm_over_100ms'] for r in subset), 'all_warm_max': max(r['all_warm_ms']['max'] for r in subset)}))
