"""Frozen six-VM default/two-worker comparison after diagnostics finish."""
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path
cache = Path('.cache/xerj-spike')
order_path = cache / 'profiling-benchmark-order.json'
assert not order_path.exists(), 'Do not overwrite an experiment'
deadline = time.monotonic() + 1200
while not (cache / 'profiling-no-cache.json').exists():
    if time.monotonic() > deadline:
        raise RuntimeError('Diagnostic did not complete; do not start overlapping VMs')
    time.sleep(10)
time.sleep(2)
assert hashlib.sha256((cache / 'bin/guest-bench').read_bytes()).hexdigest() == '45365114494d3c4482ac764d4ad52884b56996c2dd6c5ad09130ed71525a9a3e'
order = []
for label, workers in [('default-1',0),('two-1',2),('two-2',2),('default-2',0),('default-3',0),('two-3',2)]:
    print('Starting', label, flush=True)
    with (cache / f'profiling-{label}.log').open('w', encoding='utf-8') as log:
        subprocess.run([sys.executable, str(cache / 'run-profiling.py'), label, 'off', str(workers)], stdout=log, stderr=subprocess.STDOUT, check=True)
    record = json.loads((cache / f'profiling-{label}.json').read_text())
    r = json.loads((Path(record['raw_directory']) / 'summary.json').read_text(encoding='utf-8'))['runs'][0]
    order.append({**record, 'first_pass_ms': r['first_pass_ms'], 'warm_ms': r['warm_ms'], 'all_warm_ms': r['all_warm_ms'], 'all_warm_over_100ms': r['all_warm_over_100ms']})
    order_path.write_text(json.dumps(order, indent=2) + '\n')
    print('Completed', label, 'first p95',r['first_pass_ms']['p95'],'warm p95',r['warm_ms']['p95'],'all warm max',r['all_warm_ms']['max'],'quality PASS', flush=True)
