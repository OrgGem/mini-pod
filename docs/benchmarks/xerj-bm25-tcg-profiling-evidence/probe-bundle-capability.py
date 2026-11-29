"""Inspect the sealed benchmark guest after the non-overlapping matrix finishes."""
import json, subprocess, sys, time, uuid, hashlib
from pathlib import Path
sys.path.insert(0, str(Path('scripts/benchmarks/xerj').resolve()))
import run
cache = run.CACHE
out = cache / 'profiling-bundle-capability'
out.mkdir(exist_ok=False)
state = cache / ('p-' + uuid.uuid4().hex[:8])
endpoint = 'npipe://minipod-xerj-capability-' + uuid.uuid4().hex[:8]
daemon = cache / 'bin/sandboxd-nehalem.exe'
bundle = run.ROOT / '.cache/bundles-perf/8c7be5d/x86_64'
def cli(*args, timeout=120):
    return json.loads(run.execute([run.ROOT/'target/release/sandbox-cli.exe','--endpoint',endpoint,'--json',*args], timeout=timeout).stdout)
deadline = time.monotonic() + 3600
while True:
    order_path = cache / 'profiling-benchmark-order.json'
    if order_path.exists() and len(json.loads(order_path.read_text())) == 6:
        break
    if time.monotonic() > deadline:
        raise RuntimeError('Matrix did not finish; refusing overlapping VM')
    time.sleep(10)
time.sleep(3)
log = (out/'daemon.log').open('w')
process = subprocess.Popen([str(daemon),'serve','--bundle-dir',str(bundle),'--pub-key-file',str(run.ROOT/'.cache/keys/dev-bundle.pub'),'--state-dir',str(state),'--endpoint',endpoint,'--ready-file',str(out/'ready.json'),'--max-sandboxes','1','--max-rss-mb','2048','--max-storage-mb','3072'], stdout=log,stderr=subprocess.STDOUT,creationflags=run.FLAGS)
sid = None
result = {'bundle_manifest_sha256':hashlib.sha256((bundle/'manifest.v1').read_bytes()).hexdigest(), 'state_directory':str(state.relative_to(run.ROOT))}
try:
    ready_deadline = time.monotonic()+30
    while not (out/'ready.json').exists():
        if process.poll() is not None or time.monotonic()>ready_deadline:
            raise RuntimeError('Daemon not ready')
        time.sleep(.1)
    result['spawn'] = cli('spawn','--accel','software','--network','isolated','--vcpus','1','--ram-mb','1024','--rss-mb','2048','--disk-mb','2048','--storage-mb','3072','--ttl-secs','300')
    sid = result['spawn'].get('id') or result['spawn']['sandbox_id']
    result['qemu'] = run.qemu_child(process.pid,'nehalem')
    command = """
printf 'ROOT CONTROLLERS\\n'
cat /sys/fs/cgroup/cgroup.controllers
printf 'ROOT SUBTREE\\n'
cat /sys/fs/cgroup/cgroup.subtree_control
printf 'EXEC CGROUP\\n'
cat /proc/self/cgroup
leaf=$(awk -F: '$1 == "0" { print $3 }' /proc/self/cgroup)
printf 'EXEC PIDS MAX\\n'
if test -f "/sys/fs/cgroup$leaf/pids.max"; then cat "/sys/fs/cgroup$leaf/pids.max"; else printf 'absent\\n'; fi
printf 'AGENT EXECUTABLES\\n'
for p in /proc/[0-9]*; do
    executable=$(readlink "$p/exe" 2>/dev/null || true)
    case "$executable" in
        *sandbox-agent*) printf '%s %s\\n' "$p" "$executable"; sha256sum "$p/exe"; cat "$p/cgroup";;
    esac
done
printf 'INIT EXE\\n'
sha256sum /proc/1/exe
"""
    result['probe'] = cli('exec',sid,'--deadline-secs','30','--','/bin/sh','-c',command,timeout=60)
    assert result['probe']['exit_code']==0
finally:
    if sid:
        result['destroy'] = cli('destroy',sid)
    result['final_status'] = cli('status')
    process.terminate()
    try: process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    log.close()
    result['remaining_overlays'] = len(list(state.rglob('*.qcow2')))
    run.write_json(out/'result.json',result)
assert result['remaining_overlays']==0 and result['final_status']['active_sandboxes']==0
print(json.dumps(result,indent=2))
