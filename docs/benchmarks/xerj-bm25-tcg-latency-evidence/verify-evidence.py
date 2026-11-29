"""Check provenance, captured bytes, reindex and cleanup for every latency VM."""
import hashlib
import json
import subprocess
from pathlib import Path

root = Path.cwd()
base = root / 'docs/benchmarks/xerj-bm25-tcg-latency-evidence'
new_driver = '423c30c9ecd42b278cb9de4edffbbf5ac3e6e8877ba2395fc2208913410bc637'
old_driver = '30475185f68ff8a3fcd233c24bfc3547cbb49c3ca3fbd8658b6324bcd84f5ddf'
expected = {
    '.cache/xerj-spike/bin/xerj': '6850361a0b5f82e6b7098b649089d19ea85013dc9b0e43cf8f9dc02495f89239',
    '.cache/xerj-spike/bin/guest-bench': new_driver,
    '.cache/xerj-spike/payload/guest-bench': new_driver,
    '.cache/xerj-spike/bin/guest-bench-split-write': old_driver,
    '.cache/xerj-spike/bin/sandboxd-nehalem.exe': 'cf38638c5744f7b63fc9f36454f8bc9ac353c5308f637c190cce9cd58d40aa3a',
    'target/release/sandboxd.exe': '22b93f56de57d1f08ee217d6f848133da1e566cc61699bbd8981206b50650661',
    'scripts/benchmarks/xerj/queries.json': 'a099f4013774a516617aa6d1b402e20ead47b1b8e4983159258ee3f9aabf2f1e',
    '.cache/bundles-perf/8c7be5d/x86_64/manifest.v1': '9dc1bf1853cc648dcb50869269327d5b215b263b6ea5101907f46a892d8d131e',
}
for name, digest in expected.items():
    assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, name
assert subprocess.check_output(['git','-C','.cache/xerj-spike/source','rev-parse','HEAD'], text=True).strip() == '35ccd192508027cccc1b3e69f3b6721cb17cac64'
assert not subprocess.check_output(['git','-C','.cache/xerj-spike/source','status','--porcelain'], text=True).strip()
prior = json.loads((root / 'docs/benchmarks/xerj-bm25-tcg-simd-evidence/nehalem/summary.json').read_text(encoding='utf-8'))
count = files = 0
for directory in base.iterdir():
    if not directory.is_dir():
        continue
    manifest = json.loads((directory / 'raw-manifest.json').read_text())
    raw = root / manifest['raw_directory']
    for name, item in manifest['files'].items():
        data = (raw / name).read_bytes()
        assert len(data) == item['bytes'] and hashlib.sha256(data).hexdigest() == item['sha256'], name
        files += 1
    summary = json.loads((directory / 'summary.json').read_text(encoding='utf-8'))
    for key in ['xerj_sha256', 'daemon_sha256', 'bundle_manifest_sha256']:
        assert summary['metadata'][key] == prior['metadata'][key], key
    assert summary['metadata']['guest_bench_sha256'] == (old_driver if directory.name == 'diagnostic' else new_driver)
    assert (directory / 'summary.json').read_bytes() == (raw / 'summary.json').read_bytes()
    assert json.loads((directory / 'final-status.json').read_text())['active_sandboxes'] == 0
    state = root / summary['metadata']['state_directory']
    assert not list(state.rglob('*.qcow2'))
    for run in summary['runs']:
        count += 1
        assert run['integration_checks_passed'] and not run['invalid_opcode_traps']
        for filename, generation, records in [('unchanged-index.log', 1, 3719), ('changed-index.log', 2, 3720)]:
            log = (directory / f"run-{run['run']}" / filename).read_text()
            assert f'generation {generation} committed' in log and f'{records} records live' in log
assert count == 7, count
harness = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (root / 'scripts/benchmarks/xerj').iterdir() if p.suffix in {'.py', '.rs', '.sh', '.json'}}
(base / 'verification.json').write_text(json.dumps({'vm_count': count, 'raw_files_verified': files,
    'raw_hashes_verified': True, 'xerj_worktree_clean': True, 'verified_hashes': expected,
    'harness_sha256': harness}, indent=2) + '\n')
print(f'{count} VMs and {files} raw files verified: pins, hashes, reindex, no overlays, inactive final state')
