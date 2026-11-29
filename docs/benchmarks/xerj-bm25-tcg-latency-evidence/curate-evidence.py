"""Copy compact review evidence while hashing every retained raw artifact."""
import hashlib
import json
import shutil
import sys
from pathlib import Path

root = Path.cwd()
base = root / 'docs/benchmarks/xerj-bm25-tcg-latency-evidence'
base.mkdir(exist_ok=True)
(base / '.gitattributes').write_text(
    '# Preserve captured bytes and console padding.\n'
    '* -text whitespace=blank-at-eol,blank-at-eof,space-before-tab,cr-at-eol\n'
    '**/*.log -whitespace\n**/cpuinfo -whitespace\n**/probes.tsv -whitespace\n', encoding='utf-8')
for arg in sys.argv[1:]:
    label, run_name = arg.split('=', 1)
    raw = root / '.cache/xerj-spike/runs' / run_name
    out = base / label
    out.mkdir(exist_ok=True)
    summary = json.loads((raw / 'summary.json').read_text(encoding='utf-8'))
    shutil.copyfile(raw / 'summary.json', out / 'summary.json')
    for name in ['final-status.json', 'doctor.json']:
        shutil.copyfile(raw / name, out / name)
    for run in summary['runs']:
        source = raw / f"run-{run['run']}"
        target = out / source.name
        target.mkdir(exist_ok=True)
        for name in ['host-memory.tsv', 'guest-sha256.json', 'qemu.json']:
            shutil.copyfile(source / name, target / name)
        for name in ['measurements.tsv', 'queries.tsv', 'memory.tsv', 'probes.tsv',
                     'index.log', 'unchanged-index.log', 'changed-index.log',
                     'freshness-added.json', 'mapping.json', 'initial-flush.json',
                     'final-flush.json', 'count.json', 'kernel.log', 'cpuinfo']:
            shutil.copyfile(source / 'guest' / name, target / name)
        responses = {path.stem.removeprefix('query-0-'): json.loads(path.read_text(encoding='utf-8'))
                     for path in sorted((source / 'guest').glob('query-0-*.json'))}
        (target / 'first-pass-responses.json').write_text(json.dumps(responses, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    manifest = {'raw_directory': raw.relative_to(root).as_posix(), 'files': {}}
    for path in sorted(raw.rglob('*')):
        if path.is_file():
            data = path.read_bytes()
            manifest['files'][path.relative_to(raw).as_posix()] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
    (out / 'raw-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    print(label, len(summary['runs']), 'VMs', len(manifest['files']), 'raw files')
