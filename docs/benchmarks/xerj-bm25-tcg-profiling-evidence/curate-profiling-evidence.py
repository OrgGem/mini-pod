"""Retain reviewable profiling evidence and hashes of all local raw captures."""
import hashlib,json,shutil
from pathlib import Path
root=Path.cwd(); cache=root/'.cache/xerj-spike'
base=root/'docs/benchmarks/xerj-bm25-tcg-profiling-evidence'
base.mkdir(exist_ok=True)
(base/'.gitattributes').write_text('* -text whitespace=blank-at-eol,blank-at-eof,space-before-tab,cr-at-eol\n**/*.log -whitespace\n**/cpuinfo -whitespace\n**/probes.tsv -whitespace\n**/profile-capabilities.txt -whitespace\n')
labels=['counters-1','http-default','http-two','no-cache','default-1','two-1','two-2','default-2','default-3','two-3']
for label in labels:
    record=json.loads((cache/f'profiling-{label}.json').read_text(encoding='utf-8-sig'))
    raw=root/record['raw_directory']; out=base/label; out.mkdir(exist_ok=True)
    for name in ['summary.json','final-status.json','doctor.json','retrieval-acceptance.json','profiling-summary.json']:
        if (raw/name).exists(): shutil.copyfile(raw/name,out/name)
    source=raw/'run-1'; target=out/'run-1'; target.mkdir(exist_ok=True)
    for name in ['host-memory.tsv','guest-sha256.json','qemu.json','clock-before.json','clock-after.json']:
        if (source/name).exists(): shutil.copyfile(source/name,target/name)
    for name in ['measurements.tsv','queries.tsv','memory.tsv','probes.tsv','index.log','unchanged-index.log','changed-index.log','freshness-added.json','mapping.json','initial-flush.json','final-flush.json','count.json','kernel.log','cpuinfo','profile.tsv','profile-capabilities.txt','thread-names.tsv','kernel-version','guest-clocksource']:
        if (source/'guest'/name).exists(): shutil.copyfile(source/'guest'/name,target/name)
    responses={p.stem.removeprefix('query-0-'):json.loads(p.read_text(encoding='utf-8-sig')) for p in sorted((source/'guest').glob('query-0-*.json'))}
    (target/'first-pass-responses.json').write_text(json.dumps(responses,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    manifest={'raw_directory':record['raw_directory'],'files':{}}
    for path in sorted(raw.rglob('*')):
        if path.is_file():
            data=path.read_bytes()
            manifest['files'][path.relative_to(raw).as_posix()]={'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
    (out/'raw-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
for name in ['run-profiling.py','run-profile-benchmark.py','profiling-benchmark-order.json','profiling-benchmark.log','profiling-driver-build.log','profiling-pilot-build.log','profiling-harness-tests.log','profiling-limits-probe.json','probe-bundle-capability.py']:
    shutil.copyfile(cache/name,base/name)
shutil.copyfile(cache/'profiling-bundle-capability/result.json',base/'bundle-capability.json')
for name in ['curate-profiling-evidence.py','verify-profiling-evidence.py']:
    shutil.copyfile(cache/name,base/name)
print('Curated',len(labels),'workload VMs plus one capability probe')
