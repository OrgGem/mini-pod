"""Summarize diagnostic counters without treating them as uninstrumented latency."""
import argparse
import json
from pathlib import Path
from bisect import bisect_left, bisect_right
from analyze import percentiles, read_json, rows


def http_phases(row):
    marks = [float(row[k]) for k in ['connect_ms', 'sent_ms', 'first_byte_ms', 'body_complete_ms', 'eof_ms']]
    if any(b < a for a, b in zip([0.0] + marks, marks)):
        raise ValueError('HTTP timestamps must be monotonic')
    return dict(zip(['connect_ms', 'send_ms', 'wait_first_byte_ms', 'read_body_ms', 'wait_eof_ms'],
                    [b - a for a, b in zip([0.0] + marks, marks)]))


def clock_bounds(samples):
    low = max(s['host_before_ns'] - s['guest_ns'] for s in samples)
    high = min(s['host_after_ns'] - s['guest_ns'] for s in samples)
    if low > high:
        raise ValueError('Clock probes have no consistent offset interval')
    return low, high


def summarize(directory):
    guest = directory / 'run-1/guest'
    measurements = []
    for row in rows(guest / 'profile.tsv'):
        label = row['label']
        response_path = f'{label}.json' if label.startswith('engine-') else f'query-{label}.json'
        response = read_json(guest / response_path)
        timing = response.get('profile', {}).get('xerj_timing', {})
        counters = row['cpu_ns'] != 'NA'
        measurements.append({
            'label': label, 'elapsed_ms': float(row['elapsed_ms']), 'took_ms': response['took'],
            **http_phases(row),
            'server_cpu_ms': int(row['cpu_ns']) / 1e6 if counters else None,
            'server_runqueue_ms': int(row['runqueue_ns']) / 1e6 if counters else None,
            'minor_faults': int(row['minor_faults']) if counters else None, 'major_faults': int(row['major_faults']) if counters else None,
            'read_bytes': int(row['read_bytes']) if counters else None, 'vanished_threads': int(row['vanished_threads']) if counters else None,
            'snapshot_ms': float(row['before_snapshot_ms']) + float(row['after_snapshot_ms']),
            'query_phase_ms': timing.get('query_phase_nanos', 0) / 1e6 if timing else None,
            'fetch_phase_ms': timing.get('fetch_phase_nanos', 0) / 1e6 if timing else None,
            'request_cache_markers': [s.get('request_cache') for s in response.get('profile', {}).get('shards', [])],
        })
    groups = {}
    capabilities = (guest / 'profile-capabilities.txt').read_text()
    cpu_samples = [r['server_cpu_ms'] for r in measurements if r['server_cpu_ms'] is not None]
    if cpu_samples and (sum(cpu_samples) == 0 or capabilities.strip() != 'sched_schedstats=1'):
        raise ValueError('Scheduler counters unavailable or disabled; cannot interpret zeros as measured CPU/runqueue time')
    for name, part in [('first', [r for r in measurements if r['label'].startswith('0-')]),
                       ('warm', [r for r in measurements if not r['label'].startswith(('0-', 'engine-'))]),
                       ('engine', [r for r in measurements if r['label'].startswith('engine-')])]:
        fields = ['elapsed_ms', 'took_ms', 'server_cpu_ms', 'server_runqueue_ms', 'snapshot_ms',
                  'connect_ms', 'wait_first_byte_ms', 'read_body_ms', 'wait_eof_ms']
        groups[name] = {key: percentiles([r[key] for r in part]) if all(r[key] is not None for r in part) else None for key in fields}
        for key in ['major_faults', 'read_bytes', 'vanished_threads']:
            groups[name][key] = sum(r[key] for r in part) if all(r[key] is not None for r in part) else None
        groups[name]['slowest'] = sorted(part, key=lambda r: r['elapsed_ms'], reverse=True)[:8]
    result = {'method': 'All 48 queries; per-request process counters include snapshot windows; runqueue sums across threads are not exclusive latency.',
              'capabilities': capabilities, 'groups': groups, 'requests': measurements}
    if (directory / 'run-1/clock-before.json').exists():
        bounds = {name: clock_bounds(read_json(directory / f'run-1/clock-{name}.json')) for name in ['before', 'after']}
        low, high = min(b[0] for b in bounds.values()), max(b[1] for b in bounds.values())
        host = rows(directory / 'run-1/host-memory.tsv')
        timestamps = [int(r['utc_ns']) for r in host]
        assert timestamps == sorted(timestamps), 'Host wall clock regressed'
        profile_rows = {r['label']: r for r in rows(guest / 'profile.tsv')}
        windows = []
        for group in ['first', 'warm']:
            for item in groups[group]['slowest'][:3]:
                row = profile_rows[item['label']]
                begin = int(row['utc_ns']) + low
                end = int(row['utc_ns']) + high + int(float(row['elapsed_ms']) * 1e6)
                left = bisect_right(timestamps, begin) - 1
                right = bisect_left(timestamps, end)
                if left < 0 or right >= len(host):
                    raise ValueError('Host samples do not bracket query')
                a, b = host[left], host[right]
                windows.append({'label': item['label'], 'request_elapsed_ms': item['elapsed_ms'],
                    'host_window_ms': (timestamps[right] - timestamps[left]) / 1e6,
                    'qemu_cpu_ms': float(b['qemu_cpu_ms']) - float(a['qemu_cpu_ms']),
                    'qemu_page_faults': int(b['qemu_page_faults']) - int(a['qemu_page_faults'])})
        result['host_correlation'] = {'offset_bounds_ns': bounds,
            'assumption': 'Guest/host offset stays within endpoint probe envelope. Windows include alignment uncertainty and sampler padding; QEMU CPU covers all QEMU threads, not just this request.',
            'windows': windows}
    (directory / 'profiling-summary.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({k: {n: v for n, v in g.items() if n != 'slowest'} for k, g in groups.items()}, indent=2))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    summarize(parser.parse_args().directory)
