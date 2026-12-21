"""Summarize controlled loopback benchmark JSONL runs, without merging percentiles."""
import json, sys, statistics
from pathlib import Path

def read_rows(name):
    return [json.loads(line) for line in Path(name).read_text().splitlines() if line]

def stats(rows):
    assert rows
    median=lambda fn:round(statistics.median([fn(r) for r in rows]),4)
    return dict(rounds=len(rows), errors=sum(r["errors"] for r in rows),
        requests=sum(r["total"] for r in rows),
        median_of_rounds=dict(rss_mib=median(lambda r:r['rss_bytes']/1048576),
            cpu_pct=median(lambda r:r['cpu_pct']), db_mib=median(lambda r:r['db_bytes']/1048576),
            handshakes_ms=median(lambda r:statistics.mean(r['handshakes_ms'])),
            collection_ms=median(lambda r:r['collection_ms']), freshness_ms=median(lambda r:r['age_s']*1000),
            tools_ms={t:{p:median(lambda r:r['api_ms'][t][p]) for p in ('p50','p95','p99')}
                      for t in ('fleet_status','server_diagnose')}))

if __name__=='__main__':
    old,new,pairs,sync=sys.argv[1:]
    paired=read_rows(pairs)
    summary={v:stats([r for r in paired if r['version']==v]) for v in ('2.9.0','3.0.0')}
    data=dict(method='Local debug build on macOS. Median of per-round nearest-rank percentiles. CPU is process use during active loopback traffic.',
        summary=summary, inventory=json.loads(Path(sync).read_text()),paired=paired,
        pre_change=read_rows(old),post_change=read_rows(new))
    print(json.dumps(data,indent=2))

