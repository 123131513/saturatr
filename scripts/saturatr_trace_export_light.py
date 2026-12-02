#!/usr/bin/env python3
"""Lightweight read-only export: bandwidth summaries, bounded timestamp excerpts, existing PNGs."""
import argparse
import csv
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import tarfile
import tempfile
from collections import Counter
from statistics import median
import shutil

DIRECTIONS = ('uplink', 'downlink')
CAPTURE_KEYS = ('session','duration','capture_started_utc','capture_finished_utc','client_exit_code','recovery','download_verified','local_ip','dev','test_ip','test_dev','server','ping_count','ping_interval','stage','status')
PING_KEYS = ('transmitted','received','packet_loss','packet_loss_percent','loss_percent','loss_pct','loss_rate','rtt_min_ms','rtt_avg_ms','rtt_max_ms','rtt_mdev_ms','min_ms','avg_ms','max_ms','mdev_ms','rtt_ms','rtt','recovery_measurement','count','interval','started_utc','finished_utc')
STAT_KEYS = ('packets','first_ms','last_ms','span_ms','nonmonotonic','same_ms','max_gap_ms','gaps_ge_100ms','gaps_ge_500ms','max_packets_per_ms','mean_mbps')

def read_json(path):
    if not path.is_file():
        return {}, None
    try:
        d = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(d, dict):
            raise ValueError('expected JSON object')
        return d, None
    except (OSError, ValueError) as e:
        return {}, f'{path.name}: {type(e).__name__}'

def scalars(d, keys):
    return {k:d[k] for k in keys if k in d and (d[k] is None or isinstance(d[k],(str,int,float,bool)))}

def ping_meta(d):
    out = scalars(d, PING_KEYS)
    for k in ('rtt','rtt_ms'):
        if isinstance(d.get(k),dict):
            out[k] = scalars(d[k], ('min','avg','max','mdev','min_ms','avg_ms','max_ms','mdev_ms'))
    return out

def report_meta(d):
    out = scalars(d, ('session','payload_bytes','ipv4_packet_bytes','time_basis'))
    out['directions'] = {}
    for direction in DIRECTIONS:
        item = (d.get('directions') or {}).get(direction,{}) if isinstance(d.get('directions'),dict) else {}
        if not isinstance(item,dict): continue
        row = scalars(item, ('data_records','unique_data','duplicate_data_records','ack_records','unique_ack','matched_ack','matched_ack_fraction','residual_bytes','data_without_observed_ack','ack_without_observed_data','window_at_1500_fraction'))
        for k in ('raw','mahimahi'):
            if isinstance(item.get(k),dict): row[k] = scalars(item[k], STAT_KEYS)
        out['directions'][direction] = row
    return out

def safe_file(base, name):
    if not isinstance(name,str) or Path(name).name != name or name in ('.','..'): return None
    p = base/name
    return p if p.is_file() and not p.is_symlink() else None

def discover(session, report):
    processed = session/'processed'
    base = processed if processed.is_dir() else session
    mapping = report.get('trace_files',{})
    found=[]; notes=[]
    for direction in DIRECTIONS:
        entry = mapping.get(direction,{}) if isinstance(mapping,dict) else {}
        for kind in ('mm','raw'):
            p = safe_file(base, entry.get('mahimahi' if kind=='mm' else 'raw')) if isinstance(entry,dict) else None
            if p:
                found.append((direction,kind,p,'report')); continue
            names=[]
            for f in base.iterdir():
                if not f.is_file() or f.is_symlink(): continue
                name=f.name.removesuffix('.pps')
                if kind=='raw': ok=bool(re.fullmatch(direction+r'-(?:raw|\d+-raw)',name))
                else: ok=bool(re.fullmatch(direction+r'-(?:mm|\d+)',name))
                if ok: names.append(f)
            # Prefer extensionless file when only suffix differs; never guess among sessions.
            unique={}
            for f in sorted(names,key=lambda p:(p.suffix=='.pps',p.name)):
                unique.setdefault(f.name.removesuffix('.pps'),f)
            if len(unique)==1:
                p=next(iter(unique.values()))
                legacy = (base == session and kind=='mm')
                found.append((direction,'legacy_unknown' if legacy else kind,p,'filename; legacy units unverified' if legacy else 'filename'))
            elif len(unique)>1: notes.append(f'{direction}/{kind}: ambiguous names {sorted(unique)}')
    return found, notes

def scan(p, max_ms):
    h=hashlib.sha256(); counts=Counter(); first=last=None; n=0; max_gap=0
    with p.open('rb') as f:
        before=p.stat()
        for line_no,line in enumerate(f,1):
            h.update(line)
            s=line.strip()
            if not s: continue
            if not re.fullmatch(rb'[0-9]+',s): raise ValueError(f'{p.name}:{line_no}: expected integer timestamp (ms)')
            t=int(s)
            if t>max_ms: raise ValueError(f'{p.name}:{line_no}: timestamp exceeds export limit {max_ms} ms')
            if last is not None and t<last: raise ValueError(f'{p.name}:{line_no}: timestamp decreases')
            if first is None: first=t
            if last is not None: max_gap=max(max_gap,t-last)
            last=t; n+=1; counts[t//100]+=1
        after=p.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns): raise ValueError(f'{p.name}: file changed during scan')
    if n==0: raise ValueError(f'{p.name}: empty')
    return counts,dict(first_ms=first,last_ms=last,span_ms=last-first,packets=n,max_gap_ms=max_gap,sha256=h.hexdigest(),size_bytes=after.st_size)

def write_bins(path, counts, meta, packet_bytes):
    first,last=meta['first_ms'],meta['last_ms']
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f); w.writerow(['bin_ms','start_ms','end_ms_exclusive','packets','nominal_mbps','edge_window'])
        for width in (100,1000):
            for b in range(first//width,last//width+1):
                start=b*width; end=start+width
                n=sum(counts.get(k,0) for k in range(start//100,end//100))
                edge=int(start<=first or end>last)
                rate=f'{n*packet_bytes*8/(width*1000):.6f}' if packet_bytes else ''
                w.writerow([width,start,end,n,rate,edge])

def choose_samples(counts, meta, limit, radius, row_cap):
    """Use packet counts, not assumed absolute units; only complete interior seconds."""
    first, last = meta['first_ms'], meta['last_ms']
    lo, hi = first//1000+1, last//1000-1
    values = {t:sum(counts.get(b,0) for b in range(t*10,t*10+10))
              for t in range(lo,hi+1)}
    ranked=[]
    for t,n in values.items():
        left=[values[i] for i in range(t-5,t) if i in values]
        right=[values[i] for i in range(t+1,t+6) if i in values]
        if len(left)<2 or len(right)<2: continue
        ref=min(median(left),median(right))
        if ref<=0: continue
        ratio=n/ref
        ranked.append((ratio,n,t,ref))
    ranked.sort()
    selected=[]
    for ratio,n,t,ref in ranked:
        if len(selected)>=limit: break
        if ratio>0.25 and selected: break
        a,b=max(lo,t-radius),min(hi+1,t+radius+1)
        if any(a<e['end_ms_exclusive']//1000 and b>e['start_ms']//1000 for e in selected): continue
        total=sum(values[i] for i in range(a,b))
        while total>row_cap and (a<t or b>t+1):
            # Trim farther flank, keeping the entire anchor second.
            if t-a >= b-t-1 and a<t: total-=values[a]; a+=1
            elif b>t+1: b-=1; total-=values[b]
            else: break
        if total>row_cap: continue
        selected.append(dict(anchor_s=t,start_ms=a*1000,end_ms_exclusive=b*1000,
                             packets=total,anchor_packets=n,reference_packets=ref,
                             ratio=round(ratio,6),selection='candidate' if ratio<=0.25 else 'fallback_lowest_ratio'))
    # If too short / flat for a local ratio, retain one bounded interior sample.
    if not selected and limit and values:
        t=min(values,key=lambda i:(values[i],i))
        if values[t]<=row_cap:
            selected.append(dict(anchor_s=t,start_ms=t*1000,end_ms_exclusive=(t+1)*1000,
                                 packets=values[t],selection='fallback_lowest_count_no_context'))
    return selected

def write_samples(p, target, prefix, samples, digest):
    if not samples: return
    folder=target/'samples'; folder.mkdir(exist_ok=True)
    handles=[]; h=hashlib.sha256(); written=[0]*len(samples)
    try:
        for i,e in enumerate(samples):
            name=f'{prefix}-anchor-{e["anchor_s"]}s.txt'
            e['file']=f'samples/{name}'
            handles.append((folder/name).open('w',encoding='ascii'))
        with p.open('rb') as f:
            for line in f:
                h.update(line)
                if not line.strip(): continue
                t=int(line)
                for i,e in enumerate(samples):
                    if e['start_ms']<=t<e['end_ms_exclusive']:
                        handles[i].write(f'{t}\n'); written[i]+=1
        if h.hexdigest()!=digest or written!=[e['packets'] for e in samples]:
            raise ValueError(f'{p.name}: changed during sample extraction')
    except BaseException:
        for f in handles: f.close()
        for e in samples:
            if 'file' in e: (target/e['file']).unlink(missing_ok=True)
        raise
    finally:
        for f in handles: f.close()

def copy_images(session,target,args,budget):
    base=session/'processed' if (session/'processed').is_dir() else session
    names=['bandwidth-mm-1000ms.png','bandwidth-1000ms.png','bandwidth-raw-1000ms.png']
    if args.images=='all': names+=['bandwidth-mm-100ms.png','bandwidth-100ms.png','bandwidth-raw-100ms.png']
    result=[]
    if args.images=='none': return result,budget
    for name in names:
        p=safe_file(base,name)
        if not p: continue
        size=p.stat().st_size
        if size>budget or size>args.max_image_mib*1024**2:
            result.append(dict(filename=name,status='skipped_size_limit',size_bytes=size)); continue
        folder=target/'images'; folder.mkdir(exist_ok=True)
        shutil.copyfile(p,folder/name); budget-=size
        result.append(dict(filename=name,status='copied',size_bytes=size,file=f'{session.name}/images/{name}'))
    return result,budget

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--results',type=Path,default=Path('~/saturatr/results'))
    ap.add_argument('--output',type=Path,default=None)
    ap.add_argument('--session',action='append',help='Exact directory name; repeat to select multiple')
    ap.add_argument('--samples',type=int,default=3,help='Maximum sample windows per MM/legacy direction (0 disables)')
    ap.add_argument('--sample-radius',type=int,default=3,help='Seconds on each side of anchor, before row cap trimming')
    ap.add_argument('--sample-max-rows',type=int,default=20000,help='Maximum exact timestamps per sample')
    ap.add_argument('--images',choices=['1s','all','none'],default='1s')
    ap.add_argument('--image-budget-mib',type=float,default=8,help='Total uncompressed PNG size limit')
    ap.add_argument('--max-image-mib',type=float,default=1.5,help='Per-PNG size limit')
    ap.add_argument('--max-duration-hours',type=float,default=48)
    args=ap.parse_args(); root=args.results.expanduser().resolve()
    if not 0<=args.samples<=10 or not 0<=args.sample_radius<=30 or not 1<=args.sample_max_rows<=100000: ap.error('invalid sample limits')
    if not 0<=args.image_budget_mib<=100 or not 0<args.max_image_mib<=20: ap.error('invalid image limits')
    if not root.is_dir(): ap.error(f'not a directory: {root}')
    if not 0<args.max_duration_hours<=168: ap.error('max-duration-hours must be in (0, 168]')
    now=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    output=(args.output or Path.home()/f'saturatr-trace-review-{now}.tar.gz').expanduser().resolve()
    if output.exists(): ap.error(f'output already exists: {output}')
    output.parent.mkdir(parents=True,exist_ok=True)
    sessions=[p for p in sorted(root.iterdir()) if p.is_dir() and not p.is_symlink() and re.fullmatch(r'(?:\d+|run-[\w-]+)',p.name)]
    if args.session:
        missing=set(args.session)-{p.name for p in sessions}
        if missing: ap.error(f'unknown session(s): {sorted(missing)}')
        sessions=[p for p in sessions if p.name in args.session]
    manifest={'schema':2,'created_utc':now,'bin_widths_ms':[100,1000],'edge_policy':'first and last observed bins marked; no padding beyond observed timestamps; interior zero bins retained','time_basis':'as stored; directions independently zeroed in V3.x, not synchronized','include_mm':False,'sample_settings':dict(max_windows=args.samples,radius_s=args.sample_radius,max_rows=args.sample_max_rows,screening_ratio=0.25),'image_settings':dict(mode=args.images,budget_mib=args.image_budget_mib,max_image_mib=args.max_image_mib),'sessions':[]}
    image_budget=int(args.image_budget_mib*1024**2)
    with tempfile.TemporaryDirectory(prefix='saturatr-export-') as tmp:
        stage=Path(tmp)
        for session in sessions:
            report,err=read_json(session/'processed'/'report.json'); cap,err2=read_json(session/'capture.json'); ping,err3=read_json(session/'ping.json')
            found,notes=discover(session,report)
            row={'directory':session.name,'capture':scalars(cap,CAPTURE_KEYS),'ping':ping_meta(ping),'report':report_meta(report),'traces':[],'notes':notes+[e for e in (err,err2,err3) if e]}
            manifest['sessions'].append(row)
            if not found:
                row['status']='no_trace'; print(f'{session.name}: no trace, skipped',flush=True); continue
            target=stage/session.name; target.mkdir()
            for direction,kind,p,source in found:
                print(f'{session.name}: {direction}/{kind} {p.name}',flush=True)
                entry={'direction':direction,'kind':kind,'filename':p.name,'identification':source}; row['traces'].append(entry)
                try:
                    counts,meta=scan(p,int(args.max_duration_hours*3600000))
                    packet_bytes=1500 if kind=='mm' else None
                    if kind=='raw':
                        value=report.get('ipv4_packet_bytes')
                        if isinstance(value,int) and 0<value<=65535: packet_bytes=value
                        elif isinstance(report.get('payload_bytes'),int) and 0<report['payload_bytes']<=65507: packet_bytes=report['payload_bytes']+28
                    name=f'{direction}-{kind}-bins.csv'
                    write_bins(target/name,counts,meta,packet_bytes)
                    entry.update(meta,packet_bytes=packet_bytes,bins=f'{session.name}/{name}',status='ok')
                    if kind in ('mm','legacy_unknown') and args.samples:
                        samples=choose_samples(counts,meta,args.samples,args.sample_radius,args.sample_max_rows)
                        write_samples(p,target,f'{direction}-{kind}',samples,meta['sha256'])
                        entry['samples']=samples
                        for sample in samples: sample['file']=f'{session.name}/'+sample['file']
                except (OSError,ValueError) as e:
                    entry.update(status='error',error=str(e)); print(f'  WARNING: {e}',flush=True)
            row['images'],image_budget=copy_images(session,target,args,image_budget)
            row['status']='ok' if all(t['status']=='ok' for t in row['traces']) else 'partial_or_invalid'
        (stage/'manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        (stage/'README.txt').write_text('Read-only summary of measured traces. No timestamps changed.\nCSV nominal_mbps uses the full bin width; exclude edge_window=1 for detection.\nEmpty interior bins are zero; no padding after last observation.\nMM=1500 B service opportunities; raw bytes from report metadata, unknown units left blank.\nLegacy trace units unverified: inspect before use.\nNo client/server logs, full capture.json, or credentials intentionally exported.\nReview manifest before sharing (contains local IP and server if present).\nNo full trace files included. Samples retain exact original timestamps (not re-zeroed); start/end in manifest, end exclusive. Candidate ratio is screening only, not a confirmed fault; fallback samples are explicitly marked. Empty samples mean no opportunities within their bounds. PNGs copied from existing results, not regenerated. Image sizes capped; skipped images noted in manifest.\n',encoding='utf-8')
        # Create exclusively; remove incomplete archive on failure.
        with output.open('xb') as raw:
            try:
                with tarfile.open(fileobj=raw,mode='w:gz',compresslevel=3) as tar:
                    for p in sorted(stage.rglob('*')):
                        if p.is_file(): tar.add(p,arcname=str(p.relative_to(stage)),recursive=False)
            except BaseException:
                raw.close(); output.unlink(missing_ok=True); raise
    print(f'Archive: {output} ({output.stat().st_size/1024/1024:.2f} MiB)')
    print('Sessions:',len(manifest['sessions']),'valid traces:',sum(t['status']=='ok' for r in manifest['sessions'] for t in r['traces']))

if __name__=='__main__': main()
