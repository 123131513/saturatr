#!/usr/bin/env python3
"""Saturatr -> 180 s fault-injected traces -> paired mpshell configurations.

Run on Ubuntu as the normal user (not sudo):
  python3 saturatr_trace_mpshell.py
  python3 saturatr_trace_mpshell.py --mpshell /absolute/path/to/mpshell
  python3 saturatr_trace_mpshell.py --skip-mpshell   # generation/static checks only
  python3 saturatr_trace_mpshell.py --validate-only /path/to/generated/run
  python3 saturatr_trace_mpshell.py --retime-from /path/to/generated/run --rtt-stat p10

Defaults: only the four specified sessions; both measured directions are eligible
as the *emulated uplink* (use --source-direction uplink to restrict). Downlink is
always 24M.down. Nonoverlapping 180 s source slices; discard incomplete tails.
Same fast/slow pair is emitted with measured baseline and explicitly synthetic
high-heterogeneity delay. Baseline = round-half-up(P10 ICMP RTT / 2); it is an
estimate, not a measured one-way delay. Slow-path synthetic delay is at least
--delay-gap-ms greater than fast-path delay (default 50 ms). Raw traces untouched.
V2.6: accept truncated PTY prompts after readiness banner, set terminal width,
concise scoped output by default (--verbose for full details).
V2.5: default PTY interactive launcher, independent shell exit marker;
command mode retained for comparison.
V2.4: file-based probe options, explicit child exit record, launcher controls on
exit mismatch, single-config and runtime-only validation.
V2.3: non-root mpshell, point-to-point peer probing, separate topology/route/ICMP results.
V2.2: P10 default, existing-run retiming and bounded smoke.
V2.1: preserve the raw arrival time origin even when the first calibrated
MM opportunity is later than 0 ms; verify it against report.json instead.
All outputs are in a new directory. Every config has a dual-uplink 1 s PNG
and a source/derived comparison PNG (unless --no-plot or matplotlib missing).
These are trace opportunity rates, not measured application goodput. Final
output lists the relevant absolute paths, including on validation failure;
--verbose lists per-config paths and detailed successful probes. To regenerate
plots on an existing run, use --validate-only RUN --skip-mpshell.
mpshell CLI default: mpshell CONFIG in a pseudo-terminal; run probe then exit.
Use --launcher-mode command for the old noninteractive invocation. For a different installed CLI,
use --mpshell-command with {config}, {probe}, {result}, {targets}, {baseline}.
Default launcher passes a probe request file rather than JSON argv.
Use --validate-only RUN --runtime-only --only-config ID to diagnose one case.
Runtime validation requires ingress0/1 topology and bound route lookups.
ICMP is reported separately; --require-icmp makes it mandatory. No public
probing by default: use --probe-target (repeatable); defaults to 10.0.0.1 on this testbed.
This does not validate 180 s throughput, RTT or end-to-end delivery.
"""
import argparse
import csv
import datetime as dt
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
from collections import Counter

FAST = ('1796028125', '1796043337')
SLOW = ('1796176470', '1796179117')
SESSIONS = FAST + SLOW
SEG = 180
DOWN = str(Path.home() / 'mahimahi/traces/24M.down')
QUEUE = dict(type='codel', packets=500, target=5, interval=100)


def dump(p, obj):
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False)+'\n')


def load(p):
    return json.loads(p.read_text())


def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024), b''): h.update(b)
    return h.hexdigest()


def rng_for(seed, *parts):
    return random.Random(int.from_bytes(hashlib.sha256(('|'.join(map(str,(seed,)+parts))).encode()).digest()[:8],'big'))


def scan(p):
    """Strict integer millisecond timestamps; count by second, including gaps."""
    counts=[]; first=None; last=-1; total=0; h=hashlib.sha256()
    with p.open('rb') as f:
        for line in f:
            h.update(line)
            v=line.strip()
            if not v: continue
            if not v.isdigit(): raise ValueError(f'{p}: invalid timestamp {v[:50]!r}')
            t=int(v)
            if t<last: raise ValueError(f'{p}: backward timestamp {last}->{t}')
            if first is None: first=t
            last=t; total+=1; s=t//1000
            if s>=len(counts): counts.extend([0]*(s+1-len(counts)))
            counts[s]+=1
    if first is None: raise ValueError(f'empty trace: {p}')
    return dict(first=first,last=last,total=total,counts=counts,sha256=h.hexdigest())


def spans(mask):
    out=[]; start=None
    for i,v in enumerate(list(mask)+[False]):
        if v and start is None: start=i
        elif not v and start is not None: out.append((start,i)); start=None
    return out


def detect_and_plan(counts, usable, args, identity):
    # Count -> Mbps: each opportunity = 1500 bytes. Skip first/last observed bin.
    b=[n*.012 for n in counts]; low=[v<=args.low_threshold for v in b]
    caps={}; events=[]; rng=rng_for(args.seed,identity,'events')
    natural=spans(low)
    occupied=set(i for s,e in natural if e-s>args.max_anchor for i in range(s,e))
    # Original long faults remain intact, including if an expansion approaches one.
    for s,e in natural:
        if e-s>args.max_anchor or s-args.reference<1 or e+args.reference>min(usable,len(b)-1): continue
        ref=min(statistics.median(b[s-args.reference:s]),statistics.median(b[e:e+args.reference]))
        if ref<args.min_reference or max(b[s:e])>args.relative*ref: continue
        requested=rng.randint(args.min_fault,args.max_fault)
        # Never truncate at a 180s boundary: skip if the full event cannot fit.
        end=s+requested
        if end>usable or (end-1)//SEG!=s//SEG or any(i in occupied for i in range(s,end)):
            events.append(dict(start=s,original_end=e,requested_end=end,status='skipped_boundary_or_overlap',reference_mbps=ref)); continue
        # Keep events distinct; do not overwrite natural long faults or other anchors.
        if any(a!=s and a<end and z>s for a,z in natural):
            events.append(dict(start=s,original_end=e,requested_end=end,status='skipped_other_low_event',reference_mbps=ref)); continue
        limit=rng.uniform(args.cap_min,args.cap_max)
        for i in range(s,end):
            cap=math.floor(limit*(1-args.variation*rng.random())/.012+1e-9)
            caps[i]=min(counts[i],max(0,cap)); occupied.add(i)
        events.append(dict(start=s,original_end=e,end=end,status='injected',reference_mbps=ref,cap_mbps=limit,original_counts=counts[s:end],target_counts=[caps[i] for i in range(s,end)]))
    return caps, events


def read_source(root, session, direction):
    p=root/session/'processed'; report=load(p/'report.json')
    name=report.get('trace_files',{}).get(direction,{}).get('mahimahi',f'{direction}-{session}')
    if Path(name).name!=name: raise ValueError('invalid report filename')
    f=p/name
    if not f.is_file(): raise FileNotFoundError(f)
    stats=scan(f)
    # V3.x uses the first RAW received packet as t=0. The 1428-byte
    # cumulative credit may not reach 1500 until a later packet arrives.
    # A positive first MM timestamp is therefore valid. Do NOT subtract it:
    # the initial silent interval is part of the measured timeline.
    direction_report=report.get('directions',{}).get(direction,{})
    expected=direction_report.get('mahimahi',{})
    raw=direction_report.get('raw',{})
    if raw.get('first_ms') is not None and raw['first_ms']!=0:
        raise ValueError(f'{f}: report raw timeline is not zero-origin')
    if expected.get('first_ms') is not None and expected['first_ms']!=stats['first']:
        raise ValueError(f'{f}: report first timestamp mismatch (file={stats["first"]}, report={expected["first_ms"]})')
    if stats['first']>0:
        print(f"  First MM opportunity: {stats['first']} ms; preserve initial gap (raw origin=0)",flush=True)
    if expected.get('packets') is not None and expected['packets']!=stats['total']: raise ValueError(f'{f}: report count mismatch')
    if expected.get('last_ms') is not None and expected['last_ms']!=stats['last']: raise ValueError(f'{f}: report last timestamp mismatch')
    return f,stats


def ping_samples(path):
    samples=[]
    for line in path.read_text(errors='replace').splitlines():
        m=re.search(r'\bicmp_seq=(\d+)\b.*?\btime([=<])([0-9.]+)\s*ms',line)
        if m:
            if m[2]!='=': raise ValueError(f'{path}: censored RTT value; cannot estimate exact percentile')
            samples.append((int(m[1]),float(m[3])))
    if len({i for i,_ in samples})!=len(samples):raise ValueError(f'{path}: duplicate ICMP sequence')
    return [v for _,v in samples]


def percentile(values,p):
    a=sorted(values); k=(len(a)-1)*p/100; lo=math.floor(k); hi=math.ceil(k)
    return a[lo]+(a[hi]-a[lo])*(k-lo)


def delay_metadata(root,session,args):
    p=root/session/'ping.json'; ping=load(p); r=dict(ping.get('rtt_ms') or {})
    log=p.with_name('ping.log'); samples=ping_samples(log) if log.is_file() else []
    if samples:
        if len(samples)!=ping.get('received',len(samples)):raise ValueError(f'{log}: sample count disagrees with ping.json')
        if any(not math.isfinite(v) or v<=0 for v in samples):raise ValueError(f'{log}: invalid RTT sample')
        for q in (5,10,25,50,95):r[f'p{q}']=percentile(samples,q)
    val=r.get(args.rtt_stat)
    if val is None or not math.isfinite(float(val)) or float(val)<=0: raise ValueError(f'{p}: unavailable/invalid RTT {args.rtt_stat}; percentiles require ping.log')
    return dict(session=session,rtt_ms=r,stat=args.rtt_stat,selected_rtt_ms=val,delay_ms=max(1,math.floor(float(val)/2+.5)),recovery_measurement=ping.get('recovery_measurement'),known_delayed_measurement=(session=='1796028125'),ping_sha256=sha(p),ping_log_sha256=sha(log) if log.is_file() else None,sample_count=len(samples),ping_log=str(log),loss_percent=ping.get('loss_percent'))


def rtt_outputs(out,delays,no_plot):
    with (out/'rtt-summary.csv').open('w',newline='') as f:
        fields=['session','sample_count','min','p5','p10','p25','p50','avg','p95','max','loss_percent','stat','delay_ms']
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for d in delays.values():w.writerow({k:d.get(k,d['rtt_ms'].get(k)) for k in fields})
    if no_plot:return
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError:return
    fig,ax=plt.subplots(figsize=(8,4.5))
    for d in delays.values():
        log=Path(d.get('ping_log',''))
        if not log.is_file():continue
        a=sorted(ping_samples(log))
        if a:ax.step(a,[(i+1)/len(a) for i in range(len(a))],where='post',label=d['session'])
    if ax.lines:
        ax.set(xlabel='ICMP RTT (ms)',ylabel='Empirical CDF',ylim=(0,1.02),xscale='log');ax.grid(alpha=.25);ax.legend();fig.tight_layout();fig.savefig(out/'rtt-cdf.png',dpi=160)
    plt.close(fig)


def write_segments(src,stats,caps,events,out,session,direction,args):
    # A bin is complete only if there is an observed timestamp at/after its end.
    nseg=min(args.max_segments, stats['last']//(SEG*1000))
    usable=nseg*SEG; counts=stats['counts']; paths=[]; segments=[]
    out.mkdir(parents=True,exist_ok=True)
    for k in range(nseg):
        start=k*SEG; end=start+SEG
        name=f'{session}-{direction}-{start:04d}-{end:04d}'
        paths.append(out/(name+'.txt'))
        orig=counts[start:end]; derived=[caps.get(i,counts[i]) for i in range(start,end)]
        segments.append(dict(id=name,session=session,source_direction=direction,start_s=start,end_s=end,path=str(paths[-1]),original_counts=orig,counts=derived,events=[e for e in events if start<=e['start']<end],source_sha256=stats['sha256']))
    # Stream second-sized batches. Uniform subset without replacement preserves
    # the original timestamp distribution (including duplicate milliseconds).
    current=None; batch=[]; fp=None; prev_seg=-1; last_out=None; emitted=0
    def flush_bin(sec, values):
        nonlocal fp,prev_seg,last_out,emitted
        if sec is None or sec>=usable: return
        k=sec//SEG
        if k!=prev_seg:
            if fp is not None: finish()
            # Missing full slices are not silently generated.
            if k!=prev_seg+1: raise ValueError(f'{src}: completely empty slice')
            fp=paths[k].open('x'); prev_seg=k; last_out=None; emitted=0
        keep=caps.get(sec,len(values))
        if keep<len(values):
            rr=rng_for(args.seed,session,direction,sec,'thin')
            values=[values[j] for j in sorted(rr.sample(range(len(values)),keep))]
        for t in values:
            v=t-k*SEG*1000+1 # 1..180000; uniform +1 ms convention
            if last_out is not None: fp.write(f'{last_out}\n'); emitted+=1
            last_out=v
    def finish():
        nonlocal fp,emitted,last_out
        if last_out is None: raise ValueError(f'{paths[prev_seg]}: empty segment')
        # Mahimahi repeat period is last timestamp. Relocate ONE final opportunity
        # to exact 180000 ms, never add bandwidth; record displacement explicitly.
        # Reject if no final-second opportunity (avoid distorting long tail outage).
        if last_out<=179000: raise ValueError(f'{paths[prev_seg]}: no retained opportunity in final second; cannot set period without distorting outage')
        fp.write('180000\n'); emitted+=1; fp.close(); fp=None
        segments[prev_seg]['period_boundary_shift_ms']=180000-last_out
        if emitted!=sum(segments[prev_seg]['counts']): raise ValueError('emitted count mismatch')
    try:
        with src.open('rb') as f:
            for line in f:
                if not line.strip(): continue
                t=int(line); sec=t//1000
                if sec>=usable: break
                if current is not None and sec!=current: flush_bin(current,batch); batch=[]
                current=sec; batch.append(t)
            flush_bin(current,batch)
        if fp is not None: finish()
    finally:
        if fp is not None: fp.close()
    if prev_seg!=nseg-1: raise ValueError(f'{src}: missing final slice')
    for seg in segments:
        v=scan(Path(seg['path']))
        # Use (t-1)//1000 for output bins; last boundary is counted in last second.
        actual=output_counts(Path(seg['path']))
        if v['last']!=180000 or v['first']<1 or actual!=seg['counts']: raise ValueError(f"slice mismatch {seg['id']}")
        seg['sha256']=v['sha256']; seg['fault_seconds']=sum(n*.012<=args.low_threshold for n in actual)
        seg['mean_mbps']=sum(actual)*.012/SEG
    return segments


def output_counts(path):
    c=[0]*SEG; prev=0
    with path.open() as f:
        for line in f:
            t=int(line)
            if not 1<=t<=180000 or t<prev: raise ValueError(f'{path}: invalid 180s timeline')
            c[(t-1)//1000]+=1; prev=t
    if prev!=180000: raise ValueError(f'{path}: invalid repeat period')
    return c


def metric(a,b,args):
    x=a['counts']; y=b['counts']; threshold=args.low_threshold/.012
    fx=[v<=threshold for v in x]; fy=[v<=threshold for v in y]
    both=sum(i and j for i,j in zip(fx,fy)); union=sum(i or j for i,j in zip(fx,fy))
    # Also evaluate +/- one-second phase uncertainty; independent time origins.
    shifts=[sum(fx[i] and fy[i+d] for i in range(SEG) if 0<=i+d<SEG) for d in (-1,0,1)]
    return dict(overlap_s=both,worst_shift_overlap_s=max(shifts),union_fault_s=union,exclusive_a_s=sum(fx)-both,exclusive_b_s=sum(fy)-both,combined_p05_mbps=sorted((i+j)*.012 for i,j in zip(x,y))[int(.05*(SEG-1))])


def pick_pairs(segments, groups, limit,args):
    if not limit: return []
    a_ids,b_ids=groups; candidates=[]
    for a,b in itertools.product(segments,repeat=2):
        if a['session'] not in a_ids or b['session'] not in b_ids or a['session']==b['session']: continue
        if a_ids==b_ids and a['session']>b['session']: continue
        m=metric(a,b,args)
        if m['worst_shift_overlap_s']>args.max_overlap: continue
        if args.require_both_faults and min(a['fault_seconds'],b['fault_seconds'])==0: continue
        # First avoid simultaneous faults, then prefer complementary actual faults.
        # No-fault pairs remain eligible unless explicitly prohibited.
        rank=(m['worst_shift_overlap_s'],m['overlap_s'],-int(min(a['fault_seconds'],b['fault_seconds'])>0),-min(m['exclusive_a_s'],m['exclusive_b_s']),-m['union_fault_s'],-m['combined_p05_mbps'],a['id'],b['id'])
        candidates.append((rank,a,b,m))
    candidates.sort(key=lambda c:c[0]); used=set(); pair_counts=Counter(); chosen=[]
    while len(chosen)<limit:
        available=[c for c in candidates if all((s['session'],s['start_s']) not in used for s in c[1:3])]
        if not available: break
        # Prefer balanced session combinations among candidates with equivalent overlap.
        c=min(available,key=lambda v:(v[0][:3],pair_counts[(v[1]['session'],v[2]['session'])],v[0][3:]))
        _,a,b,m=c; chosen.append((a,b,m)); pair_counts[(a['session'],b['session'])]+=1
        used.update((s['session'],s['start_s']) for s in (a,b))
    return chosen


def make_configs(out, segments, delays,args):
    configs=[]
    groups=[('fast-fast',(FAST,FAST),args.fast_fast),('fast-slow',(FAST,SLOW),args.fast_slow),('slow-slow',(SLOW,SLOW),args.slow_slow)]
    for group,ids,num in groups:
        pairs=pick_pairs(segments,ids,num,args)
        print(f'{group}: selected {len(pairs)}/{num}',flush=True)
        for n,(a,b,m) in enumerate(pairs,1):
            measured=[delays[s['session']]['delay_ms'] for s in (a,b)]
            profiles=[('measured',measured)]
            if group=='fast-slow': profiles.append(('high-heterogeneity',[measured[0],max(measured[1],measured[0]+args.delay_gap_ms)]))
            for profile,d in profiles:
                cid=f'{group}-{n:02d}-{profile}'; folder=out/'configs'/cid; folder.mkdir(parents=True)
                config=dict(if_num=2,log_file='mpshell.log',if_configs=[dict(delay=di,uplink=s['path'],downlink=DOWN,queue_params=QUEUE.copy()) for s,di in zip((a,b),d)])
                p=folder/'config.json'; dump(p,config)
                configs.append(dict(id=cid,path=str(p),pair_group=group,profile=profile,segments=[a['id'],b['id']],measured_delay_ms=measured,configured_delay_ms=d,synthetic_added_ms=[x-y for x,y in zip(d,measured)],**m))
    return configs


PROBE = r'''#!/usr/bin/env python3
# Executed inside mpshell; point-to-point peer addresses are not gateways.
import ipaddress,json,subprocess as sp,sys,os,re
from pathlib import Path
# Default launch uses one file path, avoiding shell-sensitive JSON argv.
if len(sys.argv)==2:
    req=json.loads(Path(sys.argv[1]).read_text())
    out=Path(req['result']); opts=req['options']; baseline=set(req['baseline']); token=req['token']
elif len(sys.argv)==4: # legacy custom launcher template
    out=Path(sys.argv[1]); opts=json.loads(sys.argv[2]); baseline=set(json.loads(sys.argv[3])); token=opts.get('token') if isinstance(opts,dict) else None
else:
    raise SystemExit('expected request file, or legacy RESULT TARGETS BASELINE')
records=[]
targets=opts.get('targets',[]) if isinstance(opts,dict) else opts
require_icmp=opts.get('require_icmp',False) if isinstance(opts,dict) else False
if type(require_icmp) is not bool: raise ValueError('require_icmp must be a JSON boolean')
skip_icmp=opts.get('skip_icmp',False) if isinstance(opts,dict) else False
def run(cmd,timeout=12):
    try:
        r=sp.run(cmd,text=True,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=timeout)
        return r.returncode,r.stdout
    except Exception as e:return 125,str(e)
def addr4(value):
    try:return str(ipaddress.IPv4Address(str(value).split('/')[0]))
    except ValueError:return None
def uniq(values):return list(dict.fromkeys(x for x in values if x))
try:
    ip=next(p for p in ('/usr/sbin/ip','/usr/bin/ip','/sbin/ip','/bin/ip') if os.path.exists(p))
    ping=next((p for p in ('/usr/bin/ping','/bin/ping') if os.path.exists(p)),None)
    rc,a=run([ip,'-j','-4','addr','show']); assert rc==0,a
    rc,r=run([ip,'-j','-4','route','show','table','all']); assert rc==0,r
    addresses=json.loads(a); routes=json.loads(r)
    devices=[]
    for dev in addresses:
        name=dev['ifname']
        if not re.fullmatch(r'ingress[01]',name):continue
        for addr in dev.get('addr_info',[]):
            if addr.get('family')=='inet' and addr.get('scope')=='global':
                devices.append((dev,addr));break
    topology_ok=len(devices)==2 and {d['ifname'] for d,a in devices}=={'ingress0','ingress1'} and len({a['local'] for d,a in devices})==2
    for device,addr in devices:
        dev=device['ifname'];src=addr['local'];flags=device.get('flags',[])
        gws=uniq(addr4(r.get('gateway')) for r in routes if r.get('dev')==dev)
        peer=addr4(addr.get('peer'))
        # Older iproute2 JSON may omit peer. Accept a unique direct /32 route
        # on this point-to-point interface, excluding local/broadcast routes.
        direct=[]
        if not peer and 'POINTOPOINT' in flags:
            for r in routes:
                dst=r.get('dst','')
                if r.get('dev')!=dev or r.get('gateway') or r.get('type','unicast')!='unicast' or r.get('table') in ('local',255):continue
                if '/' in dst and not dst.endswith('/32'):continue
                v=addr4(dst)
                if v and v!=src:direct.append(v)
            direct=uniq(direct)
            if len(direct)==1:peer=direct[0]
        candidates=uniq([addr4(t) for t in targets]) if targets else uniq([peer]+gws)
        tests=[]
        for target in candidates:
            rc,route=run([ip,'-j','-4','route','get',target,'from',src,'oif',dev])
            valid=False
            if rc==0:
                try:
                    entry=json.loads(route)[0]
                    valid=entry.get('dev')==dev and entry.get('type','unicast')=='unicast'
                except Exception:pass
            prc,output=None,None
            if valid and ping and not skip_icmp:
                prc,output=run([ping,'-4','-n','-I',dev,'-c','3','-W','2',target],10)
            tests.append(dict(target=target,route=route,route_rc=rc,route_ok=valid,ping_rc=prc,ping_output=output))
            if prc==0:break
        interface_ok='UP' in flags and 'LOWER_UP' in flags and 'POINTOPOINT' in flags
        records.append(dict(dev=dev,src=src,peer=peer,gateways=gws,flags=flags,interface_ok=interface_ok,tests=tests,route_ok=any(t['route_ok'] for t in tests),icmp_ok=any(t['ping_rc']==0 for t in tests)))
    topology_ok=topology_ok and all(x['interface_ok'] for x in records)
    route_ok=topology_ok and all(x['route_ok'] for x in records)
    icmp_ok=route_ok and all(x['icmp_ok'] for x in records)
    success=route_ok and (icmp_ok or not require_icmp)
    result=dict(status='pass' if success else 'fail',scope='mpshell topology and bound route smoke; ICMP separately reported',topology_ok=topology_ok,route_ok=route_ok,icmp_ok=icmp_ok,require_icmp=require_icmp,devices=records,addresses=addresses,routes=routes,host_baseline=list(sorted(baseline)),warning=None if icmp_ok else 'ICMP not verified on both paths; no end-to-end traffic claim')
except Exception as e:
    success=False; result=dict(status='fail',error=str(e),devices=records)
result.update(probe_version='2.6',token=token,require_icmp=require_icmp,skip_icmp=skip_icmp,expected_exit=0 if success else 1)
tmp=out.with_name(out.name+'.tmp'); tmp.write_text(json.dumps(result,indent=2)+'\n'); os.replace(tmp,out)
print('SATURATR_PROBE_DONE status=%s expected_exit=%s require_icmp=%s' % (result['status'],result['expected_exit'],require_icmp),flush=True)
sys.exit(result['expected_exit'])
'''

def interactive_prompt_ready(plain):
    """Recognize an actual final prompt, not an earlier banner or echoed text.

    mpshell can prefix PS1 with [ mpshell ]; Bash/readline may display only
    its rightmost columns with a leading '<'. Also support ordinary user@host
    prompts, but only after the known mpshell readiness and entry messages.
    """
    if b'Network simulation environment is ready' not in plain:return False
    if b'Entering interactive shell' not in plain:return False
    tail=plain.rsplit(b'\n',1)[-1]
    return bool(re.fullmatch(rb'(?:\[\s*mpshell\s*\][^\n]*|<[^\n]+|[^\s@]+@[^\s:]+:[^\n]*)[#$] ?',tail))


def launch_interactive(executable, config, probe_cmd, folder, log, token, seconds):
    """Use a real controlling PTY, as for manual mpshell CONFIG.

    Send commands only after the readiness banner and a recognized prompt,
including readline-truncated prompts. The random marker
    records the *actual* shell-observed child status, not the expected JSON
    status. Never accept a nonzero launcher exit as a full pass.
    """
    import errno, pty, select, time, fcntl, termios, struct
    marker='SATURATR_SHELL_RESULT_'+token
    command=(shlex.join(probe_cmd)+"; _saturatr_rc=$?; printf '\\n%s=%s\\n' "
             +shlex.quote(marker)+' "$_saturatr_rc"; exit "$_saturatr_rc"\n').encode()
    pid,fd=pty.fork()
    if pid==0:
        try:
            os.chdir(folder)
            os.environ['TERM']='dumb'
            # Set a real terminal width before starting the shell.
            fcntl.ioctl(0,termios.TIOCSWINSZ,struct.pack('HHHH',40,240,0,0))
            os.execv(executable,[executable,str(config)])
        except BaseException as exc:
            os.write(2,(str(exc)+'\n').encode());os._exit(127)
    started=time.monotonic(); sent=False; status=None; timed=False; closed=False; transcript=bytearray()
    def read_available(f, wait):
        nonlocal closed
        if closed:return
        if not select.select([fd],[],[],wait)[0]:return
        try:b=os.read(fd,65536)
        except OSError as e:
            if e.errno!=errno.EIO:raise
            b=b''
        if not b:closed=True;return
        f.write(b);f.flush();transcript.extend(b)
        # Only a bounded tail is needed for prompt and token recognition.
        if len(transcript)>262144:del transcript[:-262144]
    def reap():
        nonlocal status
        if status is None:
            child,st=os.waitpid(pid,os.WNOHANG)
            if child:status=os.waitstatus_to_exitcode(st)
    def stop():
        nonlocal status
        if status is not None:return
        # Ask the foreground terminal job to interrupt, then terminate the
        # launcher session. On failure report cleanup as unverified.
        if not closed:
            try:os.write(fd,b'\x03\x04')
            except OSError:pass
        for sig in (signal.SIGTERM,signal.SIGKILL):
            try:os.killpg(pid,sig)
            except ProcessLookupError:pass
            until=time.monotonic()+2
            while status is None and time.monotonic()<until:
                reap();time.sleep(.05)
            if status is not None:return
        if status is None:
            _,st=os.waitpid(pid,0);status=os.waitstatus_to_exitcode(st)
    try:
        with log.open('wb') as f:
            while True:
                reap()
                if status is not None:
                    # Drain queued output, including the shell exit marker.
                    while not closed and select.select([fd],[],[],0)[0]:read_available(f,0)
                    break
                if time.monotonic()-started>=seconds:
                    timed=True;stop();break
                if closed:time.sleep(.05)
                else:read_available(f,.1)
                if not sent and not closed:
                    plain=re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]',b'',bytes(transcript)).replace(b'\r',b'')
                    if interactive_prompt_ready(plain):
                        # The command is short enough for a canonical TTY, but
                        # write all bytes even if the OS reports a partial write.
                        remaining=memoryview(command)
                        while remaining:
                            n=os.write(fd,remaining)
                            if n<=0:raise OSError('PTY write failed')
                            remaining=remaining[n:]
                        sent=True
    finally:
        if status is None:stop()
        os.close(fd)
    text=bytes(transcript).decode(errors='replace').replace('\r','')
    matches=re.findall(r'(?m)^'+re.escape(marker)+r'=(\d+)\s*$',text)
    actual=int(matches[-1]) if len(matches)==1 else None
    return (124 if timed else status),log.read_text(errors='replace')[-4000:],dict(mode='interactive',command_sent=sent,shell_exit=actual,marker_count=len(matches),timeout=timed,launcher_exit=status)


def runtime_validate(out,configs,args):
    import uuid
    probe=out/'mpshell_probe.py'; probe.write_text(PROBE)
    host=json.loads(subprocess.check_output(['ip','-j','-4','addr','show'],text=True))
    baseline=[a['local'] for d in host for a in d.get('addr_info',[]) if a.get('family')=='inet']
    executable=shutil.which(args.mpshell) or (str(Path(args.mpshell).expanduser().resolve()) if Path(args.mpshell).expanduser().is_file() else None)
    if args.mpshell_command:
        template=shlex.split(args.mpshell_command)
        required=('config','probe','request') if any('{request}' in t for t in template) else ('config','probe','result','targets','baseline')
        if any(not any('{'+k+'}' in t for t in template) for k in required):raise ValueError('custom mpshell command requires placeholders '+str(required))
    else:
        if not executable:raise FileNotFoundError('mpshell not found; use --mpshell /absolute/path')
        template=[executable,'{config}','/usr/bin/python3','{probe}','{request}']
    timeout_bin=shutil.which('timeout')
    if not timeout_bin:raise FileNotFoundError('GNU timeout is required')
    prefix=[timeout_bin,'--signal=TERM','--kill-after=5s',str(args.smoke_timeout)+'s']
    wanted=set(args.only_config)
    selected=[c for c in configs if not wanted or c['id'] in wanted]
    missing=wanted-{c['id'] for c in selected}
    if missing:raise ValueError('unknown configuration IDs: '+', '.join(sorted(missing)))
    if not selected:raise ValueError('no selected configurations')
    # Preserve prior complete report for a targeted diagnostic run.
    report=out/('mpshell-validation-selected.json' if wanted else 'mpshell-validation.json')
    results=[];dump(report,results)
    interactive=args.launcher_mode=='interactive' and not args.mpshell_command
    def launch(cmd,folder,log):
        with log.open('w') as f:
            rc=subprocess.run(prefix+cmd,cwd=folder,stdout=f,stderr=subprocess.STDOUT).returncode
        return rc,log.read_text(errors='replace')[-4000:]
    print(f'Runtime selection: {len(selected)}/{len(configs)}; require_icmp={args.require_icmp}; skip_icmp={args.skip_icmp}',flush=True)
    for config in selected:
        p=Path(config['path']); folder=p.parent;result=folder/'probe.json';request=folder/'probe-request.json';log=folder/'smoke.log'
        token=uuid.uuid4().hex
        opts=dict(targets=args.probe_target,require_icmp=args.require_icmp,skip_icmp=args.skip_icmp,token=token)
        dump(request,dict(result=str(result),options=opts,baseline=baseline,token=token))
        vals=dict(config=str(p),probe=str(probe),request=str(request),result=str(result),targets=json.dumps(opts),baseline=json.dumps(baseline))
        cmd=[x.format(**vals) for x in template]
        print('mpshell smoke:',config['id'],flush=True)
        result.unlink(missing_ok=True)
        launch_info=dict(mode='command')
        try:
            if interactive:
                rc,tail,launch_info=launch_interactive(executable,p,['/usr/bin/python3',str(probe),str(request)],folder,log,token,args.smoke_timeout)
            else:rc,tail=launch(cmd,folder,log)
        except KeyboardInterrupt:
            results.append(dict(id=config['id'],status='fail',returncode=None,timeout=False,probe={'status':'interrupted'},reason='interrupted; inspect remaining processes before retry',log=str(log)))
            dump(report,results);raise
        timed=rc in (124,137,-9,-15)
        try:info=load(result) if result.is_file() else {'status':'missing_probe_result'}
        except (OSError,ValueError) as e:info={'status':'invalid_probe_result','error':str(e)}
        fresh=info.get('token')==token and info.get('probe_version')=='2.6'
        expected=info.get('expected_exit')
        structural=bool(fresh and info.get('topology_ok') is True and info.get('route_ok') is True)
        policy_ok=bool(structural and (not args.require_icmp or info.get('icmp_ok') is True))
        child_ok=bool(policy_ok and info.get('status')=='pass' and expected==0 and info.get('require_icmp') is args.require_icmp)
        shell_ok=not interactive or launch_info.get('shell_exit')==0
        ok=bool(child_ok and shell_ok and rc==0 and not timed)
        controls={}
        if timed:reason='timeout or forced termination'
        elif not fresh:reason='missing, invalid or stale probe result'
        elif not child_ok:reason='probe checks did not meet requested policy'
        elif not shell_ok:reason='probe passed, but interactive shell exit marker missing or nonzero'
        elif rc!=0:reason='probe passed, but mpshell returned nonzero; launcher exit/cleanup not verified'
        else:reason=None
        if args.verbose or not ok:
            print(f"  topology={info.get('topology_ok')} route={info.get('route_ok')} icmp={info.get('icmp_ok')}",flush=True)
            print(f"  probe_status={info.get('status')} expected_child_exit={expected} mpshell_rc={rc} require_icmp={info.get('require_icmp')} fresh={fresh}",flush=True)
            print(f"  launcher_mode={launch_info['mode']} shell_exit={launch_info.get('shell_exit')} command_sent={launch_info.get('command_sent')}",flush=True)
            for d in info.get('devices',[]):
                print(f"  {d.get('dev')}: {d.get('src')} peer={d.get('peer')} route={d.get('route_ok')} icmp={d.get('icmp_ok')}",flush=True)
                if not d.get('icmp_ok') and not args.skip_icmp:
                    for t in d.get('tests',[]):
                        print(f"    target={t.get('target')} ping_rc={t.get('ping_rc')} ping_output={str(t.get('ping_output'))[-1000:]}",flush=True)
        if child_ok and rc!=0 and not timed and not args.mpshell_command and not interactive:
            # Reproduce command-mode exit behavior with tiny known commands.
            # Never silently turn a nonzero launcher exit into a pass.
            for name,expected_rc in [('true',0),('false',1)]:
                ctl_log=folder/('launcher-control-'+name+'.log')
                ctl_rc,ctl_tail=launch([executable,str(p),'/bin/'+name],folder,ctl_log)
                controls[name]=dict(returncode=ctl_rc,expected=expected_rc,log=str(ctl_log),log_tail=ctl_tail)
                print(f'  launcher control /bin/{name}: rc={ctl_rc} expected={expected_rc}',flush=True)
                if ctl_rc in (124,137,-9,-15):break
            if controls.get('true',{}).get('returncode')==1 and controls.get('false',{}).get('returncode')==0:
                reason+='; controls suggest inverted exit mapping'
            elif controls.get('true',{}).get('returncode')==1:
                reason+='; /bin/true also returns 1'
        status='pass' if ok else ('partial' if child_ok and not timed else 'fail')
        results.append(dict(id=config['id'],status=status,returncode=rc,timeout=timed,probe=info,reason=reason,log=str(log),log_tail=tail,controls=controls,launcher=launch_info,topology_route_pass=structural,probe_policy_pass=child_ok))
        dump(report,results)
        if ok:
            print('  PASS: topology and routes; '+('ICMP passed' if info.get('icmp_ok') else 'ICMP NOT VERIFIED'),flush=True)
        else:
            shown_tail=tail if args.verbose else tail[-1500:]
            print(f'  {status.upper()}: {reason}; rc={rc}; {log}\n{shown_tail}',file=sys.stderr,flush=True)
            if not args.continue_on_failure:
                print('Stop after first failed/partial configuration. Use --continue-on-failure only after diagnosis.',file=sys.stderr,flush=True);break
    print(f'Runtime report: {report}; passed={sum(r["status"]=="pass" for r in results)} partial={sum(r["status"]=="partial" for r in results)} failed={sum(r["status"]=="fail" for r in results)} attempted={len(results)}/{len(selected)}',flush=True)
    return len(results)==len(selected) and all(r['status']=='pass' for r in results)


def verify_exact_source(source, segments, seed):
    """Verify exact per-packet preservation outside faults, subset within faults.
    Only documented +1 ms origin and last opportunity relocation are allowed.
    """
    segs=sorted(segments,key=lambda z:z['start_s']); pos=0; sec=None; batch=[]; fp=None
    def verify_bin(t, vals):
        nonlocal fp,pos
        k=t//SEG
        if k>=len(segs):return
        seg=segs[k]
        if fp is None:fp=Path(seg['path']).open()
        j=t%SEG; keep=seg['counts'][j]
        if len(vals)!=seg['original_counts'][j]:raise ValueError('original bin count mismatch')
        if keep<len(vals):
            rr=rng_for(seed,seg['session'],seg['source_direction'],t,'thin')
            vals=[vals[q] for q in sorted(rr.sample(range(len(vals)),keep))]
        vals=[x-k*SEG*1000+1 for x in vals]
        if j==SEG-1:
            if not vals or 180000-vals[-1]!=seg['period_boundary_shift_ms']:raise ValueError('boundary adjustment mismatch')
            vals[-1]=180000
        for v in vals:
            line=fp.readline()
            if not line or int(line)!=v:raise ValueError(f"timestamp preservation failed: {seg['id']} at {t}s")
        if j==SEG-1:
            if fp.readline():raise ValueError('extra timestamp')
            fp.close();fp=None;pos+=1
    try:
        with Path(source['path']).open() as f:
            for line in f:
                if not line.strip():continue
                t=int(line);b=t//1000
                if b>=source['usable_s']:break
                if sec is None:sec=0
                if b!=sec:
                    verify_bin(sec,batch)
                    for missing in range(sec+1,b):verify_bin(missing,[])
                    sec=b;batch=[]
                batch.append(t)
            if sec is not None:
                verify_bin(sec,batch)
                for missing in range(sec+1,source['usable_s']):verify_bin(missing,[])
        if pos!=len(segs):raise ValueError('not all slices verified')
    finally:
        if fp is not None:fp.close()


def validate_static(out,manifest):
    lookup={s['id']:s for s in manifest['segments']}; sources=manifest['sources']
    for s in sources:
        if sha(Path(s['path']))!=s['sha256']:raise ValueError('original changed: '+s['path'])
    for s in lookup.values():
        p=Path(s['path'])
        if sha(p)!=s['sha256'] or output_counts(p)!=s['counts']:raise ValueError('segment changed: '+s['id'])
        if any(a>b for a,b in zip(s['counts'],s['original_counts'])):raise ValueError('increased bandwidth')
        permitted={i-s['start_s'] for e in s['events'] if e['status']=='injected' for i in range(e['start'],e['end'])}
        if any(a!=b and i not in permitted for i,(a,b) in enumerate(zip(s['counts'],s['original_counts']))):raise ValueError('changed outside fault intervals')
    for source in sources:
        print('Exact timestamp verification:',source['session'],source['direction'],flush=True)
        verify_exact_source(source,[s for s in lookup.values() if s['session']==source['session'] and s['source_direction']==source['direction']],manifest['parameters']['seed'])
    for c in manifest['configs']:
        cfg=load(Path(c['path'])); items=cfg['if_configs']
        if cfg['if_num']!=2 or len(items)!=2 or cfg['log_file']!='mpshell.log':raise ValueError('invalid schema')
        a,b=[lookup[i] for i in c['segments']]
        if a['session']==b['session']:raise ValueError('same session pair')
        for item,s,d in zip(items,(a,b),c['configured_delay_ms']):
            if item!=dict(delay=d,uplink=s['path'],downlink=DOWN,queue_params=QUEUE):raise ValueError('config mismatch')
    if not Path(DOWN).is_file():raise FileNotFoundError(DOWN)
    down=scan(Path(DOWN))
    if down['last']<=0:raise ValueError('invalid fixed downlink trace')
    dump(out/'static-validation.json',dict(status='pass',sources=len(sources),segments=len(lookup),configs=len(manifest['configs']),fixed_downlink_sha256=down['sha256']))


def plots(out,manifest,verbose=False):
    """Plot the final emulated uplink opportunity rate (not TCP/QUIC goodput)."""
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError:
        print('WARNING: matplotlib unavailable; install python3-matplotlib and rerun with --validate-only RUN --skip-mpshell',file=sys.stderr)
        return
    lookup={s['id']:s for s in manifest['segments']}
    threshold=manifest['parameters']['low_threshold']
    colors=('#1764a0','#d67820')
    for c in manifest['configs']:
        folder=Path(c['path']).parent
        segments=[lookup[sid] for sid in c['segments']]
        # Plot the actual final slice files, using the same 1-second bin convention
        # as static validation. Both profiles get their own plots and labels.
        counts=[output_counts(Path(seg['path'])) for seg in segments]
        if any(v!=seg['counts'] for v,seg in zip(counts,segments)):
            raise ValueError(f"plot input mismatch: {c['id']}")
        rates=[[n*.012 for n in v] for v in counts]
        fault=[[v<=threshold for v in r] for r in rates]
        labels=[f"Path {i+1} | {seg['session']} / {seg['source_direction']} | delay {d} ms"
                for i,(seg,d) in enumerate(zip(segments,c['configured_delay_ms']))]
        title=f"{c['id']}  |  180 s  |  1 s bins"
        fig,ax=plt.subplots(figsize=(13,4.8))
        for i,r in enumerate(rates):
            ax.stairs(r,range(SEG+1),label=labels[i],color=colors[i],linewidth=1.35)
        for i,(start,end) in enumerate(spans([a and b for a,b in zip(*fault)])):
            ax.axvspan(start,end,color='#b91c1c',alpha=.15,label='Both paths low' if i==0 else None)
        ax.axhline(threshold,color='#666666',linestyle=':',linewidth=.9,label=f'Low threshold: {threshold:g} Mbps')
        ax.set(xlim=(0,SEG),ylim=(0,None),xlabel='Time (s)',ylabel='Uplink opportunity rate (Mbps)',title=title)
        ax.set_xticks(range(0,SEG+1,20)); ax.grid(axis='y',alpha=.22)
        ax.legend(loc='upper right',fontsize=8)
        fig.text(.5,.015,f"Mean: P1 {statistics.mean(rates[0]):.2f} / P2 {statistics.mean(rates[1]):.2f} Mbps   |   Low: P1 {sum(fault[0])} s / P2 {sum(fault[1])} s   |   Simultaneous: {sum(a and b for a,b in zip(*fault))} s",ha='center',fontsize=9)
        fig.tight_layout(rect=(0,.045,1,1))
        fig.savefig(folder/'uplink-throughput-1s.png',dpi=160)
        plt.close(fig)
        # Retain the original before/after per-path comparison, now for EVERY config.
        fig,axes=plt.subplots(2,1,figsize=(13,6.4),sharex=True,sharey=True)
        for i,(ax,seg,r) in enumerate(zip(axes,segments,rates)):
            ax.stairs([n*.012 for n in seg['original_counts']],range(SEG+1),label='Measured source',color='#888888',alpha=.65,linewidth=1)
            ax.stairs(r,range(SEG+1),label='Final uplink trace',color=colors[i],linewidth=1.25)
            for j,(start,end) in enumerate(spans(fault[i])):
                ax.axvspan(start,end,color=colors[i],alpha=.10,label='Low bandwidth' if j==0 else None)
            ax.set(xlim=(0,SEG),ylim=(0,None),ylabel='Mbps',title=labels[i]);ax.grid(axis='y',alpha=.22)
            ax.legend(loc='upper right',fontsize=8)
        axes[-1].set_xlabel('Time (s)');axes[-1].set_xticks(range(0,SEG+1,20))
        fig.suptitle(title);fig.tight_layout();fig.savefig(folder/'comparison-1s.png',dpi=160);plt.close(fig)
        if verbose:print('Plots:',folder/'uplink-throughput-1s.png',flush=True)
    print(f"Plots: {len(manifest['configs'])} configurations (two PNGs each)",flush=True)


def print_outputs(out,args):
    """Concise summary; scope per-config paths to requested IDs, if any."""
    print('\n===== OUTPUT LOCATIONS =====',flush=True)
    print('Run:',out,flush=True)
    print('Configs:',out/'configs',flush=True)
    trace_dir=out/'traces'
    if (out/'manifest.json').is_file():
        try:
            m=load(out/'manifest.json')
            if m.get('retimed_from') and m.get('segments'):
                trace_dir=Path(m['segments'][0]['path']).parent
        except (OSError,ValueError,KeyError,TypeError):pass
    if trace_dir.is_dir():print('Traces:',trace_dir,flush=True)
    configs=sorted((out/'configs').glob('*/config.json'))
    wanted=set(args.only_config)
    selected=[p for p in configs if not wanted or p.parent.name in wanted]
    print(f'Configurations on disk: {len(configs)}'+(f'; selected: {len(selected)}' if wanted else ''),flush=True)
    if not args.runtime_only or args.verbose:
        for name in ('manifest.json','pairs.csv','static-validation.json','rtt-summary.csv','rtt-cdf.png'):
            path=out/name
            if path.is_file():print(f'{name}: {path}',flush=True)
    if args.verbose or wanted:
        for path in selected:
            print(f'  {path.parent.name}: {path}',flush=True)
            for name,label in (('uplink-throughput-1s.png','Two uplinks'),('comparison-1s.png','Before/after')):
                image=path.parent/name
                if image.is_file():print(f'    {label}: {image}',flush=True)
    elif configs:
        print('Images: each config folder contains uplink-throughput-1s.png and comparison-1s.png (if generated)',flush=True)
    # runtime_validate prints the exact report path and attempted counts once;
    # do not print older reports or imply that they were written by this run.
    print('===== END OUTPUT LOCATIONS =====',flush=True)


def write_pairs(out,configs):
    with (out/'pairs.csv').open('w',newline='') as f:
        fields=['id','pair_group','profile','segments','measured_delay_ms','configured_delay_ms','synthetic_added_ms','overlap_s','worst_shift_overlap_s','union_fault_s','exclusive_a_s','exclusive_b_s','combined_p05_mbps','path'];w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(configs)

def retime_existing(out,old,args):
    manifest=load(old/'manifest.json')
    lookup={seg['id']:seg for seg in manifest['segments']}
    delays={sid:delay_metadata(args.results.expanduser().resolve(),sid,args) for sid in sorted({seg['session'] for seg in manifest['segments']})}
    for c in manifest['configs']:
        a,b=[lookup[sid] for sid in c['segments']]
        measured=[delays[x['session']]['delay_ms'] for x in (a,b)]
        d=measured.copy()
        if c['profile']=='high-heterogeneity':d[1]=max(d[1],d[0]+args.delay_gap_ms)
        elif c['profile']!='measured':raise ValueError('unknown delay profile')
        folder=out/'configs'/c['id'];folder.mkdir(parents=True)
        path=folder/'config.json'
        dump(path,dict(if_num=2,log_file='mpshell.log',if_configs=[dict(delay=di,uplink=x['path'],downlink=DOWN,queue_params=QUEUE.copy()) for x,di in zip((a,b),d)]))
        c.update(path=str(path),measured_delay_ms=measured,configured_delay_ms=d,synthetic_added_ms=[x-y for x,y in zip(d,measured)])
    manifest['retimed_from']=str(old)
    manifest['parameters'].update(rtt_stat=args.rtt_stat,delay_gap_ms=args.delay_gap_ms,downlink=DOWN)
    manifest['delays']=delays
    dump(out/'manifest.json',manifest);write_pairs(out,manifest['configs'])
    return manifest


def main():
    global FAST, SLOW, SESSIONS, DOWN
    p=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--results',type=Path,default=Path.home()/'saturatr/results');p.add_argument('--output',type=Path,default=Path.home()/'mahimahi/traces/saturatr-derived');p.add_argument('--validate-only',type=Path);p.add_argument('--retime-from',type=Path)
    p.add_argument('--fast-session',action='append',help='Fast source session directory name; repeat')
    p.add_argument('--slow-session',action='append',help='Slow source session directory name; repeat')
    p.add_argument('--downlink',type=Path,help='Fixed reverse-direction MM trace; defaults to ~/mahimahi/traces/24M.down')
    p.add_argument('--source-direction',choices=['uplink','downlink','both'],default='both');p.add_argument('--max-segments',type=int,default=10)
    p.add_argument('--seed',type=int,default=42);p.add_argument('--low-threshold',type=float,default=2);p.add_argument('--relative',type=float,default=.25);p.add_argument('--min-reference',type=float,default=5);p.add_argument('--reference',type=int,default=5);p.add_argument('--max-anchor',type=int,default=3);p.add_argument('--min-fault',type=int,default=5);p.add_argument('--max-fault',type=int,default=15);p.add_argument('--cap-min',type=float,default=.5);p.add_argument('--cap-max',type=float,default=2);p.add_argument('--variation',type=float,default=.35);p.add_argument('--no-inject',action='store_true')
    p.add_argument('--fast-fast',type=int,default=4);p.add_argument('--fast-slow',type=int,default=8);p.add_argument('--slow-slow',type=int,default=0);p.add_argument('--max-overlap',type=int,default=0);p.add_argument('--require-both-faults',action='store_true')
    p.add_argument('--rtt-stat',choices=['min','p5','p10','p25','p50','avg','p95'],default='p10');p.add_argument('--delay-gap-ms',type=int,default=50)
    p.add_argument('--mpshell',default='mpshell');p.add_argument('--mpshell-command');p.add_argument('--no-sudo',action='store_true',default=True,help='compatibility flag; mpshell always runs without sudo');p.add_argument('--require-icmp',action='store_true',help='require successful bound ICMP on both paths');p.add_argument('--probe-target',action='append',default=[]);p.add_argument('--smoke-timeout',type=int,default=90);p.add_argument('--skip-mpshell',action='store_true');p.add_argument('--no-plot',action='store_true')
    p.add_argument('--launcher-mode',choices=['interactive','command'],default='interactive',help='PTY interactive shell (default), or legacy command mode')
    p.add_argument('--only-config',action='append',default=[],help='runtime config ID; repeatable')
    p.add_argument('--runtime-only',action='store_true',help='existing run only: skip static recheck and plotting; runtime validation only')
    p.add_argument('--skip-icmp',action='store_true',help='topology/routes only; do not send ICMP')
    p.add_argument('--continue-on-failure',action='store_true',help='do not stop after first non-pass')
    p.add_argument('--verbose',action='store_true',help='show full per-config artifact paths and successful probe details')
    args=p.parse_args()
    if args.fast_session is not None: FAST=tuple(args.fast_session)
    if args.slow_session is not None: SLOW=tuple(args.slow_session)
    SESSIONS=FAST+SLOW
    if len(set(SESSIONS))!=len(SESSIONS) or any(not re.fullmatch(r'[A-Za-z0-9_-]+', x) for x in SESSIONS):p.error('session IDs must be distinct directory names')
    prior=args.validate_only or args.retime_from
    if prior and args.downlink is None:
        old=load(prior.expanduser().resolve()/'manifest.json')
        paths={item['downlink'] for c in old['configs'] for item in load(Path(c['path']))['if_configs']}
        if len(paths)!=1:p.error('existing configs must use a single fixed downlink; specify --downlink to retime')
        DOWN=next(iter(paths))
    elif args.downlink is not None:DOWN=str(args.downlink.expanduser().resolve())
    if not args.probe_target and not args.skip_icmp:args.probe_target=['10.0.0.1']
    if args.runtime_only and (not args.validate_only or args.skip_mpshell):p.error('--runtime-only requires --validate-only and runtime validation')
    if args.require_icmp and args.skip_icmp:p.error('--require-icmp conflicts with --skip-icmp')
    if args.only_config and args.skip_mpshell:p.error('--only-config is for runtime validation')
    if args.validate_only and args.retime_from:p.error('choose only one of --validate-only and --retime-from')
    if os.geteuid()==0 and not args.skip_mpshell:p.error('mpshell requires a normal user; do not use sudo')
    if not (1<=args.max_anchor<=args.min_fault<=args.max_fault<SEG and 0<args.relative<=1 and 0<=args.variation<=1 and 0<=args.cap_min<=args.cap_max<=args.low_threshold and args.reference>=1 and args.min_reference>0 and args.max_segments>0 and args.delay_gap_ms>0 and args.smoke_timeout>0 and min(args.fast_fast,args.fast_slow,args.slow_slow,args.max_overlap)>=0):p.error('invalid parameter ranges')
    if not args.validate_only and not args.retime_from and ((args.fast_fast and len(FAST)<2) or (args.slow_slow and len(SLOW)<2) or (args.fast_slow and (not FAST or not SLOW))):p.error('not enough distinct sessions for requested pair groups')
    if args.validate_only:
        out=args.validate_only.expanduser().resolve()
        if not out.is_dir():raise FileNotFoundError(out)
    else:
        base=args.output.expanduser().resolve();base.mkdir(parents=True,exist_ok=True)
        out=base/('seed'+str(args.seed)+'-'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'));out.mkdir()
    print('Output:',out,flush=True)
    try:
        return run_job(args,out)
    finally:
        print_outputs(out,args)


def run_job(args,out):
    if args.validate_only:
        manifest=load(out/'manifest.json')
    elif args.retime_from:
        manifest=retime_existing(out,args.retime_from.expanduser().resolve(),args)
    else:
        root=args.results.expanduser().resolve()
        sources=[]; segments=[]; delays={s:delay_metadata(root,s,args) for s in SESSIONS}
        for s,d in delays.items(): print(f"Delay {s}: measured RTT {d['selected_rtt_ms']} ms ({d['stat']}) -> baseline {d['delay_ms']} ms",flush=True)
        dirs=('uplink','downlink') if args.source_direction=='both' else (args.source_direction,)
        for s in SESSIONS:
            for d in dirs:
                print('Scan:',s,d,flush=True);src,stats=read_source(root,s,d);usable=min(args.max_segments,stats['last']//180000)*SEG
                caps,events=({},[]) if args.no_inject else detect_and_plan(stats['counts'],usable,args,s+'-'+d)
                sources.append(dict(session=s,direction=d,path=str(src),sha256=stats['sha256'],first_ms=stats['first'],last_ms=stats['last'],packet_count=stats['total'],usable_s=usable,discarded_observed_tail_ms=stats['last']-usable*1000,events=events))
                segments.extend(write_segments(src,stats,caps,events,out/'traces',s,d,args))
        configs=make_configs(out,segments,delays,args)
        manifest=dict(schema=1,provenance=('measured-source sliced derivative; no fault extension' if args.no_inject else 'synthetic fault-injected derivative; not raw measured data'),time_convention='raw-origin input [0,180000) -> output [1,180000], preserve initial MM gap; final opportunity moved to period boundary',parameters={k:str(v) if isinstance(v,Path) else v for k,v in vars(args).items()},delays=delays,sources=sources,segments=segments,configs=configs)
        dump(out/'manifest.json',manifest);write_pairs(out,configs)
    if not args.validate_only:rtt_outputs(out,manifest['delays'],args.no_plot)
    if not args.runtime_only:
        if not args.no_plot:plots(out,manifest,args.verbose)
        validate_static(out,manifest)
    else:print('Runtime-only: existing files reused; static checks NOT rerun',flush=True)
    if not manifest['configs']:raise ValueError('no eligible pairs; inspect manifest, adjust --max-overlap or selection counts')
    if args.skip_mpshell:print('Static checks passed; runtime mpshell validation NOT RUN',flush=True);return 0
    ok=runtime_validate(out,manifest['configs'],args);print('Validation ('+('runtime only: ' if args.runtime_only else 'static + ')+'topology/route'+(' + ICMP' if args.require_icmp else '; ICMP reported separately')+'):', 'PASS' if ok else 'FAIL',out,flush=True);return 0 if ok else 2

if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,OSError,subprocess.SubprocessError,KeyError) as e:print('ERROR:',e,file=sys.stderr);sys.exit(1)
