#!/usr/bin/env python3
"""Saturatr V3.4: manual-server capture, recovery, streaming traces and Mahimahi smoke test (Python 3.10+)."""
import argparse
import fcntl
import math
from contextlib import contextmanager
import collections
import datetime as dt
import ipaddress
import getpass
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess as sp
import sys
import tempfile
import time

DATA = re.compile(r'^INCOMING DATA RECEIVED senderid=(\d+),\s*seq=(-?\d+),\s*send_time=(\d+),\s*recv_time=(\d+),')
ACK = re.compile(r'^OUTGOING ACK RECEIVED senderid=(\d+),\s*seq=(-?\d+),\s*send_time=(\d+),\s*recv_time=(\d+),\s*rtt=([-+\d.eE]+),\s*(\d+)\s*=>\s*(\d+)')
COUNTERS = ('UdpInDatagrams','UdpInErrors','UdpRcvbufErrors','UdpSndbufErrors','UdpOutDatagrams')


def cmd(args, **kwargs):
    print('+', shlex.join(map(str, args)), flush=True)
    return sp.run(list(map(str, args)), **kwargs)



def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def save_json(path, data):
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n')
    tmp.replace(path)


class SeqBits:
    """Sparse fixed-size bitmaps; signed sequence numbers supported exactly."""
    def __init__(self):
        self.blocks = {}
        self.count = 0
    def add(self, seq):
        block, bit = divmod(seq, 65536)
        arr = self.blocks.get(block)
        if arr is None:
            arr = self.blocks[block] = bytearray(8192)
        i, j = divmod(bit, 8)
        mask = 1 << j
        if not arr[i] & mask:
            arr[i] |= mask
            self.count += 1
    def intersection_count(self, other):
        return sum((int.from_bytes(self.blocks[k], 'little') &
                    int.from_bytes(other.blocks[k], 'little')).bit_count()
                   for k in self.blocks.keys() & other.blocks.keys())


class Stats:
    def __init__(self, size):
        self.size = size
        self.n = self.same = self.maxgap = self.ge100 = self.ge500 = 0
        self.first = self.last = None
        self.run = self.maxrun = 0
    def add(self, t):
        if t < 0 or (self.last is not None and t < self.last):
            raise ValueError('Negative or backward trace timestamp')
        if self.last is None:
            self.first = t
        else:
            gap = t-self.last
            self.same += gap == 0
            self.maxgap = max(self.maxgap, gap)
            self.ge100 += gap >= 100
            self.ge500 += gap >= 500
        self.run = self.run+1 if self.last == t else 1
        self.maxrun = max(self.maxrun, self.run)
        self.last = t
        self.n += 1
    def result(self):
        if not self.n:
            raise ValueError('Empty trace')
        span = self.last-self.first
        return dict(packets=self.n, first_ms=self.first, last_ms=self.last, span_ms=span,
                    nonmonotonic=0, same_ms=self.same, max_gap_ms=self.maxgap,
                    gaps_ge_100ms=self.ge100, gaps_ge_500ms=self.ge500,
                    max_packets_per_ms=self.maxrun,
                    mean_mbps=round(self.n*self.size*8/span/1000,4) if span else None)


def trace_stats_file(path, size, bins=None):
    st = Stats(size)
    with path.open() as f:
        for line in f:
            if not line.strip(): continue
            t = int(line)
            st.add(t)
            if bins is not None:
                for interval, counts in bins.items(): counts[t//interval] += 1
    if st.last is None or st.last<=0: raise ValueError(f'Invalid Mahimahi timestamps: {path}')
    return st.result()


def histogram_percentiles(hist, n):
    if not n: return dict(p50=None,p95=None,p99=None)
    targets = [(k,int((n-1)*q)) for k,q in [('p50',.5),('p95',.95),('p99',.99)]]
    out = {}; cumulative = 0
    for value,count in sorted(hist.items()):
        cumulative += count
        while targets and cumulative > targets[0][1]:
            k,_ = targets.pop(0); out[k] = round(value,4)
        if not targets: break
    return out


def scan_log(path, session, raw, mm, packet_size):
    result = dict(data_seq=SeqBits(), ack_seq=SeqBits(), rtt=collections.Counter(),
                  window_cap=0, data_records=0, ack_records=0, foreign=0)
    rst,mst=Stats(packet_size),Stats(1500)
    origin=prev=None; credit=0; scanned=0; last_print=time.monotonic()
    total=path.stat().st_size
    print(f'Parsing {path.name} ({total/2**20:.1f} MiB)',flush=True)
    with path.open('rb') as f, raw.open('w') as rf, mm.open('w') as mf:
        for line in f:
            scanned+=len(line)
            is_data=line.startswith(b'INCOMING DATA RECEIVED')
            is_ack=line.startswith(b'OUTGOING ACK RECEIVED')
            if not (is_data or is_ack): continue
            m=(DATA if is_data else ACK).match(line.decode('ascii',errors='replace'))
            if not m: raise ValueError(f'{path.name}: malformed record at byte {scanned}')
            if int(m[1]) != session:
                result['foreign']+=1; continue
            seq=int(m[2])
            if is_data:
                t=int(m[4])
                if prev is not None and t<prev: raise ValueError(f'{path.name}: backward ns timestamp at byte {scanned}')
                prev=t
                if origin is None: origin=t//1_000_000
                t=t//1_000_000-origin
                rst.add(t); rf.write(f'{t}\n')
                credit+=packet_size
                while credit>=1500:
                    mst.add(t); mf.write(f'{t}\n'); credit-=1500
                result['data_seq'].add(seq); result['data_records']+=1
            else:
                rtt=float(m[5])*1000
                if not math.isfinite(rtt): raise ValueError(f'{path.name}: invalid RTT')
                result['ack_seq'].add(seq); result['ack_records']+=1
                result['rtt'][rtt]+=1; result['window_cap']+=int(m[7])==1500
            if (result['data_records']+result['ack_records'])%65536==0 and time.monotonic()-last_print>=5:
                print(f'  {path.name}: {100*scanned/max(1,total):.1f}% ({scanned/2**20:.0f} MiB)',flush=True); last_print=time.monotonic()
    if rst.n<2 or rst.last<=rst.first or mst.last is None or mst.last<=0:
        raise ValueError(f'{path.name}: insufficient data or zero-duration trace')
    result.update(raw=rst.result(),mahimahi=mst.result(),residual=credit)
    return result


def count_deltas(before, after):
    def parse(path):
        return {s[0]: int(s[1]) for line in path.read_text().splitlines()
                if (s:=line.split()) and s[0] in COUNTERS and len(s)>1}
    if not before.is_file() or not after.is_file():
        return None
    a,b = parse(before),parse(after)
    return {k:b[k]-a[k] for k in a.keys() & b.keys()}


def process(directory, session=None, payload=1400, plot=True):
    directory = Path(directory).expanduser().resolve()
    clients = [p for p in directory.iterdir() if re.fullmatch(r'client-\d+-\d+',p.name) and p.is_file()]
    if session is not None:
        clients = [p for p in clients if p.name.rsplit('-',1)[-1]==str(session)]
    servers = [p for p in directory.iterdir() if re.fullmatch(r'server-\d+-\d+',p.name) and p.is_file()]
    if len(clients)!=1 or len(servers)!=1:
        raise ValueError('Expected exactly one selected client log and one server log in directory')
    session = int(clients[0].name.rsplit('-',1)[-1])
    out = directory/'processed'
    out.mkdir(exist_ok=True)
    report = dict(session=session, client_log=clients[0].name, server_log=servers[0].name,
                  payload_bytes=payload, ipv4_packet_bytes=payload+28,
                  time_basis='independent first received packet per direction; no clock alignment',
                  warnings=[], directions={}, udp_counter_deltas={}, trace_files={})
    # Stage both directions before publishing; retain existing output on parse failure.
    with tempfile.TemporaryDirectory(prefix='.trace-',dir=out) as td:
        stage=Path(td); logs={}
        for side,path,direction in [('client',clients[0],'downlink'),('server',servers[0],'uplink')]:
            raw=f'{direction}-{session}-raw'; mm=f'{direction}-{session}'
            report['trace_files'][direction]={'raw':raw,'mahimahi':mm}
            logs[side]=scan_log(path,session,stage/raw,stage/mm,payload+28)
            if logs[side]['foreign']: report['warnings'].append(f'{side}: ignored {logs[side]["foreign"]} foreign-session records')
            report['udp_counter_deltas'][side]=count_deltas(directory/f'{side}-udp-before.txt',directory/f'{side}-udp-after.txt')
        for direction,recv,send in [('uplink',logs['server'],logs['client']),('downlink',logs['client'],logs['server'])]:
            unique=recv['data_seq'].count; ack=send['ack_seq'].count
            matched=recv['data_seq'].intersection_count(send['ack_seq']); missing=unique-matched
            report['directions'][direction]=dict(raw=recv['raw'],mahimahi=recv['mahimahi'],residual_bytes=recv['residual'],
                data_records=recv['data_records'],unique_data=unique,duplicate_data_records=recv['data_records']-unique,
                ack_records=send['ack_records'],unique_ack=ack,matched_ack=matched,
                data_without_observed_ack=missing,ack_without_observed_data=ack-matched,
                matched_ack_fraction=round(matched/unique,6),rtt_ms=histogram_percentiles(send['rtt'],send['ack_records']),
                window_at_1500_fraction=round(send['window_cap']/send['ack_records'],6) if send['ack_records'] else None)
            if missing: report['warnings'].append(f'{direction}: unmatched ACKs are not a loss-rate estimate (capture boundaries, endpoint drops, network loss)')
            if recv['data_records']!=unique: report['warnings'].append(f'{direction}: duplicate sequence records retained in observed arrival trace')
            print(f'{direction}: {recv["raw"]["packets"]} raw packets, {recv["mahimahi"]["packets"]} MM opportunities, {recv["raw"]["mean_mbps"]} Mbps (IPv4), matched ACKs {matched}/{unique}',flush=True)
        for path in stage.iterdir(): path.replace(out/path.name)
    del logs,recv,send
    for side, counters in report['udp_counter_deltas'].items():
        if counters is None:
            report['warnings'].append(f'{side}: UDP counter snapshots unavailable')
        elif any(counters.get(k,0)>0 for k in ('UdpInErrors','UdpRcvbufErrors','UdpSndbufErrors')):
            report['warnings'].append(f'{side}: host-wide UDP errors increased; inspect counters')
    ping_file = directory/'ping.json'
    if ping_file.is_file():
        report['post_capture_ping'] = json.loads(ping_file.read_text())
        if report['post_capture_ping'].get('recovery_measurement'):
            report['warnings'].append('Delayed/recovered ICMP measurement; not immediate post-capture RTT')
    if (directory/'capture.json').is_file():
        meta=json.loads((directory/'capture.json').read_text())
        report['capture_status']={k:meta[k] for k in ('duration','client_exit_code','capture_started_utc','capture_finished_utc','recovery','download_verified') if k in meta}
        if meta.get('recovery') and meta.get('client_exit_code')!=124:
            report['warnings'].append('Recovered capture: normal completion not established; inspect observed trace span')
    save_json(out/'report.json',report)
    if plot:
        plot_traces(out,payload+28)
    print('Results:',out)
    return out


def trace_path(directory, name):
    """Resolve new named traces using the report; retain legacy compatibility."""
    directory = Path(directory).expanduser()
    direction, mode = name.split('-')
    report_path = directory / 'report.json'
    if report_path.is_file():
        report = json.loads(report_path.read_text())
        entry = report.get('trace_files', {}).get(direction, {})
        filename = entry.get('raw' if mode == 'raw' else 'mahimahi')
        if filename:
            if Path(filename).name != filename:
                raise ValueError('Invalid trace filename in report')
            path = directory / filename
            if not path.is_file():
                raise FileNotFoundError(path)
            return path
    # Legacy processed directories. Do not interpret original session-named
    # raw traces as calibrated traces without a report.
    path = directory / name
    legacy = path.with_suffix('.pps')
    return path if path.is_file() or not legacy.is_file() else legacy


def validate(directory, packet_size=None):
    directory = Path(directory).expanduser()
    if (directory/'processed'/'report.json').is_file():
        directory = directory/'processed'
    # Restrict extensionless discovery to known trace names, not raw logs.
    paths = {}
    for p in sorted(directory.iterdir()):
        if not p.is_file():
            continue
        if re.fullmatch(r'(?:uplink|downlink)-(?:raw|mm|\d+(?:-raw|-mm)?)(?:\.pps)?', p.name) or p.suffix == '.pps':
            key = p.name.removesuffix('.pps')
            if key not in paths or p.suffix != '.pps':
                paths[key] = p
    if not paths:
        raise ValueError('No trace files in directory')
    report_path = directory / 'report.json'
    report = json.loads(report_path.read_text()) if report_path.is_file() else {}
    raw_size = report.get('ipv4_packet_bytes', 1428)
    # Session-named traces in the original collector's directory are raw.
    # In new processed directories the manifest identifies calibrated files.
    mm_names = {v.get('mahimahi') for v in report.get('trace_files', {}).values()}
    manifest_names = {n for v in report.get('trace_files', {}).values() for n in v.values()}
    if manifest_names:
        paths = {k:p for k,p in paths.items() if p.name in manifest_names}
        if {p.name for p in paths.values()} != manifest_names:
            raise ValueError('Missing trace files listed in report.json')
    for key, p in sorted(paths.items()):
        size = packet_size if packet_size is not None else (1500 if p.name in mm_names or key.endswith('-mm') else raw_size)
        print(p.name, f'({size} bytes per event)', json.dumps(trace_stats_file(p,size)))


def plot_traces(out, packet_size=1428):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    out=Path(out).expanduser()
    if (out/'processed'/'report.json').is_file():
        out=out/'processed'
    for mode,size in [('raw',packet_size),('mm',1500)]:
        traces={}
        for d in ('uplink','downlink'):
            bins={i:collections.Counter() for i in (100,1000)}
            st=trace_stats_file(trace_path(out,f'{d}-{mode}'),size,bins)
            traces[d]=(st['last_ms'],bins)
        for interval in (100,1000):
            fig,ax=plt.subplots(figsize=(10,3.5))
            for d,(last,bins) in traces.items():
                n=last//interval; counts=bins[interval]
                ax.plot([(i+.5)*interval/1000 for i in range(n)],
                        [counts[i]*size*8/(interval*1000) for i in range(n)],label=d.capitalize(),linewidth=1.1)
            ax.set(xlabel='Relative arrival time (s)',ylabel='Throughput (Mbps)',ylim=(0,None))
            ax.grid(alpha=.25); ax.legend(); fig.tight_layout()
            for ext in ('png','pdf'):
                fig.savefig(out/f'bandwidth-{mode}-{interval}ms.{ext}',dpi=200)
            plt.close(fig)


def replay(out):
    out=Path(out).expanduser().resolve()
    if (out/'processed'/'report.json').is_file():
        out=out/'processed'
    up,down=trace_path(out, 'uplink-mm'),trace_path(out, 'downlink-mm')
    trace_stats_file(up,1500); trace_stats_file(down,1500)
    if not shutil.which('mm-link'):
        raise RuntimeError('mm-link not installed; processed trace retained')
    args=['mm-link',str(up),str(down),f'--uplink-log={out/"mm-uplink.log"}',f'--downlink-log={out/"mm-downlink.log"}',
          '--','sh','-c','test -n "$MAHIMAHI_BASE" && ping -n -c 3 -W 3 "$MAHIMAHI_BASE"']
    with (out/'replay.log').open('w') as f:
        try:
            p=cmd(args,stdout=f,stderr=sp.STDOUT,timeout=120)
            status=p.returncode
        except sp.TimeoutExpired:
            status=124
    print((out/'replay.log').read_text())
    save_json(out/'replay.json',{'exit_code':status,'passed':status==0,'test':'ICMP to MAHIMAHI_BASE; not capacity validation',
                                'uplink_trace':up.name,'downlink_trace':down.name})
    if status!=0:
        raise RuntimeError(f'Mahimahi smoke test failed ({status}); see replay.log. Trace processing is retained.')


def route_check(server, ip, dev, sport, dport):
    ipaddress.IPv4Address(ip)
    p=cmd(['sudo','-n','ip','-4','-j','route','get',server,'from',ip,'oif',dev,'ipproto','udp','sport',str(sport),'dport',str(dport)],capture_output=True,text=True,check=True)
    r=json.loads(p.stdout)[0]
    if r.get('dev')!=dev:
        raise RuntimeError(f'Unexpected route: {r}')
    return r


def ping_measure(out, server, source_ip, dev, count, interval):
    # ICMP after probe traffic stops, before transferring logs.
    out = Path(out)
    result = dict(target=server, source_ip=source_ip, interface=dev,
                  requested_count=count, interval_s=interval,
                  measurement='post-capture ICMP; not UDP loss or loaded RTT',
                  started_utc=dt.datetime.now(dt.timezone.utc).isoformat())
    if count == 0:
        result['status'] = 'skipped'
        save_json(out/'ping.json', result)
        return result
    try:
        route = cmd(['ip','-4','-j','route','get',server,'from',source_ip,'ipproto','icmp'],
                    capture_output=True,text=True,check=True)
        result['route'] = json.loads(route.stdout)[0]
        if result['route'].get('dev') != dev:
            raise RuntimeError('ICMP route does not match the test interface; configure source policy routing')
        args = ['ping','-4','-n','-D','-I',source_ip,'-c',str(count),'-i',str(interval),'-W','2',server]
        with (out/'ping.log').open('w') as f:
            proc = cmd(args,stdout=f,stderr=sp.STDOUT,env={**os.environ,'LC_ALL':'C'},
                       timeout=count*interval+15)
        result['exit_code'] = proc.returncode
        raw = (out/'ping.log').read_text()
        m = re.search(r'(\d+) packets transmitted,\s*(\d+) (?:packets )?received,.*?([\d.]+)% packet loss',raw)
        if m:
            tx,rx=int(m[1]),int(m[2])
            result.update(transmitted=tx,received=rx,loss_percent=round(100*(tx-rx)/tx,4) if tx else None)
        m = re.search(r'(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms',raw)
        result['rtt_ms'] = dict(zip(('min','avg','max','mdev'),map(float,m.groups()))) if m else None
        result['status'] = 'measured' if result.get('transmitted') == count and proc.returncode in (0,1) else 'error'
        print('Ping:', result['status'], 'loss %:', result.get('loss_percent'), 'RTT ms:',result['rtt_ms'])
    except (OSError, ValueError, RuntimeError, sp.SubprocessError) as e:
        result.update(status='error',error=str(e))
        print('Ping measurement warning:', e, file=sys.stderr)
    result['finished_utc'] = dt.datetime.now(dt.timezone.utc).isoformat()
    save_json(out/'ping.json',result)
    return result


SSH_OPTS=['-o','ControlPath=none','-o','ControlMaster=no','-o','ConnectTimeout=15',
          '-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3']


def add_transfer_options(p):
    p.add_argument('--ssh-timeout',type=int,default=90,help='whole remote control command timeout (seconds)')
    p.add_argument('--ssh-retries',type=int,default=3,help='maximum attempts per retryable remote operation')
    p.add_argument('--download-timeout',type=int,default=14400,help='maximum seconds per rsync attempt')


def auth_options(password):
    return ['-o','PreferredAuthentications=password','-o','PubkeyAuthentication=no',
            '-o','NumberOfPasswordPrompts=1'] if password is not None else []


def authenticated(args,password,**kw):
    # The password is not printed or placed in the ssh/rsync command line.
    # Bound the actual transport, not just sshpass. GNU timeout also stops
    # the rsync/ssh process group before a retry can write the same partial file.
    limit=kw.pop('timeout',None)
    if limit is not None:
        args=['timeout',*( ['--foreground'] if password is None else [] ),'--kill-after=5s',f'{limit}s',*args]
        kw['timeout']=limit+15
    if password is None: return cmd(args,**kw)
    if not shutil.which('sshpass'):
        raise RuntimeError('Install sshpass for password authentication')
    data=password.encode('utf-8')
    if not data or len(data)>4095 or any(c in data for c in (b'\n',b'\r',b'\x00')):
        raise ValueError('SSH password must be nonempty and single-line (max 4095 bytes)')
    rd,wr=os.pipe()
    try:
        try: os.write(wr,data+b'\n')
        finally: os.close(wr)
        return cmd(['sshpass','-d',str(rd),*args],pass_fds=(rd,),**kw)
    finally: os.close(rd)


def retry_command(args,a,*,timeout,retry_codes,**kw):
    for i in range(a.ssh_retries):
        try:
            p=authenticated(args,a.ssh_password,timeout=timeout,**kw)
            if p.returncode==0: return p
            if p.returncode not in retry_codes or i+1==a.ssh_retries:
                if getattr(p,'stderr',None): print(p.stderr,file=sys.stderr)
                raise RuntimeError(f'Remote operation failed (exit {p.returncode})')
        except sp.TimeoutExpired:
            if i+1==a.ssh_retries: raise
        print(f'Remote transport failed; fresh connection retry {i+2}/{a.ssh_retries}',flush=True)
        time.sleep(min(2**i,10))


def remote(a,meta,script,timeout=None,retry=True):
    args=['ssh',*SSH_OPTS,*auth_options(a.ssh_password),f'{meta["user"]}@{meta["server"]}',script]
    return retry_command(args,a,timeout=timeout or a.ssh_timeout,retry_codes={255,124,137} if retry else set(),capture_output=True,text=True).stdout


def checkpoint(out,meta,**updates):
    meta.update(updates,updated_utc=now())
    save_json(out/'capture.json',meta)


@contextmanager
def lock_capture(out):
    with (out/'.workflow.lock').open('a') as f:
        try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise RuntimeError(f'Another workflow holds the lock for {out}')
        yield


def local_snapshot(out,name):
    try:
        p=cmd(['nstat','-az'],capture_output=True,text=True,check=True,timeout=15)
        (out/name).write_text(p.stdout)
        return True
    except (OSError,sp.SubprocessError) as e:
        print('Local UDP snapshot warning:',e,file=sys.stderr); return False


def remote_snapshot(a,out,meta,name):
    try:
        (out/name).write_text(remote(a,meta,'nstat -az'))
        return True
    except (OSError,RuntimeError,sp.SubprocessError) as e:
        print('Remote UDP snapshot warning:',e,file=sys.stderr); return False


IDENTIFY=r'''set -eu
command -v rsync >/dev/null || { echo 'Install rsync on server before capture' >&2; exit 1; }
pids=$(pgrep -u "$(id -u)" -x saturatr || true)
set -- $pids
[ "$#" -eq 1 ] || { echo 'Expected exactly one remote saturatr process' >&2; exit 1; }
pid=$1
[ "$(readlink /proc/$pid/exe)" = "$HOME/saturatr/sender/saturatr" ] || { echo 'Unexpected server executable' >&2; exit 1; }
[ "$(tr -cd '\000' < /proc/$pid/cmdline | wc -c)" -eq 1 ] || { echo 'Not a no-argument server' >&2; exit 1; }
cwd=$(readlink /proc/$pid/cwd)
cd "$cwd"
set -- server-[0-9]*-"$pid"
[ "$#" -eq 1 ] && [ -f "$1" ] || { echo 'No unique server log' >&2; exit 1; }
[ ! -s "$1" ] || { echo 'Server log is not empty; restart server before each run' >&2; exit 1; }
printf '%s\n' "$pid" "$(awk '{print $22}' /proc/$pid/stat)" "$cwd/$1"
'''


def remote_identity(meta):
    pid=int(meta['remote_pid']); path=meta['remote_log']
    if pid<=0 or not re.fullmatch(r'/[A-Za-z0-9_./-]+/server-\d+-'+str(pid),path):
        raise ValueError('Unexpected remote PID or log path')
    ipaddress.IPv4Address(meta['server'])
    if not re.fullmatch(r'[A-Za-z0-9_.-]+',meta['user']) or meta['user'].startswith('-'):
        raise ValueError('Invalid SSH username')
    return pid,path


def stop_server(a,meta):
    pid,_=remote_identity(meta)
    start=meta.get('remote_start_ticks')
    if start is None:
        # Legacy V3.3 did not persist the start time. Never signal a PID blindly.
        verify=f'''set -eu
pid={pid}
if [ -r /proc/$pid/stat ] && [ "$(awk '{{print $3}}' /proc/$pid/stat)" != Z ]; then
  echo 'Legacy capture: stop the original server manually before resume' >&2; exit 1
fi
'''
        remote(a,meta,verify); return
    start=int(start)
    stop=f'''set -eu
pid={pid}
if [ -r /proc/$pid/stat ]; then
  [ "$(awk '{{print $22}}' /proc/$pid/stat)" = {start} ] || {{ echo 'PID reused; refusing to stop' >&2; exit 1; }}
  if [ "$(awk '{{print $3}}' /proc/$pid/stat)" != Z ]; then
    kill -TERM "$pid" 2>/dev/null || [ ! -e /proc/$pid ]
  fi
fi
for i in $(seq 1 30); do
  if [ ! -r /proc/$pid/stat ] || [ "$(awk '{{print $3}}' /proc/$pid/stat)" = Z ]; then exit 0; fi
  sleep 0.2
done
echo 'Server did not stop; verify remote process manually' >&2; exit 1
'''
    remote(a,meta,stop)


def local_digest(path):
    import hashlib
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()


def download(a,out,meta):
    _,remote_log=remote_identity(meta)
    if not shutil.which('rsync'): raise RuntimeError('Install rsync on both hosts')
    name=Path(remote_log).name; final=out/name; part=out/(name+'.part')
    print('Stage: verify remote log size and SHA-256',flush=True)
    result=remote(a,meta,f'set -eu; stat -c %s {shlex.quote(remote_log)}; sha256sum {shlex.quote(remote_log)}',timeout=max(a.ssh_timeout,300))
    lines=result.splitlines()
    if len(lines)!=2 or not lines[0].isdigit() or not re.match(r'^[0-9a-f]{64}\s',lines[1]):
        raise RuntimeError('Could not verify remote log identity')
    size=int(lines[0]); digest=lines[1].split()[0]
    if size<=0: raise RuntimeError('Remote log is empty')
    if final.exists():
        if final.stat().st_size!=size or local_digest(final)!=digest:
            raise RuntimeError(f'Existing final log differs from remote; retain and inspect {final}')
    else:
        if part.exists() and part.stat().st_size>size:
            raise RuntimeError(f'Partial log larger than remote; inspect {part}')
        shell=shlex.join(['ssh',*SSH_OPTS,*auth_options(a.ssh_password)])
        print(f'Stage: rsync download {size/2**20:.1f} MiB',flush=True)
        retry_command(['rsync','-av','--partial','--append-verify','--info=progress2','--timeout=60',
                       '-e',shell,f'{meta["user"]}@{meta["server"]}:{remote_log}',str(part)],a,
                      timeout=a.download_timeout,retry_codes={10,12,30,35,124,137,255})
        if not part.is_file() or part.stat().st_size!=size or local_digest(part)!=digest:
            raise RuntimeError(f'Download checksum/size mismatch; retain {part} and move it aside before a fresh download')
        part.replace(final)
    checkpoint(out,meta,remote_log_bytes=size,remote_log_sha256=digest,download_verified=True,stage='downloaded')


def finish_capture(a,out,meta,recovery=False):
    print('Stage: stop identified remote server (fresh SSH)',flush=True)
    if not meta.get('server_stopped'):
        stop_server(a,meta)
        checkpoint(out,meta,server_stopped=True,server_stopped_utc=now(),stage='server_stopped')
    if not recovery and not (out/'server-udp-after.txt').exists():
        remote_snapshot(a,out,meta,'server-udp-after.txt')
    # Recovery must not relabel late counter snapshots as capture-end snapshots.
    pingfile=out/'ping.json'
    existing=json.loads(pingfile.read_text()) if pingfile.is_file() else {}
    if existing.get('status') not in ('measured','skipped'):
        count=meta.get('ping_count',1000); interval=meta.get('ping_interval',.2)
        settle=meta.get('ping_settle',5)
        print(f'Stage: post-capture Ping ({count} probes, interval {interval}s)',flush=True)
        if count: time.sleep(settle)
        result=ping_measure(out,meta['server'],meta['test_ip'],meta['test_dev'],count,interval)
        result['recovery_measurement']=recovery
        if recovery: result['measurement']='delayed recovery ICMP; not immediate post-capture RTT or UDP loss'
        save_json(pingfile,result)
    elif recovery and 'recovery_measurement' not in existing and not meta.get('ping_completed_utc'):
        existing['recovery_measurement']=True
        existing['measurement']='ICMP from recovered capture; timing relative to capture end not verified'
        save_json(pingfile,existing)
    checkpoint(out,meta,ping_completed_utc=now(),stage='ping_finished')
    download(a,out,meta)


def capture_manual(a):
    ipaddress.IPv4Address(a.server)
    if not re.fullmatch(r'[A-Za-z0-9_.-]+',a.user) or a.user.startswith('-'): raise ValueError('Invalid SSH username')
    if not 5<=a.duration<=86400: raise ValueError('Duration must be 5..86400 seconds')
    test_ip,test_dev=a.test_ip or a.local_ip,a.test_dev or a.dev
    binary=Path(a.binary).expanduser().resolve()
    if not os.access(binary,os.X_OK): raise FileNotFoundError(binary)
    if not shutil.which('rsync'): raise RuntimeError('Install rsync on both hosts')
    cmd(['sudo','-v'],check=True)
    routes=[route_check(a.server,a.local_ip,a.dev,9004,9002),route_check(a.server,test_ip,test_dev,9003,9001)]
    runid='run-'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+str(os.getpid())
    out=Path(a.results).expanduser().resolve()/runid; out.mkdir(parents=True)
    meta=dict(server=a.server,user=a.user,server_mode='manual',feedback_ip=a.local_ip,feedback_dev=a.dev,
              test_ip=test_ip,test_dev=test_dev,duration=a.duration,routes=routes,payload=a.payload,
              ping_count=a.ping_count,ping_interval=a.ping_interval,ping_settle=a.ping_settle,drain_seconds=a.drain_seconds)
    with lock_capture(out):
        checkpoint(out,meta,stage='initializing')
        print('Recovery directory:',out,flush=True)
        try:
            print('Stage: identify fresh server',flush=True)
            lines=remote(a,meta,IDENTIFY).splitlines()
            if len(lines)!=3 or not lines[0].isdigit() or not lines[1].isdigit(): raise RuntimeError('Invalid remote identity')
            checkpoint(out,meta,remote_pid=int(lines[0]),remote_start_ticks=int(lines[1]),remote_log=lines[2],stage='identified')
            remote_identity(meta)
            remote_snapshot(a,out,meta,'server-udp-before.txt'); local_snapshot(out,'client-udp-before.txt')
            checkpoint(out,meta,stage='capturing',capture_started_utc=now())
            print(f'Stage: {a.duration}s capture; no SSH connection held',flush=True)
            with (out/'client-launcher.log').open('w') as f:
                proc=cmd(['sudo','-n','timeout','-s','INT','-k','5s',f'{a.duration}s',binary,a.local_ip,a.dev,test_ip,test_dev,a.server],cwd=out,stdout=f,stderr=sp.STDOUT)
            checkpoint(out,meta,client_exit_code=proc.returncode,capture_finished_utc=now(),stage='client_finished')
            local_snapshot(out,'client-udp-after.txt')
            time.sleep(a.drain_seconds)
            finish_capture(a,out,meta)
            if proc.returncode!=124: raise RuntimeError(f'Unexpected client status {proc.returncode}; partial capture retained')
        except (Exception,KeyboardInterrupt) as e:
            checkpoint(out,meta,last_error=type(e).__name__+': '+str(e))
            print(f'Raw data retained: {out}; after capture has stopped use resume {out}',file=sys.stderr)
            raise
    return out


def finish_processing(out,payload,no_plot,skip_replay):
    out=archive_session(out)
    with lock_capture(out):
        meta=json.loads((out/'capture.json').read_text())
        checkpoint(out,meta,stage='processing')
        try:
            processed=process(out,payload=payload,plot=not no_plot)
            checkpoint(out,meta,stage='processed')
            if not skip_replay:
                replay(processed)
                checkpoint(out,meta,stage='complete',replay_passed=True)
            else: checkpoint(out,meta,stage='complete',replay_skipped=True)
        except (Exception,KeyboardInterrupt) as e:
            checkpoint(out,meta,last_error=type(e).__name__+': '+str(e))
            raise


def resume(a):
    out=Path(a.directory).expanduser().resolve()
    with lock_capture(out):
        meta=json.loads((out/'capture.json').read_text())
        remote_identity(meta)
        clients=[p for p in out.iterdir() if p.is_file() and re.fullmatch(r'client-\d+-\d+',p.name)]
        if len(clients)!=1 or clients[0].stat().st_size==0: raise RuntimeError('No unique nonempty client log to recover')
        # Conservative: do not resume while any local saturatr is running.
        if sp.run(['pgrep','-x','saturatr'],stdout=sp.DEVNULL).returncode!=1:
            raise RuntimeError('A local saturatr process may still be active; stop/check it before resume')
        for key in ('ping_count','ping_interval','ping_settle','payload'):
            value=getattr(a,key,None)
            if value is not None: meta[key]=value
        if not 0<=meta.get('ping_count',1000)<=10000 or not .2<=meta.get('ping_interval',.2)<=60 or not 0<=meta.get('ping_settle',5)<=300:
            raise ValueError('Invalid recovery ping settings')
        checkpoint(out,meta,recovery=True)
        try:
            # If a previous verified transfer completed, offline recovery does not require SSH.
            final=out/Path(meta['remote_log']).name
            if not (meta.get('server_stopped') and meta.get('download_verified') and final.is_file()
                    and final.stat().st_size==meta.get('remote_log_bytes') and local_digest(final)==meta.get('remote_log_sha256')):
                finish_capture(a,out,meta,recovery=True)
        except (Exception,KeyboardInterrupt) as e:
            checkpoint(out,meta,last_error=type(e).__name__+': '+str(e)); raise
    finish_processing(out,meta.get('payload',1400),a.no_plot,a.skip_replay)


def archive_session(directory):
    """Move a complete capture directory to results/<client session ID>."""
    directory = Path(directory).expanduser().resolve()
    clients = [p for p in directory.iterdir()
               if p.is_file() and re.fullmatch(r'client-\d+-\d+',p.name)]
    servers = [p for p in directory.iterdir()
               if p.is_file() and re.fullmatch(r'server-\d+-\d+',p.name)]
    if len(clients) != 1 or len(servers) != 1:
        raise ValueError(f'Expected one client and one server log; retained {directory}')
    session = clients[0].name.rsplit('-',1)[-1]
    dest = directory.parent / session
    if directory != dest:
        if dest.exists():
            raise FileExistsError(f'Session directory already exists: {dest}; capture retained at {directory}')
        directory.rename(dest)
    metadata_path = dest / 'capture.json'
    if metadata_path.is_file():
        metadata = json.loads(metadata_path.read_text())
        metadata.update(session=int(session), result_directory=str(dest))
        save_json(metadata_path,metadata)
    print('Session archive:',dest)
    return dest


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    r=sub.add_parser('run',help='capture and process, then replay unless skipped')
    r.add_argument('--server-mode',choices=('manual',),default='manual',help='manual: use and stop an already-running server')
    r.add_argument('--ping-count',type=int,default=30,help='post-capture ICMP count; 0 disables')
    r.add_argument('--ping-interval',type=float,default=1.0)
    r.add_argument('--ping-settle',type=float,default=3.0,help='idle wait after server stops, before ping')
    r.add_argument('--drain-seconds',type=float,default=2.0,help='wait after client stops, before stopping manual server')
    r.add_argument('--server',required=True); r.add_argument('--user',default='ecs-user')
    r.add_argument('--ssh-password', nargs='?', const='', default=None, metavar='PASSWORD', help='optional SSH password; omit value to prompt securely; alternatively SATURATR_SSH_PASSWORD or normal SSH authentication')
    r.add_argument('--local-ip',required=True,help='feedback source IPv4'); r.add_argument('--dev',required=True,help='feedback interface')
    r.add_argument('--test-ip'); r.add_argument('--test-dev'); r.add_argument('--duration',type=int,default=60)
    r.add_argument('--binary',default='~/saturatr/sender/saturatr'); r.add_argument('--results',default='~/saturatr/results')
    r.add_argument('--payload',type=int,default=1400); r.add_argument('--skip-replay',action='store_true'); r.add_argument('--no-plot',action='store_true')
    add_transfer_options(r)
    z=sub.add_parser('resume',help='recover an interrupted manual capture without recapturing'); z.add_argument('directory'); z.add_argument('--ssh-password',nargs='?',const='',default=None); z.add_argument('--skip-replay',action='store_true'); z.add_argument('--no-plot',action='store_true'); z.add_argument('--ping-count',type=int); z.add_argument('--ping-interval',type=float); z.add_argument('--ping-settle',type=float); z.add_argument('--payload',type=int); add_transfer_options(z)
    o=sub.add_parser('process',help='process existing raw logs'); o.add_argument('directory'); o.add_argument('--session',type=int); o.add_argument('--payload',type=int,default=1400); o.add_argument('--no-plot',action='store_true'); o.add_argument('--replay',action='store_true'); o.add_argument('--archive-session',action='store_true',help='rename the existing run directory to its client session ID before processing; never overwrite')
    for action in ('validate','plot','replay'):
        q=sub.add_parser(action); q.add_argument('directory');
        if action=='plot': q.add_argument('--packet-size',type=int,default=1428)
        if action=='validate': q.add_argument('--packet-size',type=int)
    a=p.parse_args()
    if getattr(a,'payload',None) is not None and not 1<=a.payload<=1472:
        p.error('--payload must be 1..1472 for IPv4 MTU 1500')
    if a.action in ('run','resume'):
        if not 15<=a.ssh_timeout<=600 or not 1<=a.ssh_retries<=10 or not 60<=a.download_timeout<=86400:
            p.error('Invalid SSH timeout/retry or download timeout')
        env_password = os.environ.pop('SATURATR_SSH_PASSWORD', None)
        if a.ssh_password is None:
            a.ssh_password = env_password
        elif a.ssh_password == '':
            a.ssh_password = getpass.getpass('SSH password: ')
        if a.ssh_password is not None and not a.ssh_password:
            p.error('SSH password must not be empty')
        if a.action=='resume':
            resume(a); return
        if bool(a.test_ip)!=bool(a.test_dev): p.error('--test-ip and --test-dev must be supplied together')
        if not 0<=a.ping_count<=10000 or not 0.2<=a.ping_interval<=60 or not 0<=a.ping_settle<=300 or not 0<=a.drain_seconds<=60: p.error('Invalid ping or drain settings')
        captured=capture_manual(a)
        finish_processing(captured,a.payload,a.no_plot,a.skip_replay)
    elif a.action=='process':
        if a.archive_session and a.session is not None:
            raise ValueError('--archive-session identifies the single client log automatically; omit --session')
        directory=archive_session(a.directory) if a.archive_session else a.directory
        out=process(directory,a.session,a.payload,not a.no_plot)
        if a.replay: replay(out)
    elif a.action=='validate': validate(a.directory,a.packet_size)
    elif a.action=='plot': plot_traces(a.directory,a.packet_size)
    else: replay(a.directory)


if __name__=='__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('Interrupted; raw files retained. Confirm both capture processes stopped before recovery.',file=sys.stderr)
        sys.exit(130)
    except (ValueError,RuntimeError,OSError,sp.SubprocessError,ImportError) as e:
        print('ERROR:',e,file=sys.stderr)
        sys.exit(1)
