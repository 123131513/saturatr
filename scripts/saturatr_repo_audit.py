#!/usr/bin/env python3
"""Read-only local Saturatr audit bundle. No git fetch, add, commit or push."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
from datetime import datetime, timezone

MAX_SOURCE = 2 * 1024 * 1024
MAX_REPORT = 8 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
EXCLUDED = {'.git', 'results', 'logs', 'traces', 'saturatr-derived', '__pycache__', '.venv', 'venv', 'node_modules', 'build', 'dist', '.cache', '.ssh', '.aws', 'secrets', 'credentials', 'captures'}
SOURCE_EXT = {'.py', '.sh', '.bash', '.c', '.cc', '.cpp', '.h', '.hpp', '.hh', '.go', '.rs', '.md', '.rst', '.txt', '.toml', '.yaml', '.yml', '.in', '.am', '.ac', '.mk', '.cmake', '.json', '.html', '.js', '.css', '.pl', '.rb'}
ROOT_NAMES = {'donat', 'runon', 'runscript', 'Makefile', 'makefile', 'CMakeLists.txt', 'configure.ac', 'configure', 'README', 'LICENSE', 'COPYING', '.gitignore', '.gitattributes', 'Dockerfile'}
SOURCE_DIRS = {'sender', 'infer', 'cellsim', 'analysis', 'scripts', 'docs', 'tests', 'examples', 'configs', 'config', 'tools', '.github'}
SECRET_NAME = re.compile(r'(^|[._-])(secret|secrets|credential[s]?|password[s]?|token[s]?|private[-_]?key|id_rsa|id_ed25519|auth)([._-]|$)', re.I)
SECRET_VALUE = re.compile(r'''(?im)-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{20,})\b|(?:https?|ssh)://[^\s/@:]+:[^\s/@]+@|\b(?:password|passwd|ssh_password|sshpass|api[_-]?key|access[_-]?token|github[_-]?token|secret[_-]?key)["']?\s*[:=]\s*["'][^"'\n]{1,}["']|\bsshpass\s+-p\s+(?![\$"']|\{)\S+''')
# Conservative: false positives are withheld and recorded, not silently stripped from source.

def git(root, *args):
    return subprocess.run(['git','-C',str(root),*args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, env={**os.environ,'GIT_OPTIONAL_LOCKS':'0'}, timeout=30)

def paths(raw):
    return [os.fsdecode(p) for p in raw.split(b'\0') if p]

def safe_rel(name):
    p=Path(name)
    return not p.is_absolute() and '..' not in p.parts and not any(x.lower() in EXCLUDED for x in p.parts)

def candidate(name):
    p=Path(name)
    if not safe_rel(name) or any(SECRET_NAME.search(x) or x.startswith('.env') for x in p.parts): return False
    if len(p.parts)==1: return p.name in ROOT_NAMES or p.suffix.lower() in {'.md','.rst','.py','.sh','.html'}
    if p.parts[0] not in SOURCE_DIRS: return False
    return p.name in ROOT_NAMES or p.suffix.lower() in SOURCE_EXT

def safe_read(root, rel, limit):
    p=root/rel
    if not safe_rel(rel) or any((root/Path(*Path(rel).parts[:i])).is_symlink() for i in range(1,len(Path(rel).parts)+1)) or not p.is_file(): return None,'missing/nonregular/symlink'
    if p.stat().st_size>limit: return None,'size limit'
    with p.open('rb') as f: data=f.read(limit+1)
    if len(data)>limit: return None,'size limit'
    try: s=data.decode('utf-8')
    except UnicodeDecodeError: return None,'non-UTF8'
    if '\0' in s: return None,'binary'
    if SECRET_VALUE.search(s): return None,'possible credential literal (review locally)'
    return data,None

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo',type=Path,default=Path.home()/'saturatr')
    ap.add_argument('--output',type=Path,default=Path.home()/'saturatr-repo-audit.tar.gz')
    ap.add_argument('--run',type=Path,default=None)
    ap.add_argument('--include-html',action='store_true',help='Include HTML source; review embedded scripts/credentials before sharing')
    a=ap.parse_args(); root=a.repo.expanduser().resolve(); out=a.output.expanduser().resolve(); run=a.run.expanduser().resolve() if a.run else None
    top=git(root,'rev-parse','--show-toplevel')
    if top.returncode or Path(os.fsdecode(top.stdout).strip()).resolve()!=root: ap.error('--repo must be the Git worktree root')
    if out.exists(): ap.error('output already exists; choose a new --output (no overwrite)')
    if root == out or root in out.parents: ap.error('output must be outside repository')
    tracked=git(root,'ls-files','-z'); untracked=git(root,'ls-files','--others','--exclude-standard','-z'); status=git(root,'status','--porcelain=v1','-z','--untracked-files=normal')
    if any(x.returncode for x in (tracked,untracked,status)): ap.error('git inventory failed')
    t=set(paths(tracked.stdout)); u=set(paths(untracked.stdout)); names=t|u
    names.update(p.name for p in root.iterdir() if p.is_file() and not p.is_symlink())
    # Even ignored source files in explicitly allowed directories are relevant for audit.
    for d in sorted(SOURCE_DIRS):
        base=root/d
        if not base.is_dir() or base.is_symlink(): continue
        for here, dirs, files in os.walk(base,followlinks=False):
            dirs[:]=[x for x in dirs if x.lower() not in EXCLUDED and not (Path(here)/x).is_symlink()]
            for f in files: names.add((Path(here)/f).relative_to(root).as_posix())
    def gtext(*args):
        r=git(root,*args); return r.stdout.decode('utf-8','replace').strip() if r.returncode==0 else None
    meta={'format':1,'created_utc':datetime.now(timezone.utc).isoformat(),'head':gtext('rev-parse','HEAD'),'branch':gtext('branch','--show-current'),'upstream':gtext('rev-parse','--abbrev-ref','--symbolic-full-name','@{upstream}'),'upstream_sha_cached':gtext('rev-parse','@{upstream}'),'remote_names':gtext('remote'),'tracked_count':len(t),'untracked_nonignored_count':len(u),'git_status_source_only':[], 'tracked_excluded':{}, 'files':[], 'reports':[], 'notes':['No network access or Git mutation; upstream SHA is local cached value.','Source files can still contain sensitive information; inspect archive before sharing.','HTML withheld by default; no raw logs, traces, full capture metadata or Git config.']}
    # Flag tracked data/build artifacts without including their contents or filenames.
    for name in t:
        if not candidate(name):
            topdir=Path(name).parts[0] if len(Path(name).parts)>1 else '(root)'
            if SECRET_NAME.search(topdir) or topdir.startswith('.env'): topdir='(sensitive-name)'
            meta['tracked_excluded'][topdir]=meta['tracked_excluded'].get(topdir,0)+1
    # Only source-path status; no raw diff, remote URLs, config, credentials or environment dumps.
    for args,label in [(('diff','--name-status','--no-renames','-z'),'unstaged'),(('diff','--cached','--name-status','--no-renames','-z'),'staged')]:
        parts=paths(git(root,*args).stdout)
        for i in range(0,len(parts)-1,2):
            if candidate(parts[i+1]): meta['git_status_source_only'].append({'kind':label,'status':parts[i],'path':parts[i+1]})
    total=0
    def add(tar,name,data):
        nonlocal total
        if total+len(data)>MAX_TOTAL: return False
        info=tarfile.TarInfo(name); info.size=len(data); info.mode=0o600; tar.addfile(info,io.BytesIO(data)); total+=len(data); return True
    # Exclusive creation with private permissions; no automatic deletion or replacement.
    out.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as stream, tarfile.open(fileobj=stream,mode='w:gz') as tar:
        for name in sorted(names):
            if not candidate(name): continue
            record={'path':name,'git':'tracked' if name in t else 'untracked' if name in u else 'ignored_or_local'}
            data,why=safe_read(root,name,MAX_SOURCE)
            if data is not None:
                record.update(size=len(data),sha256=hashlib.sha256(data).hexdigest())
                if Path(name).suffix.lower()=='.html' and not a.include_html: why='HTML withheld by default (hash only)'
                elif add(tar,'source/'+name,data): record['included']=True
                else: why='total size limit'
            if why: record.update(included=False,reason=why)
            meta['files'].append(record)
        # Extract narrow evidence only; avoid probe logs, per-packet data and absolute source paths.
        for name in ['static-validation.json','mpshell-validation.json','pairs.csv','rtt-summary.csv']:
            data,why=safe_read(run,name,MAX_REPORT) if run else (None,'no --run specified')
            rec={'name':name}
            if data is not None:
                try:
                    if name=='mpshell-validation.json':
                        raw=json.loads(data); rows=raw if isinstance(raw,list) else raw.get('results',[])
                        slim=[]
                        for row in rows:
                            if not isinstance(row,dict): continue
                            probe=row.get('probe') or {}; slim.append(dict({k:row.get(k) for k in ('id','status','returncode','timeout')},probe={k:probe.get(k) for k in ('status','topology_ok','route_ok','icmp_ok','expected_exit','require_icmp')}))
                        data=json.dumps(slim,indent=2).encode()
                    elif name=='static-validation.json':
                        raw=json.loads(data); data=json.dumps({k:raw.get(k) for k in ('status','sources','segments','configs')},indent=2).encode()
                    # CSVs can contain absolute paths; keep only local audit evidence, not public-ready content.
                    rec['included']=add(tar,'validation/'+name,data)
                except (ValueError,TypeError,AttributeError) as e: rec.update(included=False,reason='unexpected report format')
            else: rec.update(included=False,reason=why)
            meta['reports'].append(rec)
        blob=json.dumps(meta,ensure_ascii=False,indent=2).encode(); info=tarfile.TarInfo('audit-manifest.json'); info.size=len(blob); info.mode=0o600; tar.addfile(info,io.BytesIO(blob))
    included=sum(bool(r.get('included')) for r in meta['files'])
    print(f'HEAD: {meta["head"]}  branch: {meta["branch"]}')
    print(f'Source files included: {included}/{len(meta["files"])}; withheld: {len(meta["files"])-included}')
    for r in meta['files']:
        if not r.get('included'): print(f'  WITHHELD {r["path"]}: {r.get("reason")}')
    print(f'Archive: {out} ({out.stat().st_size/1024**2:.2f} MiB)')
    print('Review archive before uploading. No repository files or Git refs changed.')

if __name__=='__main__': main()
