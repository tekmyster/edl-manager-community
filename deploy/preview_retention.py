#!/usr/bin/python3
"""Bound disposable publication previews, preserving the live generation and evidence."""
import datetime as dt,hashlib,json,os,pathlib,re,time,stat
NAME=re.compile(r'generation-[0-9a-f]{32}')
SAFE_JSON={'manifest.json','dashboard.json','display.json','report.json','snapshot.json'}

def cleanup(root,*,now=None,max_bytes=10_000_000_000,target_bytes=8_000_000_000,keep_latest=48,max_age_days=7,min_age_seconds=600,max_remove=25000,dry_run=False):
 root=pathlib.Path(root);now=time.time() if now is None else now
 if root.is_symlink() or root.resolve()!=root or not root.is_dir():raise ValueError('Preview root must be an existing real absolute directory')
 protected={p.resolve() for p in root.iterdir() if p.is_symlink()};generations=[];skipped=0
 for p in root.iterdir():
  if not NAME.fullmatch(p.name) or p.is_symlink() or not p.is_dir():continue
  entries=list(p.iterdir());safe=True;size=0;newest=p.stat().st_mtime
  for f in entries:
   s=f.lstat();size+=getattr(s,'st_blocks',(s.st_size+511)//512)*512;newest=max(newest,s.st_mtime)
   if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or not (f.name.endswith('.txt') or f.name in SAFE_JSON):safe=False
  generations.append({'path':p,'size':size,'mtime':newest,'safe':safe})
 generations.sort(key=lambda r:(r['mtime'],r['path'].name));protected.update(r['path'] for r in generations[-keep_latest:])
 total=sum(r['size'] for r in generations);initial=total;pressure=total>max_bytes;removed=0;freed=0
 for g in generations:
  p=g['path']
  if removed>=max_remove:break
  if p in protected or p==(root/'current').resolve() or g['mtime']>now-min_age_seconds:continue
  if not g['safe']:skipped+=1;continue
  expired=g['mtime']<now-max_age_days*86400
  if not expired and not (pressure and total>target_bytes):continue
  # Only direct regular files in one recognized derived generation may be removed.
  entries=list(p.iterdir());snapshots=[(f,f.lstat()) for f in entries]
  if any(not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or not(f.name.endswith('.txt') or f.name in SAFE_JSON) or s.st_mtime>now-min_age_seconds for f,s in snapshots):skipped+=1;continue
  if p==(root/'current').resolve():continue
  if not dry_run:
   for f,s in snapshots:
    if f.lstat().st_ino!=s.st_ino:raise RuntimeError('Preview file changed during cleanup')
   for f,s in snapshots:f.unlink()
   p.rmdir()
  removed+=1;freed+=g['size'];total-=g['size']
 return {'checked_at_unix':int(now),'ok':1,'dry_run':dry_run,'before_bytes':initial,'after_estimated_bytes':total,'removed_generations':removed,'allocated_bytes_removed':freed,'skipped_generations':skipped,'budget_bytes':max_bytes,'target_bytes':target_bytes,'maximum_age_days':max_age_days,'protected_latest_generations':keep_latest,'current_exists':(root/'current').resolve().is_dir(),'bounded_pass_limit':max_remove,'more_work':int(total>max_bytes),'source_evidence_deleted':False}

def main():
 import fcntl
 runtime=pathlib.Path(os.environ.get('EDL_RETENTION_RUNTIME','/run/tekmyster-edl-preview-retention'))
 with (runtime/'cleanup.lock').open('w') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  try:
   root=pathlib.Path(os.environ.get('EDL_RETENTION_ROOT','/var/lib/edl-manager/previews'))
   r=cleanup(root,keep_latest=5,max_age_days=0,max_bytes=536870912,target_bytes=268435456)
   r.update(publication_ok=0,publication_age_seconds=2147483647)
   try:
    generation=(root/'current').resolve(strict=True)
    if not generation.is_relative_to(root.resolve()):raise ValueError('Generation outside output')
    manifest=json.loads((generation/'manifest.json').read_text());created=dt.datetime.fromisoformat(manifest['created'].replace('Z','+00:00'))
    if created.tzinfo is None:raise ValueError('Generation timezone required')
    age=time.time()-created.timestamp();digest=hashlib.sha256((generation/'combined-block.txt').read_bytes()).hexdigest()
    r.update(publication_age_seconds=max(0,int(age)),publication_ok=int(age>=-300 and digest==manifest['sha256']['combined-block']))
   except (OSError,ValueError,KeyError,TypeError):pass
  except Exception as e:r={'checked_at_unix':int(time.time()),'ok':0,'error_type':type(e).__name__}
  p=runtime/'status.json';tmp=p.with_suffix('.tmp');tmp.write_text(json.dumps(r));tmp.chmod(0o644);os.replace(tmp,p);print(json.dumps(r))
  if not r['ok']:raise SystemExit(1)
if __name__=='__main__':main()
