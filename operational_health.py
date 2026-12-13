"""Bounded local EDL health. No scoring, external requests or database writes."""
import contextlib,datetime as dt,hashlib,json,os,pathlib,shutil,sqlite3,subprocess,time
MISSING=2147483647

def age(value,at):
 try:
  t=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
  if t.tzinfo is None or t.timestamp()>at+300:return MISSING
  return max(0,int(at-t.timestamp()))
 except (ValueError,TypeError,AttributeError):return MISSING

def evaluate(data,at):
 r={'checked_at_unix':int(at),'db_ok':int(data.get('db_ok',False)),'application_ok':int(data.get('application_active',False)),'publication_ok':0,'ingest_ok':0,'worker_ok':0,'source_data_ok':0,'backup_ok':0,'disk_ok':int(data.get('disk_free_bytes',0)>max(5*1024**3,data.get('disk_total_bytes',0)*.05))}
 r['publication_age_seconds']=age(data.get('generation_created'),at);r['publication_ok']=int(data.get('publication_verified',False) and r['publication_age_seconds']<=900)
 for label,limit in [('ingest',600),('worker',1200)]:
  state=data.get(label,{}) or {};r[label+'_age_seconds']=age(state.get('completed'),at)
  # An in-flight status is normal only while its start remains bounded.
  running=state.get('status')=='running' and age(state.get('started'),at)<=limit
  r[label+'_ok']=int(running or (state.get('status') in ('ok','partial','publication_pending') and r[label+'_age_seconds']<=limit))
 r['native_event_age_seconds']=age(data.get('latest_native_seen'),at);r['source_data_ok']=int(r['db_ok'] and r['native_event_age_seconds']<=900)
 r['backup_age_seconds']=max(0,int(at-data['backup_mtime'])) if data.get('backup_mtime') else MISSING
 r['backup_ok']=int(r['backup_age_seconds']<=48*3600 and not data.get('backup_service_failed',False))
 r['overall_ok']=int(all(r[k] for k in ['db_ok','application_ok','publication_ok','ingest_ok','worker_ok','source_data_ok','backup_ok','disk_ok']))
 r['source_freshness_scope']='Latest non-Palo native evidence in a bounded 512-row time-index sample; source silence is degraded visibility, never proof of benign traffic or complete per-source coverage.'
 r['failures']=[k.removesuffix('_ok') for k in ['db_ok','application_ok','publication_ok','ingest_ok','worker_ok','source_data_ok','backup_ok','disk_ok'] if not r[k]]
 return r

def collect(cfg,at=None):
 at=time.time() if at is None else at;dbpath=pathlib.Path(cfg['database']);out=pathlib.Path(cfg['output']);d={'db_ok':False};start=time.monotonic()
 disk=shutil.disk_usage(dbpath.parent);d.update(disk_free_bytes=disk.free,disk_total_bytes=disk.total)
 try:
  with contextlib.closing(sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro',uri=True,timeout=.5)) as db:
   db.execute('PRAGMA query_only=ON');db.set_progress_handler(lambda:int(time.monotonic()-start>2),1000)
   for key,label in [('ingest_status','ingest'),('worker_status','worker')]:
    row=db.execute('SELECT value FROM state WHERE key=?',(key,)).fetchone();d[label]=json.loads(row[0]) if row else {}
   # Bound rows and force the existing time index; never scan the evidence table.
   rows=db.execute('SELECT seen,source FROM evidence INDEXED BY evidence_time ORDER BY seen DESC LIMIT 512').fetchall()
   d['latest_native_seen']=max((seen for seen,source in rows if source!='palo'),default=None);d['db_ok']=True
 except (OSError,ValueError,sqlite3.Error) as exc:d['database_error']={'type':type(exc).__name__,'sqlite_code':getattr(exc,'sqlite_errorcode',None)}
 try:
  current=(out/'current').resolve(strict=True)
  if not current.is_relative_to(out.resolve()):raise ValueError('Generation outside output')
  manifest=json.loads((current/'manifest.json').read_text());content=(current/'combined-block.txt').read_bytes()
  d.update(generation_created=manifest['created'],publication_verified=hashlib.sha256(content).hexdigest()==manifest['sha256']['combined-block'])
 except (OSError,ValueError,KeyError):pass
 try:
  versions=[p for p in (dbpath.parent/'backups').glob('manager-????????.sqlite3') if p.is_file() and not p.is_symlink() and p.stat().st_size>=512]
  d['backup_mtime']=max((p.stat().st_mtime for p in versions),default=None)
 except OSError:pass
 try:d['backup_service_failed']=subprocess.run(['systemctl','is-failed','edl-manager-backup.service'],capture_output=True,text=True,timeout=3).stdout.strip()=='failed'
 except (OSError,subprocess.SubprocessError):d['backup_service_failed']=True
 try:d['application_active']=subprocess.run(['systemctl','is-active','edl-manager.service'],capture_output=True,text=True,timeout=3).stdout.strip()=='active'
 except (OSError,subprocess.SubprocessError):d['application_active']=False
 result=evaluate(d,at)
 if 'database_error' in d:result['database_error']=d['database_error']
 return result

def main():
 cfg=json.loads(pathlib.Path(os.environ['EDL_CONFIG']).read_text());r=collect(cfg);root=pathlib.Path('/run/edl-manager-health');tmp=root/'status.new';tmp.write_text(json.dumps(r));os.chmod(tmp,0o644);os.replace(tmp,root/'status.json');print(json.dumps(r))
if __name__=='__main__':main()
