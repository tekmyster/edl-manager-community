"""Atomic online SQLite backup; preserve five successful daily versions."""
import contextlib,datetime as dt,errno,fcntl,shutil,json,os,pathlib,re,sqlite3,time,uuid,stat
NAME=re.compile(r"manager-[0-9]{8}\.sqlite3")
def valid(path):
 try:
  s=path.lstat()
  if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size<512:return False
  with path.open('rb') as f:header=f.read(100)
  if header[:16]!=b'SQLite format 3\x00':return False
  page=int.from_bytes(header[16:18],'big');page=65536 if page==1 else page
  return page>=512 and s.st_size%page==0
 except OSError:return False

def prune(root,keep=5,dry_run=False):
 root=pathlib.Path(root)
 if root.is_symlink() or not root.is_dir():raise ValueError('Backup root must be a real directory')
 rows=sorted((p for p in root.iterdir() if NAME.fullmatch(p.name) and valid(p)),key=lambda p:p.name,reverse=True)
 if len(rows)<=keep:return {'kept':[p.name for p in rows],'removed':[],'bytes_removed':0}
 # Parse the schema of every retained backup before expiring any earlier one.
 for p in rows[:keep]:
  with contextlib.closing(sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as d:
   d.execute('PRAGMA query_only=ON');d.execute('SELECT name FROM sqlite_master LIMIT 1').fetchall()
 removed=[];freed=0
 for p in rows[keep:]:
  before=p.lstat()
  after=p.lstat()
  if not valid(p) or (after.st_ino,after.st_size,after.st_mtime_ns,after.st_mode,after.st_nlink)!=(before.st_ino,before.st_size,before.st_mtime_ns,before.st_mode,before.st_nlink):raise RuntimeError('Backup changed during retention')
  if not dry_run:p.unlink()
  removed.append(p.name);freed+=before.st_size
 return {'kept':[p.name for p in rows[:keep]],'removed':removed,'bytes_removed':freed,'dry_run':dry_run}

def perform(cfg,*,at=None,deadline_seconds=1800,keep=5):
 source_path=pathlib.Path(cfg['database']);root=source_path.parent/'backups';root.mkdir(mode=0o700,exist_ok=True)
 if root.is_symlink():raise ValueError('Backup root cannot be a symlink')
 with (root/'backup.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  day=(at or dt.datetime.now(dt.timezone.utc)).strftime('%Y%m%d');dest=root/('manager-'+day+'.sqlite3');temp=root/('.manager-'+day+'-'+uuid.uuid4().hex+'.partial');started=time.monotonic()
  try:
   # An already complete daily version is immutable; no duplicate copy on retries.
   if dest.exists() and valid(dest):return {'status':'already_complete','retention':prune(root,keep)}
   size=source_path.stat().st_size;required=size+max(512*1024**2,size//20)
   if shutil.disk_usage(root).free<required:raise OSError(errno.ENOSPC,'Insufficient spare space for a safe temporary backup')
   with contextlib.closing(sqlite3.connect(source_path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as source,contextlib.closing(sqlite3.connect(temp)) as target:
    def progress(status,left,total):
     if time.monotonic()-started>deadline_seconds:raise TimeoutError('Backup deadline exceeded')
    # Pin one read snapshot so concurrent ingest cannot restart the copy.
    source.execute('BEGIN');expected_schema=source.execute('SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name').fetchall()
    source.backup(target,pages=256,progress=progress,sleep=.05)
    # Release the live WAL read snapshot immediately after copying, before validating the copy.
    source.close()
    target.set_progress_handler(lambda:int(time.monotonic()-started>deadline_seconds),10000)
    if target.execute('SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name').fetchall()!=expected_schema:raise ValueError('Backup schema mismatch')
    checked=[];tables={row[1] for row in expected_schema if row[0]=='table'}
    for table in ('users','rules','block_retention'):
     if table in tables:
      if target.execute("PRAGMA integrity_check('"+table+"')").fetchone()[0]!='ok':raise ValueError('Backup policy-table validation failed')
      checked.append(table)
    if target.execute('PRAGMA page_count').fetchone()[0]*target.execute('PRAGMA page_size').fetchone()[0]!=temp.stat().st_size:raise ValueError('Incomplete backup page extent')
    if target.execute('PRAGMA journal_mode=DELETE').fetchone()[0]!='delete':raise ValueError('Backup must be self-contained')
   if not valid(temp):raise ValueError('Backup file validation failed')
   temp.chmod(0o600)
   with temp.open('rb') as f:os.fsync(f.fileno())
   os.replace(temp,dest)
   fd=os.open(root,os.O_RDONLY)
   try:os.fsync(fd)
   finally:os.close(fd)
   return {'status':'complete','bytes':dest.stat().st_size,'retention':prune(root,keep),'validation':{'online_sqlite_backup_completed':True,'schema_parity':True,'critical_tables_checked':checked,'full_database_scan':False}}
  finally:
   if temp.exists():temp.unlink()

def main():
 cfg=json.loads(pathlib.Path(os.environ['EDL_CONFIG']).read_text());print(json.dumps(perform(cfg)))
if __name__=='__main__':main()
