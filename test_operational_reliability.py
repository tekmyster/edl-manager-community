import pathlib,tempfile,sqlite3,datetime as dt,json,unittest,os,time
import backup,operational_health as h
from contextlib import contextmanager
_fixture_connect=sqlite3.connect
@contextmanager
def database(*args,**kwargs):
 d=_fixture_connect(*args,**kwargs)
 try:
  with d:yield d
 finally:d.close()
class Reliability(unittest.TestCase):
 def test_success_atomic_backup_preserves_rows(self):
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'native.db'
   with database(p) as d:d.execute('create table marker(value)');d.execute("insert into marker values('preserve')")
   x=backup.perform({'database':str(p)},at=dt.datetime(2026,12,12,tzinfo=dt.timezone.utc));self.assertEqual(x['status'],'complete')
   out=pathlib.Path(t)/'backups/manager-20261212.sqlite3'
   with database(out) as d:self.assertEqual(d.execute('select value from marker').fetchone()[0],'preserve');self.assertEqual(d.execute('pragma quick_check').fetchone()[0],'ok')
   before=out.stat().st_mtime_ns;self.assertEqual(backup.perform({'database':str(p)},at=dt.datetime(2026,12,12,tzinfo=dt.timezone.utc))['status'],'already_complete');self.assertEqual(out.stat().st_mtime_ns,before)
 def test_retention_keeps_five_good_versions_and_unrecognized_evidence(self):
  with tempfile.TemporaryDirectory() as t:
   root=pathlib.Path(t)
   for n in range(1,9):
    with database(root/f'manager-202612{n:02}.sqlite3') as d:d.execute('create table marker(x)')
   (root/'manager-20261209.sqlite3').touch();(root/'foreign.sqlite3').write_text('preserve')
   os.symlink(root/'manager-20261208.sqlite3',root/'manager-20261210.sqlite3')
   x=backup.prune(root,dry_run=True);self.assertEqual(len(x['removed']),3);self.assertTrue((root/'manager-20261201.sqlite3').exists())
   x=backup.prune(root);self.assertEqual(x['removed'],['manager-20261203.sqlite3','manager-20261202.sqlite3','manager-20261201.sqlite3']);self.assertTrue((root/'foreign.sqlite3').exists());self.assertTrue((root/'manager-20261209.sqlite3').exists());self.assertTrue((root/'manager-20261210.sqlite3').is_symlink())
 def test_failed_copy_does_not_remove_old_backups_or_publish_partial(self):
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'bad.db';p.write_bytes(b'bad source')
   with self.assertRaises(sqlite3.DatabaseError):backup.perform({'database':str(p)})
   self.assertFalse(any((pathlib.Path(t)/'backups').glob('manager-*.sqlite3')));self.assertFalse(any((pathlib.Path(t)/'backups').glob('*.partial')))
 def test_deadline_aborts_and_preserves_existing_backup(self):
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'native.db'
   with database(p) as d:d.execute('create table marker(value)')
   with self.assertRaises(TimeoutError):backup.perform({'database':str(p)},deadline_seconds=-1)
   self.assertFalse(any((pathlib.Path(t)/'backups').glob('manager-*.sqlite3')))
 def good(self):
  at=1800000000;iso=dt.datetime.fromtimestamp(at-10,dt.timezone.utc).isoformat();return at,{'db_ok':True,'application_active':True,'disk_free_bytes':20*1024**3,'disk_total_bytes':100*1024**3,'generation_created':iso,'publication_verified':True,'ingest':{'status':'partial','completed':iso},'worker':{'status':'ok','completed':iso},'latest_native_seen':iso,'latest_source_alert':iso,'source_probe_ok':True,'backup_mtime':at-86400,'backup_service_failed':False}
 def test_partial_coverage_is_not_falsely_failed(self):
  at,d=self.good();self.assertEqual(h.evaluate(d,at)['overall_ok'],1)
 def test_live_worker_and_fresh_output_do_not_hide_stale_source(self):
  at,d=self.good();d['latest_native_seen']='2020-01-01T00:00:00+00:00';d['latest_source_alert']='2020-01-01T00:00:00+00:00';v=h.evaluate(d,at);self.assertEqual(v['source_data_ok'],0);self.assertEqual(v['publication_ok'],1);self.assertIn('source_data',v['failures'])
 def test_backup_failure_is_visible_despite_yesterdays_good_copy(self):
  at,d=self.good();d['backup_service_failed']=True;self.assertEqual(h.evaluate(d,at)['backup_ok'],0)
 def test_invalid_and_future_time_never_reports_fresh(self):
  self.assertEqual(h.age('bad',1800000000),h.MISSING);self.assertEqual(h.age('2099-01-01T00:00:00+00:00',1800000000),h.MISSING)
 def test_blocked_database_and_malformed_publication_report_failure(self):
  at,d=self.good();d['db_ok']=False;d['publication_verified']=False;v=h.evaluate(d,at);self.assertEqual(v['db_ok'],0);self.assertEqual(v['publication_ok'],0)
 def test_stalled_running_state_is_not_healthy(self):
  at,d=self.good();d['ingest']={'status':'running','started':'2020-01-01T00:00:00+00:00'};self.assertEqual(h.evaluate(d,at)['ingest_ok'],0)
 def test_online_backup_completes_while_wal_writes_continue(self):
  import threading,unittest.mock
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'native.db';original=sqlite3.connect
   with database(p) as d:d.execute('pragma journal_mode=wal');d.execute('create table marker(value)');d.execute('insert into marker values(0)');d.execute('create table payload(value)');d.execute('insert into payload values(zeroblob(1048576))')
   stop=threading.Event();writes=[]
   def writer():
    with database(p,timeout=.1) as d:
     while not stop.is_set():
      d.execute('update marker set value=value+1');d.commit();writes.append(1);time.sleep(.001)
   class Slow(sqlite3.Connection):
    def backup(self,target,**kwargs):
     progress=kwargs['progress'];kwargs['pages']=1
     def step(*args):time.sleep(.001);progress(*args)
     kwargs['progress']=step;return super().backup(target,**kwargs)
   def connection(*args,**kwargs):kwargs['factory']=Slow;return original(*args,**kwargs)
   thread=threading.Thread(target=writer);thread.start()
   try:
    with unittest.mock.patch.object(backup.sqlite3,'connect',side_effect=connection):result=backup.perform({'database':str(p)},deadline_seconds=3)
   finally:stop.set();thread.join(3)
   self.assertEqual(result['status'],'complete');self.assertGreater(len(writes),5)
   dest=next((pathlib.Path(t)/'backups').glob('manager-*.sqlite3'))
   with database(dest) as d:captured=d.execute('select value from marker').fetchone()[0]
   with database(p) as d:current=d.execute('select value from marker').fetchone()[0]
   self.assertLess(captured,current)
 def test_low_disk_space_refuses_copy_without_touching_previous_data(self):
  import unittest.mock,types
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'native.db'
   with database(p) as d:d.execute('create table marker(value)')
   with unittest.mock.patch.object(backup.shutil,'disk_usage',return_value=types.SimpleNamespace(free=0)):
    with self.assertRaises(OSError):backup.perform({'database':str(p)})
   self.assertFalse(any((pathlib.Path(t)/'backups').glob('*.partial')));self.assertFalse(any((pathlib.Path(t)/'backups').glob('manager-*.sqlite3')))
 def test_dead_application_is_reported_even_if_background_publication_is_fresh(self):
  at,d=self.good();d['application_active']=False;v=h.evaluate(d,at);self.assertEqual(v['application_ok'],0);self.assertEqual(v['publication_ok'],1);self.assertEqual(v['overall_ok'],0)
 def test_quiet_qualifying_activity_does_not_hide_fresh_normalized_logs(self):
  at,d=self.good();d['latest_native_seen']='2020-01-01T00:00:00+00:00';v=h.evaluate(d,at);self.assertEqual(v['source_data_ok'],1);self.assertEqual(v['overall_ok'],1)
 def flow(self,value):
  import unittest.mock,types,json
  response=unittest.mock.MagicMock();response.__enter__.return_value=response;response.raw.read.return_value=value if isinstance(value,bytes) else json.dumps(value).encode()
  session=unittest.mock.MagicMock();session.__enter__.return_value=session;session.post.return_value=response
  cfg={'index_url':'https://example.invalid','index_user':'fixture','index_password':'fixture','index_ca':None}
  with unittest.mock.patch('requests.Session',return_value=session):result=h.latest_source_alert(cfg,1800000000)
  self.assertEqual(session.post.call_args.kwargs['json']['size'],1);self.assertEqual(session.post.call_args.kwargs['json']['_source'],['timestamp']);return result
 def test_timestamp_only_normalized_log_probe(self):
  value={'_shards':{'total':1,'failed':0},'timed_out':False,'hits':{'hits':[{'_source':{'timestamp':'2026-12-12T23:00:00Z'}}]}};self.assertEqual(self.flow(value),'2026-12-12T23:00:00Z')
 def test_incomplete_search_is_not_healthy(self):
  with self.assertRaises(ValueError):self.flow({'_shards':{'total':1,'failed':1},'hits':{'hits':[]}})
 def test_health_response_size_bound(self):
  with self.assertRaises(ValueError):self.flow(b'x'*65537)
 def test_wal_source_kept_unchanged_and_policy_backup_is_self_contained(self):
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'native.db'
   with database(p) as d:
    d.execute('pragma journal_mode=wal')
    for name in ('users','rules','block_retention'):d.execute('create table '+name+'(id text primary key,value text)');d.execute('insert into '+name+' values(?,?)',('fixture','preserve'))
   result=backup.perform({'database':str(p)});self.assertEqual(set(result['validation']['critical_tables_checked']),{'users','rules','block_retention'});self.assertFalse(result['validation']['full_database_scan'])
   target=next((pathlib.Path(t)/'backups').glob('manager-*.sqlite3'))
   with database(target) as d:self.assertEqual(d.execute('pragma journal_mode').fetchone()[0],'delete');self.assertEqual(d.execute('pragma quick_check').fetchone()[0],'ok')
   with database(p) as d:self.assertEqual(d.execute('pragma journal_mode').fetchone()[0],'wal')
if __name__=='__main__':unittest.main(verbosity=2)
