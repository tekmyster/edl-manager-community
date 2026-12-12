import pathlib,tempfile,sqlite3,datetime as dt,json,unittest,os,time
import backup,operational_health as h
class Reliability(unittest.TestCase):
 def test_success_atomic_backup_preserves_rows(self):
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'native.db'
   with sqlite3.connect(p) as d:d.execute('create table marker(value)');d.execute("insert into marker values('preserve')")
   x=backup.perform({'database':str(p)},at=dt.datetime(2026,12,12,tzinfo=dt.timezone.utc));self.assertEqual(x['status'],'complete')
   out=pathlib.Path(t)/'backups/manager-20261212.sqlite3'
   with sqlite3.connect(out) as d:self.assertEqual(d.execute('select value from marker').fetchone()[0],'preserve');self.assertEqual(d.execute('pragma quick_check').fetchone()[0],'ok')
   before=out.stat().st_mtime_ns;self.assertEqual(backup.perform({'database':str(p)},at=dt.datetime(2026,12,12,tzinfo=dt.timezone.utc))['status'],'already_complete');self.assertEqual(out.stat().st_mtime_ns,before)
 def test_retention_keeps_five_good_versions_and_unrecognized_evidence(self):
  with tempfile.TemporaryDirectory() as t:
   root=pathlib.Path(t)
   for n in range(1,9):
    with sqlite3.connect(root/f'manager-202612{n:02}.sqlite3') as d:d.execute('create table marker(x)')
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
   with sqlite3.connect(p) as d:d.execute('create table marker(value)')
   with self.assertRaises(TimeoutError):backup.perform({'database':str(p)},deadline_seconds=-1)
   self.assertFalse(any((pathlib.Path(t)/'backups').glob('manager-*.sqlite3')))
 def good(self):
  at=1800000000;iso=dt.datetime.fromtimestamp(at-10,dt.timezone.utc).isoformat();return at,{'db_ok':True,'disk_free_bytes':20*1024**3,'disk_total_bytes':100*1024**3,'generation_created':iso,'publication_verified':True,'ingest':{'status':'partial','completed':iso},'worker':{'status':'ok','completed':iso},'latest_native_seen':iso,'backup_mtime':at-86400,'backup_service_failed':False}
 def test_partial_coverage_is_not_falsely_failed(self):
  at,d=self.good();self.assertEqual(h.evaluate(d,at)['overall_ok'],1)
 def test_live_worker_and_fresh_output_do_not_hide_stale_source(self):
  at,d=self.good();d['latest_native_seen']='2020-01-01T00:00:00+00:00';v=h.evaluate(d,at);self.assertEqual(v['source_data_ok'],0);self.assertEqual(v['publication_ok'],1);self.assertIn('source_data',v['failures'])
 def test_backup_failure_is_visible_despite_yesterdays_good_copy(self):
  at,d=self.good();d['backup_service_failed']=True;self.assertEqual(h.evaluate(d,at)['backup_ok'],0)
 def test_invalid_and_future_time_never_reports_fresh(self):
  self.assertEqual(h.age('bad',1800000000),h.MISSING);self.assertEqual(h.age('2099-01-01T00:00:00+00:00',1800000000),h.MISSING)
 def test_blocked_database_and_malformed_publication_report_failure(self):
  at,d=self.good();d['db_ok']=False;d['publication_verified']=False;v=h.evaluate(d,at);self.assertEqual(v['db_ok'],0);self.assertEqual(v['source_data_ok'],0);self.assertEqual(v['publication_ok'],0)
 def test_stalled_running_state_is_not_healthy(self):
  at,d=self.good();d['ingest']={'status':'running','started':'2020-01-01T00:00:00+00:00'};self.assertEqual(h.evaluate(d,at)['ingest_ok'],0)
if __name__=='__main__':unittest.main(verbosity=2)
