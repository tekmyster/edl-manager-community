import unittest,pathlib,tempfile,json,datetime as dt,hashlib,types,os,unittest.mock
import transport_health as t
class TransportHealth(unittest.TestCase):
 def fresh(self):
  at=1800000000;iso=dt.datetime.fromtimestamp(at-10,dt.timezone.utc).isoformat();return at,{'checked':iso,'source_created':iso,'fingerprint':'a'*64,'mode':'production'}
 def test_current_successful_unchanged_receipt_is_healthy(self):
  at,s=self.fresh();s['changed']=False;self.assertEqual(t.evaluate(s,at)['transport_ok'],1)
 def test_stalled_publisher_does_not_appear_healthy(self):
  at,s=self.fresh();s['checked']='2020-01-01T00:00:00Z';self.assertEqual(t.evaluate(s,at)['transport_ok'],0)
 def test_fresh_poll_does_not_hide_old_source_generation(self):
  at,s=self.fresh();s['source_created']='2020-01-01T00:00:00Z';self.assertEqual(t.evaluate(s,at)['transport_ok'],0)
 def test_missing_state_fails_closed_as_health_only(self):self.assertEqual(t.evaluate({},1800000000)['transport_ok'],0)
 def check_origin(self,corrupt):
  base=pathlib.Path(__file__).parent;script=base/'deploy/preview_retention.py'
  if not script.exists():script=base/'preview_retention.py'
  m=types.ModuleType('preview_fixture');exec(compile(script.read_text(),'preview_fixture','exec'),m.__dict__)
  with tempfile.TemporaryDirectory() as temp:
   root=pathlib.Path(temp)/'origin';runtime=pathlib.Path(temp)/'runtime';root.mkdir();runtime.mkdir();generation=root/('generation-'+'a'*32);generation.mkdir();content=b'8.8.8.8\n';(generation/'combined-block.txt').write_bytes(content)
   (generation/'manifest.json').write_text(json.dumps({'created':'2020-01-01T00:00:00Z','sha256':{'combined-block':hashlib.sha256(content).hexdigest()}}));(root/'current').symlink_to(generation.name)
   if corrupt:(generation/'combined-block.txt').write_bytes(b'changed without matching manifest')
   with unittest.mock.patch.dict(os.environ,{'EDL_RETENTION_ROOT':str(root),'EDL_RETENTION_RUNTIME':str(runtime)}),unittest.mock.patch('builtins.print'):m.main()
   result=json.loads((runtime/'status.json').read_text());self.assertEqual(result['ok'],1);self.assertEqual(result['publication_ok'],int(not corrupt));self.assertTrue((root/'current').resolve().is_dir())
 def test_stable_old_origin_generation_does_not_false_alarm(self):self.check_origin(False)
 def test_origin_checksum_mismatch_remains_visible(self):self.check_origin(True)
if __name__=='__main__':unittest.main()
