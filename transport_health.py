"""Independent deduplication-aware health of the existing validated publisher."""
import datetime as dt,json,os,pathlib,re,time
MISSING=2147483647

def age(v,at):
 try:
  stamp=dt.datetime.fromisoformat(v.replace('Z','+00:00'))
  if stamp.tzinfo is None or stamp.timestamp()>at+300:return MISSING
  return max(0,int(at-stamp.timestamp()))
 except (AttributeError,ValueError,TypeError):return MISSING

def evaluate(status,at):
 checked=age(status.get('checked'),at);source=age(status.get('source_created'),at)
 valid=isinstance(status.get('fingerprint'),str) and re.fullmatch('[0-9a-f]{64}',status['fingerprint']) is not None and status.get('mode')=='production'
 return {'checked_at_unix':int(at),'transport_ok':int(valid and checked<=300 and source<=900),'publisher_check_age_seconds':checked,'source_generation_age_seconds':source,'scope':'Existing validated publisher receipt, including successful unchanged-fingerprint checks. Stable EDL content need not create a new origin generation.'}

def main():
 try:status=json.loads(pathlib.Path(os.environ.get('EDL_PUBLISHER_STATUS','/var/lib/edl-manager-publisher/status.json')).read_text())
 except (OSError,ValueError):status={}
 if not isinstance(status,dict):status={}
 r=evaluate(status,time.time());root=pathlib.Path('/run/edl-transport-health');tmp=root/'status.new';tmp.write_text(json.dumps(r));os.chmod(tmp,0o644);os.replace(tmp,root/'status.json');print(json.dumps(r))
if __name__=='__main__':main()
