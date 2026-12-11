"""Offline regression tests. No live HA, network requests or real bans."""
import ast, gzip, importlib, ipaddress, json, pathlib, sys, tempfile, types, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
SRC=ROOT/'custom_components'/'ha_guardian'
pkg=types.ModuleType('ha_guardian'); pkg.__path__=[str(SRC)]; sys.modules['ha_guardian']=pkg
from ha_guardian.compatibility import supported_core
from ha_guardian.intelligence import parse_feed, Index
from ha_guardian.policy import decide
from ha_guardian.preauth import CountryIndex, PreAuth, DEFAULT_POLICY
from ha_guardian.runtime import RuntimeGuard
from types import SimpleNamespace as NS
from copy import deepcopy
class Tests(unittest.TestCase):
 def test_syntax(self):
  for f in SRC.rglob('*.py'): ast.parse(f.read_text(),filename=str(f))
  for f in SRC.rglob('*.json'): json.loads(f.read_text())
 def test_versions(self):
  for v in ['2026.11.3','2026.12.0','2026.12.2','2026.12.9']: self.assertTrue(supported_core(v))
  for v in ['2027.1.0','2026.12.2b1','2026.11.2',None]: self.assertFalse(supported_core(v))
 def test_capacity(self):
  base=int(ipaddress.ip_address('198.18.0.0')); raw='\n'.join(str(ipaddress.ip_address(base+i)) for i in range(30000))
  self.assertEqual(len(parse_feed('blocklist_de',raw)),30000)
  with self.assertRaisesRegex(ValueError,'network limit exceeded'): parse_feed('feodo',raw)
  for invalid in ['','garbage','8.8.8.0/24']:
   with self.assertRaises(ValueError): parse_feed('blocklist_de',invalid)
 def test_index(self):
  idx=Index(parse_feed('blocklist_de','8.8.8.8\n1.1.1.1')); self.assertTrue(idx.contains('8.8.8.8'));self.assertFalse(idx.contains('9.9.9.9'))
 def test_native_compat_and_preauth(self):
  # The fake middleware models the dictionary membership contract, not actual aiohttp/HA.
  class Manager:
   def __init__(self): self.ip_bans_lookup={}
  class App(dict): pass
  class Ban:
   def __init__(self,ip): self.ip=ip
  def middleware(manager,ip): return bool(manager.ip_bans_lookup) and ip in manager.ip_bans_lookup
  manager=Manager(); app=App(m=manager,c={},t=5);app.middlewares=[middleware];app.frozen=True
  r=RuntimeGuard(); self.assertTrue(r.attach(app,'2026.12.2','m','c','t',Ban,Manager,middleware));r.arm()
  s=deepcopy(DEFAULT_POLICY);s.update(preauth_enabled=True,proactive_manual=True,restore_bans=True,geo_mode='allow',countries=['US'],capacity=100,confidence=95,reports=10,age_days=30)
  g=NS(runtime=r,auto=NS(mode='active',production=NS(settings=s,desired={}),rep_seconds=300,feed_seconds=300),ips=NS(rules={'allow':{},'deny':{}}),threat=NS(cache={},key='',matching=lambda ip,include_optional=True:[]))
  p=PreAuth(g);self.assertTrue(p.prepare(middleware));self.assertTrue(p.attach())
  p.geo=NS(country=lambda ip:'US' if str(ip)=='8.8.8.8' else 'AU');s['geo_unknown']=False
  ip=ipaddress.ip_address('1.1.1.1');self.assertTrue(middleware(manager,ip));self.assertFalse(ip in manager.ip_bans_lookup); self.assertFalse(middleware(manager,ipaddress.ip_address('10.0.0.1')));self.assertFalse(middleware(manager,ipaddress.ip_address('8.8.8.8')))
  g.ips.rules['allow']['1.1.1.1/32']={'expires':0};self.assertFalse(middleware(manager,ip));g.ips.rules['allow'].clear()
  s['geo_mode']='off';g.ips.rules['deny']['8.8.8.0/24']={'expires':0};self.assertTrue(middleware(manager,ipaddress.ip_address('8.8.8.8')))
  s['provider_modes']['blocklist_de']='listed';g.threat.matching=lambda ip,include_optional=True:['blocklist_de'];self.assertTrue(middleware(manager,ip));g.auto.mode='disabled';self.assertFalse(middleware(manager,ip));p.detach();self.assertIs(type(manager.ip_bans_lookup),dict)
 def test_geo_csv(self):
  with tempfile.TemporaryDirectory() as tmp:
   f=pathlib.Path(tmp)/'geo.gz'
   with gzip.open(f,'wt') as out: out.write('1.1.1.0,1.1.1.255,AU\n8.8.8.0,8.8.8.255,US\n2001:4860::,2001:4860::ffff,US\n')
   db=CountryIndex.load(f); self.assertEqual(db.country(ipaddress.ip_address('1.1.1.1')),'AU');self.assertEqual(db.country(ipaddress.ip_address('2001:4860::1')),'US');self.assertIsNone(db.country(ipaddress.ip_address('9.9.9.9')))
 def test_test_actions_removed(self):
  s=(SRC/'__init__.py').read_text(); y=(SRC/'services.yaml').read_text()
  for name in ['simulate_ip','simulation_set','runtime_ban','preauth_test','preauth_probe','enforcement_set']:
   self.assertNotIn("'"+name+"'",s);self.assertNotIn('\n'+name+':',y)
  self.assertNotIn('device_trust',s)
if __name__=='__main__': unittest.main(verbosity=2)
