"""Release candidate: desired bans independent of native ownership."""
import ipaddress
import time
from copy import deepcopy
from .policy import decide, eligible
from .preauth import DEFAULT_POLICY

DEFAULTS = dict(confidence=95, reports=10, age_days=30, capacity=1000,
                startup_active=False, restore_bans=False, proactive_manual=False,
                proactive_feeds=False, behavioral=False, permanent_escalation=False, **DEFAULT_POLICY)

class Production:
    def __init__(self, auto):
        self.auto=auto; self.g=auto.g
        self.settings=deepcopy(DEFAULTS); self.desired={}; self.incidents={}
    def load(self,data):
        self.settings.update({k:v for k,v in data.get('settings',{}).items() if k in DEFAULTS and k!='provider_modes'})
        self.settings['provider_modes'].update({k:v for k,v in data.get('settings',{}).get('provider_modes',{}).items() if k in DEFAULT_POLICY['provider_modes'] and v in ('monitor','reactive','listed','temporary','permanent')})
        self.desired=data.get('desired',{}); self.incidents=data.get('incidents',{})
        self.g.runtime.capacity=self.settings['capacity']
        self.prune()
    def prune(self):
        now=time.time()
        self.desired={k:v for k,v in self.desired.items() if not v['expires'] or v['expires']>now}
        self.incidents={k:[t for t in v if 0<=now-t<=2592000][-20:] for k,v in self.incidents.items()}
        self.incidents={k:v for k,v in self.incidents.items() if v}
        self.incidents=dict(sorted(self.incidents.items(),key=lambda kv:kv[1][-1])[-2000:])
    def record(self,ip,decision,rep):
        self.prune(); now=time.time()
        if decision=='would_block_reputation':
            events=self.incidents.setdefault(ip,[])
            if not events or now-events[-1]>=3600: events.append(now)
            if (self.settings['permanent_escalation'] or self.settings['ban_policy']=='repeat') and self.settings['restore_bans'] and ip in self.desired and len(events)>=3 and rep:
                strong,_=decide(ip,{},reputation=rep,confidence=100,reports=100,age_days=7)
                if strong=='would_block_reputation':
                    self.desired[ip]={'reason':decision,'expires':0,'created':now,'reputation':rep,'permanent':True}
                    return True
        return False
    def remember(self,ip,reason,expiry,rep=None):
        if len(self.desired)>=self.settings['capacity'] and ip not in self.desired: return
        self.desired[ip]={'reason':reason,'expires':expiry,'created':time.time(),'reputation':rep,'permanent':not bool(expiry)}
    def snapshot(self):
        return deepcopy({'settings':self.settings,'desired':self.desired,'incidents':self.incidents})
    async def reconcile(self):
        r=self.g.runtime; rules=self.g.ips.rules; now=time.time(); self.prune()
        if self.auto.mode!='active' or not r.active or not r.compatible(): return
        wanted={}
        # Explicit manual rules take precedence; never expand CIDR ranges.
        if self.settings['proactive_manual']:
            for key,row in rules['deny'].items():
                n=ipaddress.ip_network(key)
                if n.prefixlen==n.max_prefixlen and (not row['expires'] or row['expires']>now):
                    wanted[str(n.network_address)]={'reason':'proactive_manual','expires':row['expires']}
        if self.settings['restore_bans']:
            for ip,row in self.desired.items(): wanted.setdefault(ip,row)
        if self.settings['proactive_feeds'] and not self.settings['preauth_enabled'] and self.g.threat.enabled:
            for name,ips in self.g.threat.exact.items():
                stamp=self.g.threat.feeds[name]['time']
                if not 0<=now-stamp<259200: continue
                for ip in ips:
                    if len(wanted)>=self.settings['capacity']: break
                    wanted.setdefault(ip,{'reason':'proactive_feed','expires':stamp+259200})
        for ip,reason in list(r.auto_reasons.items()):
            if reason not in ('proactive_manual','proactive_feed','restored'): continue
            row=wanted.get(str(ip)); owned=r.owned.get(ip)
            expected=(row['reason'] if row and row['reason'].startswith('proactive_') else 'restored')
            if not row or not owned or owned[1]!=row['expires'] or expected!=reason or decide(str(ip),rules)[0] in ('protected','allowlisted'):
                await r.remove(str(ip))
        for ip,row in wanted.items():
            if self.auto.mode!='active' or not r.active: break
            reason=row['reason'] if row['reason'].startswith('proactive_') else 'restored'
            if ipaddress.ip_address(ip) in r.lookup: continue
            if len(r.owned)>=r.capacity: break
            result=r.install(ip,rules,reason,row['expires'])
            if result=='applied': self.g.hass.bus.async_fire('ha_guardian_runtime_decision',{'ip':ip,'result':result,'reason':reason})
    def metrics(self):
        inv=self.g.runtime.inventory()
        return {'permanent_bans':sum(not v['expires'] for v in inv.values()),
                'temporary_bans':sum(bool(v['expires']) for v in inv.values()),
                'saved_bans':len(self.desired),'startup_active':self.settings['startup_active'],
                'restore_bans':self.settings['restore_bans']}
