"""Experimental Core 2026.11.3 middleware-scoped policy lookup.
Ordinary dictionary operations retain exact-key semantics for native ownership.
"""
import sys
import time
import ipaddress
import gzip
import re
from collections import deque
from .policy import decide, eligible
from .intelligence import BASE_FEEDS, FEEDS

MODES=('monitor','reactive','listed','temporary','permanent')
BAN_MODES=('temporary','high','repeat','all')
DEFAULT_POLICY={'preauth_enabled':False,'ban_policy':'temporary','geo_mode':'off','countries':[],'geo_unknown':False,'provider_modes':{k:('reactive' if k in BASE_FEEDS else 'monitor') for k in FEEDS},'rc3_reviewed':False,'permanent_confidence':100,'permanent_reports':100,'permanent_age_days':7}

class CountryIndex:
    """Packed, sorted records; no individual address expansion."""
    def __init__(self): self.data={4:bytearray(),6:bytearray()}; self.count=0
    @classmethod
    def load(cls,path,minimum_ranges=1):
        out=cls(); last={4:-1,6:-1}; total=0
        with gzip.open(path,'rb') as f:
            while True:
                line=f.readline(512)
                if not line: break
                total+=len(line)
                if total>128*1024*1024 or len(line)>=512 or out.count>=3000000: raise ValueError('Geo database exceeds limits')
                a,b,c=line.decode('ascii').strip().split(','); a=ipaddress.ip_address(a); b=ipaddress.ip_address(b)
                if c in ('','--','-'): c='ZZ'
                if a.version!=b.version or int(a)>int(b) or int(a)<=last[a.version] or not re.fullmatch('[A-Z]{2}|ZZ',c): raise ValueError('Invalid or unsorted country range')
                last[a.version]=int(b); out.data[a.version].extend(a.packed+b.packed+c.encode('ascii')); out.count+=1
        if not out.data[4] or not out.data[6] or out.count<minimum_ranges: raise ValueError('Both address families and sufficient ranges required')
        return out
    def country(self,ip):
        buf=self.data[ip.version]; n=len(ip.packed); size=2*n+2; lo=0; hi=len(buf)//size; key=ip.packed
        while lo<hi:
            mid=(lo+hi)//2; at=mid*size
            if buf[at:at+n]<=key: lo=mid+1
            else: hi=mid
        if not lo: return None
        at=(lo-1)*size
        if key>buf[at+n:at+2*n]: return None
        c=buf[at+2*n:at+size].decode('ascii'); return None if c=='ZZ' else c

class PolicyLookup(dict):
    def __init__(self,original,code,policy):
        super().__init__(original); self.code=code; self.policy=policy
    def __bool__(self):
        if len(self)>0: return True
        try: return sys._getframe(1).f_code is self.code and self.policy.enabled()
        except Exception:
            self.policy.fault=True; return False
    def __contains__(self,key):
        if dict.__contains__(self,key): return True
        if sys._getframe(1).f_code is not self.code: return False
        try: return self.policy.check(key)
        except Exception:
            self.policy.fault=True
            return False

class PreAuth:
    def __init__(self,g):
        self.g=g; self.middleware=None; self.geo=None; self.geo_status='Not loaded'; self.fault=False; self.attached=False; self.audit=deque(maxlen=200); self.counts={}; self.dirty=False; self.pending={}; self.last={}
    @property
    def settings(self): return self.g.auto.production.settings
    def enabled(self):
        return self.attached and not self.fault and self.settings['preauth_enabled'] and self.g.auto.mode == 'active' and self.g.runtime.compatible()
    def prepare(self,middleware):
        code=getattr(middleware,'__code__',None)
        if self.g.runtime.compatible() and code is not None and 'ip_bans_lookup' in code.co_names:
            self.middleware=middleware
            return True
        return False
    def attach(self,middleware=None):
        r=self.g.runtime
        if self.attached: return r.compatible() and not self.fault
        if middleware is not None and not self.prepare(middleware): return False
        if not self.middleware or self.fault or not r.compatible() or type(r.lookup) is not dict: return False
        code=self.middleware.__code__
        lookup=PolicyLookup(r.lookup,code,self); r.manager.ip_bans_lookup=lookup; r.lookup=lookup; self.attached=True; return True
    def detach(self):
        r=self.g.runtime
        if self.attached and r.manager.ip_bans_lookup is r.lookup:
            plain=dict(r.lookup); r.manager.ip_bans_lookup=plain; r.lookup=plain
        self.attached=False
    def evaluate(self,ip):
        s=self.settings; now=time.time(); rules=self.g.ips.rules; t=self.g.threat
        if not isinstance(ip,(ipaddress.IPv4Address,ipaddress.IPv6Address)): return None
        ip=getattr(ip,'ipv4_mapped',None) or ip
        if not eligible(ip): return None
        d,expiry=decide(str(ip),rules,now=now)
        if d=='allowlisted': return None
        if d=='would_block_manual' and s['proactive_manual']: return ('manual','listed',expiry)
        row=self.g.auto.production.desired.get(str(ip))
        if s['restore_bans'] and row and (not row['expires'] or row['expires']>now): return ('saved','listed',row['expires'])
        # Cache is local and bounded; no synchronous provider requests.
        cached=t.cache.get(str(ip),{}); rep=cached.get('data')
        candidates=[]
        if t.key and rep and 0<=now-cached.get('time',0)<86400:
            if decide(str(ip),{},reputation=rep,now=now,confidence=s['confidence'],reports=s['reports'],age_days=s['age_days'])[0]=='would_block_reputation':
                strong=decide(str(ip),{},reputation=rep,now=now,confidence=s['permanent_confidence'],reports=s['permanent_reports'],age_days=s['permanent_age_days'])[0]=='would_block_reputation'
                candidates.append(('abuseipdb','permanent' if s['ban_policy']=='all' or (s['ban_policy']=='high' and strong) else 'temporary',None))
        for name in t.matching(str(ip),include_optional=True):
            mode=s['provider_modes'].get(name,'monitor')
            if mode in ('listed','temporary','permanent'):
                candidates.append((name,'permanent' if s['ban_policy']=='all' else mode,None))
        if candidates:
            return max(candidates,key=lambda x:{'listed':0,'temporary':1,'permanent':2}[x[1]])
        if s['geo_mode']!='off' and self.geo is not None:
            country=self.geo.country(ip); countries=s['countries']; mode=s['geo_mode']
            if (country is None and s['geo_unknown']) or (country is not None and ((mode in ('allow','monitor') and country not in countries) or (mode=='deny' and country in countries))):
                return ('geo:'+str(country or 'unknown'),'monitor' if mode=='monitor' else 'listed',None)
        return None
    def check(self,ip):
        if not self.enabled(): return False
        result=self.evaluate(ip)
        if not result: return False
        ip=getattr(ip,'ipv4_mapped',None) or ip
        reason,mode,expiry=result; now=time.time(); active=self.g.auto.mode=='active' and self.g.runtime.active and mode!='monitor'; value=str(ip)
        # Bounded audit and deferred storage; no disk/network IO in middleware.
        key=(value,reason,active)
        count_key=('blocked:' if active else 'observed:')+reason
        self.counts[count_key]=self.counts.get(count_key,0)+1
        self.dirty=True
        if now-self.last.get(key,0)>=60:
            if len(self.last)>=1000: self.last.clear()
            self.last[key]=now; self.audit.append({'ip':value,'reason':reason,'result':'blocked' if active else 'would_block','time':now})
        if active and mode in ('temporary','permanent') and self.settings['restore_bans'] and (value in self.pending or len(self.pending)<self.settings['capacity']):
            end=0 if mode=='permanent' else now+(self.g.auto.rep_seconds if reason=='abuseipdb' else self.g.auto.feed_seconds)
            row={'reason':'preauth:'+reason,'expires':end,'created':now,'permanent':not end,'reputation':None}
            if value not in self.pending or not end: self.pending[value]=row
        elif active and mode in ('temporary','permanent') and value not in self.pending:
            self.counts['capacity_not_saved']=self.counts.get('capacity_not_saved',0)+1
        return active
    async def flush(self):
        p=self.g.auto.production; pending=self.pending; self.pending={}
        if self.g.auto.mode=='active' and self.g.runtime.active and self.enabled():
            p.prune()
            for ip,row in pending.items():
                if decide(ip,self.g.ips.rules)[0] in ('protected','allowlisted'): continue
                old=p.desired.get(ip)
                if (old is None and len(p.desired)<p.settings['capacity']) or (old and old['expires'] and not row['expires']):
                    p.desired[ip]=row; self.dirty=True
                elif old is None: self.counts['capacity_not_saved']=self.counts.get('capacity_not_saved',0)+1
        if self.dirty:
            self.dirty=False
            try: await self.g.auto.save()
            except Exception:
                self.dirty=True; raise
    def status(self):
        return {'available':bool(self.middleware and self.g.runtime.compatible() and not self.fault),'attached':self.attached,'fault':self.fault,'enabled':self.enabled(),'geo_status':self.geo_status,'geo_ranges':self.geo.count if self.geo else 0,'counts':self.counts.copy(),'audit':list(self.audit)[::-1],'pending':len(self.pending),'blocked_total':sum(v for k,v in self.counts.items() if k.startswith('blocked:') and k!='blocked:commissioning'),'geo_blocks':sum(v for k,v in self.counts.items() if k.startswith('blocked:geo:')),'observed_total':sum(v for k,v in self.counts.items() if k.startswith('observed:'))}
