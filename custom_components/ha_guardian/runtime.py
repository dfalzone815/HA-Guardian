"""D03C: exact-IP native ban adapter."""
import ipaddress
import time
from .policy import eligible, decide

class RuntimeGuard:
    def __init__(self):
        self.status='Not attached'
        self.active=False
        self.owned={}
        self.lookup={}
        self.auto_reasons={}
        self.manager=None
        self.last=None
        self.total=0
        self.capacity=100
        self._app=None

    def attach(self, app, version, manager_key, counts_key, threshold_key, ban_type, manager_type, middleware):
        from .compatibility import supported_core
        if not supported_core(version):
            self.status='Unsupported Core version'; return False
        manager=app.get(manager_key)
        counts=app.get(counts_key)
        threshold=app.get(threshold_key)
        if (type(manager) is not manager_type or type(manager.ip_bans_lookup) is not dict
                or not isinstance(counts,dict) or type(threshold) is not int or threshold<1
                or middleware not in app.middlewares or not app.frozen):
            self.status='Native manager compatibility check failed'; return False
        self.manager=manager; self.lookup=manager.ip_bans_lookup
        self.counts=counts; self.threshold=threshold; self.ban_type=ban_type
        self._app=app; self._keys=(manager_key,counts_key,threshold_key)
        self.status='Ready'; return True

    def compatible(self):
        if self.manager is None: return False
        a,b,c=self._keys
        return (self._app.get(a) is self.manager and self.manager.ip_bans_lookup is self.lookup
                and self._app.get(b) is self.counts and self._app.get(c)==self.threshold)

    def arm(self):
        if not self.compatible(): raise ValueError('Native manager unavailable or changed')
        self.active=True

    def add_auto(self,value,rules,decision,seconds):
        if not self.active or not self.compatible(): return 'disarmed'
        ip=ipaddress.ip_address(value)
        if not eligible(ip) or getattr(ip,'ipv4_mapped',None): return 'protected'
        current,expiry=decide(value,rules)
        if current in ('protected','allowlisted'): return current
        if decision not in ('would_block_manual','would_block_feed','would_block_reputation','would_block_behavior'): return 'not_eligible'
        if decision=='would_block_manual' and current!='would_block_manual': return 'rule_missing'
        if ip in self.lookup: return 'already_banned'
        if not 0<self.counts.get(ip,0)<self.threshold: return 'native_counter_not_eligible'
        if len(self.owned)>=self.capacity: return 'limit'
        now=time.time(); end=now+min(max(int(seconds),1),604800)
        if current=='would_block_manual' and expiry: end=min(end,expiry)
        obj=self.ban_type(ip); self.lookup[ip]=obj
        self.owned[ip]=(obj,end); self.auto_reasons[ip]=decision
        self.total+=1; self.last=value
        return 'applied'

    def install(self,value,rules,reason,expiry):
        """Install a desired exact-IP record; never adopt a native entry."""
        if not self.active or not self.compatible(): return 'disarmed'
        ip=ipaddress.ip_address(value)
        if not eligible(ip) or getattr(ip,'ipv4_mapped',None): return 'protected'
        decision,_=decide(str(ip),rules)
        if decision in ('protected','allowlisted'): return decision
        if expiry and expiry<=time.time(): return 'expired'
        if reason=='proactive_manual' and decision!='would_block_manual': return 'rule_missing'
        if ip in self.lookup: return 'already_banned'
        if self.counts.get(ip,0)>=self.threshold: return 'native_counter_not_eligible'
        if len(self.owned)>=self.capacity: return 'limit'
        obj=self.ban_type(ip); self.lookup[ip]=obj
        self.owned[ip]=(obj,expiry); self.auto_reasons[ip]=reason
        self.total+=1; self.last=str(ip)
        return 'applied'

    async def remove(self,value):
        ip=ipaddress.ip_address(value)
        row=self.owned.get(ip)
        if row is None: return 'not_guardian_owned'
        obj,_=row
        self.auto_reasons.pop(ip,None)
        if self.manager.ip_bans_lookup is not self.lookup:
            self.active=False; self.status='Fault — lookup replaced'
            # Old detached lookup is not an enforcement point.
            self.owned.pop(ip,None); return 'lookup_replaced'
        if self.lookup.get(ip) is not obj:
            self.owned.pop(ip,None); return 'ownership_changed'
        # Native requests already in flight can cross the native threshold while
        # Guardian owns the key. Promote to a native ban rather than erase it.
        threshold=self._app.get(self._keys[2],self.threshold)
        counts=self._app.get(self._keys[1],self.counts)
        if not isinstance(counts,dict) or type(threshold) is not int:
            self.active=False; self.status='Fault — native counters changed'
            raise ValueError('Native counter state unavailable; restart Core for recovery')
        del self.lookup[ip]; self.owned.pop(ip,None)
        if threshold>0 and counts.get(ip,0)>=threshold:
            await self.manager.async_add_ban(ip)
            return 'preserved_native_threshold'
        return 'removed'

    async def reconcile(self,rules,now=None):
        now=time.time() if now is None else now
        if not self.compatible(): self.active=False
        for ip,(obj,expiry) in list(self.owned.items()):
            if self.lookup.get(ip) is not obj:
                self.owned.pop(ip,None); self.auto_reasons.pop(ip,None); continue
            decision,_=decide(str(ip),rules,now=now)
            if not self.active or (expiry and expiry<=now) or (decision in ('protected','allowlisted') or (self.auto_reasons.get(ip,'would_block_manual')in ('would_block_manual','proactive_manual') and decision!='would_block_manual')) or self.counts.get(ip,0)>=self.threshold:
                await self.remove(str(ip))

    async def disable(self):
        self.active=False
        for ip in list(self.owned): await self.remove(str(ip))

    def inventory(self):
        return {str(ip):{'expires':expiry} for ip,(obj,expiry) in self.owned.items() if self.lookup.get(ip) is obj}

    def metrics(self):
        return {'runtime_adapter_status':self.status,'runtime_enforcement_mode':'Armed' if self.active else 'Disabled','runtime_owned_bans':len(self.inventory()),'runtime_bans_applied':self.total,'runtime_last_ip':self.last}
