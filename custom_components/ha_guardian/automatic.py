"""D03D: authenticated Core log observation, bounded reactive policy evaluation."""
import asyncio
import logging
import time
import ipaddress
from .detector import parse
from .policy import eligible, decide
from .production import Production
from homeassistant.helpers.storage import Store

LOGGER_NAME = 'homeassistant.components.http.ban'

class AuthLogHandler(logging.Handler):
    def __init__(self, submit):
        super().__init__(logging.WARNING)
        self.submit = submit
    def emit(self, record):
        # Do not consume system_log_event, including locally fired events.
        if (record.name != LOGGER_NAME or record.funcName != 'process_wrong_login'
                or not record.pathname.replace('\\','/').endswith('/homeassistant/components/http/ban.py')
                or record.levelno != logging.WARNING):
            return
        try:
            msg = record.getMessage()
            if not msg.startswith('Login attempt or request with invalid authentication from '): return
            item = parse({'name': LOGGER_NAME, 'message': msg})
            if item and item['public']:
                self.submit(item['ip'])
        except Exception:
            # Logging must never break Core authentication.
            return

class Automatic:
    def __init__(self, g, entry):
        self.g = g
        self.entry = entry
        self.store = Store(g.hass, 1, f'ha_guardian_auto.{entry.entry_id}')
        self.mode = 'disabled'
        self.generation = 0
        self.audit = []
        self.pending = {}
        self.task = None
        self.handler = None
        self.closed = False
        self.rep_seconds = 604800
        self.feed_seconds = 86400
        self.last_health = None
        self.last_distributed_alert=0
        self.production=Production(self)
    async def start(self):
        data = await self.store.async_load() or {}
        self.audit = data.get('audit', [])[-500:]
        self.rep_seconds = int(data.get('rep_seconds',604800))
        self.feed_seconds = int(data.get('feed_seconds',86400))
        self.production.load(data)
        pre=getattr(self.g,'preauth',None)
        if pre:
            pre.audit.extend(data.get('preauth_audit',[])[-200:])
            pre.counts=data.get('preauth_counts',{})
            if not self.production.settings['rc3_reviewed']:
                self.production.settings.update(startup_active=False,preauth_enabled=False,proactive_feeds=False,rc3_reviewed=True)
                await self.save()
        self.handler = AuthLogHandler(self.submit)
        logging.getLogger(LOGGER_NAME).addHandler(self.handler)
    def submit(self, ip):
        if not self.closed:
            self.g.hass.loop.call_soon_threadsafe(self.enqueue, ip)
    def enqueue(self, ip):
        if self.closed or self.mode == 'disabled' or len(self.pending)>=128: return
        self.pending[ip] = (time.monotonic(), self.generation)
        if self.task is None or self.task.done():
            self.task = self.entry.async_create_background_task(self.g.hass,self.run(),'guardian automatic evaluation')
    def snapshot(self):
        pre=getattr(self.g,'preauth',None)
        return {'audit':self.audit,'rep_seconds':self.rep_seconds,'feed_seconds':self.feed_seconds,**self.production.snapshot(),**({'preauth_audit':list(pre.audit),'preauth_counts':pre.counts.copy()} if pre else {})}
    async def save(self):
        await self.store.async_save(self.snapshot())
    def native_count(self, ip):
        r=self.g.runtime
        return r.counts.get(ip,0) if r.compatible() else 0
    async def run(self):
        while self.pending and not self.closed:
            value,(stamp,gen)=self.pending.popitem()
            try:
                ip=ipaddress.ip_address(value)
                if not eligible(ip) or getattr(ip,'ipv4_mapped',None): continue
                if not self.native_count(ip): continue
                async with self.g.threat.lock:
                    result=await self.g.threat.lookup(value)
                if self.closed or gen!=self.generation or self.mode=='disabled' or time.monotonic()-stamp>120 or not self.native_count(ip): continue
                rep=result.get('abuseipdb') if self.g.threat.key else None
                settings=self.production.settings
                matches=[name for name in self.g.threat.matching(value,include_optional=True) if settings['provider_modes'].get(name,'monitor') in ('reactive','temporary','permanent')]
                decision,_=decide(value,self.g.ips.rules,matches,rep,failures=self.native_count(ip),behavioral=settings['behavioral'],confidence=settings['confidence'],reports=settings['reports'],age_days=settings['age_days'])
                applied='not_applied'
                if self.mode=='active' and decision in ('would_block_reputation','would_block_feed','would_block_manual','would_block_behavior'):
                    seconds=self.rep_seconds if decision=='would_block_reputation' else (3600 if decision=='would_block_behavior' else self.feed_seconds)
                    applied=self.g.runtime.add_auto(value,self.g.ips.rules,decision,seconds)
                    if applied=='applied' and decision!='would_block_manual':
                        expiry=self.g.runtime.inventory()[value]['expires']
                        permanent=(settings['ban_policy']=='all' or (decision=='would_block_feed' and any(settings['provider_modes'].get(n)=='permanent' for n in matches)) or (settings['ban_policy']=='high' and decide(value,{},reputation=rep,confidence=max(settings['confidence'],settings['permanent_confidence']),reports=max(settings['reports'],settings['permanent_reports']),age_days=min(settings['age_days'],settings['permanent_age_days']))[0]=='would_block_reputation'))
                        if permanent and settings['restore_bans'] and (value in self.production.desired or len(self.production.desired)<settings['capacity']):
                            expiry=0
                            obj,_=self.g.runtime.owned[ip]; self.g.runtime.owned[ip]=(obj,0)
                        self.production.remember(value,decision,expiry,rep)
                        if self.production.record(value,decision,rep):
                            obj,_=self.g.runtime.owned[ip]
                            self.g.runtime.owned[ip]=(obj,0)
                row={'ip':value,'decision':decision,'result':applied,'mode':self.mode,'time':time.time()}
                self.audit=(self.audit+[row])[-500:]
                await self.save()
                self.g.hass.bus.async_fire('ha_guardian_automatic_decision',row.copy())
                recent={x['ip'] for x in self.audit if time.time()-600<=x['time']<=time.time()}
                if len(recent)>=5 and time.monotonic()-self.last_distributed_alert>=600:
                    self.last_distributed_alert=time.monotonic()
                    self.g.hass.bus.async_fire('ha_guardian_distributed_activity',{'unique_ips':len(recent),'window_seconds':600})
                self.g.http_notify()
            except (ValueError, RuntimeError):
                continue
            except Exception:
                self.mode='disabled'; self.generation+=1
                self.production.settings['startup_active']=False
                await self.g.runtime.disable()
                await self.save()
                logging.getLogger(__name__).exception('Automatic policy fault; enforcement disabled')
                return
    async def set_mode(self, mode):
        if mode=='active' and not self.g.runtime.compatible(): raise ValueError('Native manager unavailable')
        pre=getattr(self.g,'preauth',None)
        if mode=='active' and self.production.settings['preauth_enabled'] and (not pre or not pre.attached or pre.fault): raise ValueError('Pre-authentication adapter unavailable')
        if mode=='active' and self.production.settings['preauth_enabled'] and self.production.settings['geo_mode'] in ('allow','deny') and not pre.geo: raise ValueError('Geographic database unavailable')
        if pre and mode!='active':
            pre.pending.clear()
        self.generation+=1; self.pending.clear()
        self.mode='disabled'
        if mode!='active': await self.g.runtime.disable()
        else: self.g.runtime.arm()
        self.mode=mode
        if mode!='active':
            self.production.settings['startup_active']=False
            await self.save()
        self.g.http_notify()
    async def health(self):
        ready=self.g.runtime.compatible()
        if not ready and (self.mode=='active' or self.g.runtime.active):
            self.mode='disabled'; self.generation+=1; self.pending.clear()
            self.production.settings['startup_active']=False
            await self.g.runtime.disable()
            await self.save()
        if ready!=self.last_health:
            self.last_health=ready
            self.g.hass.bus.async_fire('ha_guardian_native_health',{'ready':ready})
        self.g.http_notify()
    def metrics(self):
        r=self.g.runtime
        return {'distributed_sources_10m':len({x['ip'] for x in self.audit if time.time()-600<=x['time']<=time.time()}),'automatic_mode':self.mode,'automatic_decisions':len(self.audit),'automatic_last_result':self.audit[-1]['result'] if self.audit else None,'native_security_health':'Ready' if r.compatible() else 'Degraded','native_login_threshold':getattr(r,'threshold',None) if r.compatible() else None,'native_ban_count':len(r.lookup)-len(r.inventory()) if r.compatible() else None,**self.production.metrics()}
    async def stop(self):
        self.closed=True; self.generation+=1; self.pending.clear()
        if self.handler: logging.getLogger(LOGGER_NAME).removeHandler(self.handler); self.handler.close()
        if self.task and not self.task.done():
            self.task.cancel(); await asyncio.gather(self.task,return_exceptions=True)
        await self.save()
