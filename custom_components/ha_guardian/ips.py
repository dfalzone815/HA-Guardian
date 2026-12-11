"""Administrative policy storage."""
import asyncio
import time
from homeassistant.helpers.storage import Store
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.exceptions import HomeAssistantError
from .policy import network, decide, DURATIONS

class IPS:
    def __init__(self,g,entry):
        self.g=g
        self.store=Store(g.hass,1,f'ha_guardian_ips.{entry.entry_id}')
        self.rules={'allow':{},'deny':{}}
        self.enabled=True
        self.last=None
        self.audit=[]
        self.lock=asyncio.Lock()
    async def start(self):
        data=await self.store.async_load() or {}
        self.rules=data.get('rules',self.rules)
        self.enabled=data.get('enabled',True)
        self.audit=data.get('audit',[])[-200:]
        self.last=self.audit[-1] if self.audit else None
        self.prune()
    def prune(self):
        now=time.time()
        for kind in self.rules:
            self.rules[kind]={k:v for k,v in self.rules[kind].items() if not v['expires'] or v['expires']>now}
    def snapshot(self):
        return {'rules':self.rules,'enabled':self.enabled,'audit':self.audit}
    async def save(self):
        await self.store.async_save(self.snapshot())
        async_dispatcher_send(self.g.hass,self.g.signal)
    async def edit(self,kind,op,data):
        async with self.lock:
            self.prune()
            if op!='list':
                try: key=network(data['ip'])
                except ValueError as exc: raise HomeAssistantError('Enter a valid IP or canonical CIDR') from exc
                if op=='add':
                    if len(self.rules[kind])>=500 and key not in self.rules[kind]: raise HomeAssistantError('Rule limit reached')
                    seconds=DURATIONS[data.get('duration','permanent')]
                    self.rules[kind][key]={'description':data.get('description','')[:128],'expires':time.time()+seconds if seconds else 0}
                else: self.rules[kind].pop(key,None)
            await self.save()
            return {'entries':self.rules[kind]}
    def metrics(self):
        self.prune()
        return {'ips_mode':'Enabled' if self.enabled else 'Disabled','allowlist_entries':len(self.rules['allow']),'blacklist_entries':len(self.rules['deny']),'ips_last_decision':self.last['decision'] if self.last else None,'ips_last_ip':self.last['ip'] if self.last else None,'ips_enforcement':'Active' if self.g.auto.mode=='active' else 'Not active'}
