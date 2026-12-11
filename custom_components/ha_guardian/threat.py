"""Home Assistant asynchronous feed manager. Separate persistent cache."""
import asyncio
import json
import time
from datetime import datetime, timezone, timedelta
import aiohttp
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.core import callback
from .intelligence import FEEDS, BASE_FEEDS, OPTIONAL_FEEDS, MAX_BYTES, Index, parse_feed, public_ip

class ThreatManager:
    def __init__(self, guardian, entry):
        self.g = guardian
        self.hass = guardian.hass
        self.entry = entry
        self.store = Store(self.hass, 1, f'ha_guardian_intel.{entry.entry_id}')
        self.feeds = {}
        self.index = {}
        self.exact = {}
        self.cache = {}
        self.errors = {}
        self.attempts = {}
        self.lock = asyncio.Lock()
        self.task = None
        self.timer = None
        self.stop_flag = False
        self.backoff = 0
        self.requests = []
        self.last_lookup = None
        self.api_status = 'Not configured'
        self.key = entry.options.get('abuseipdb_key','')
        self.enabled = entry.options.get('feeds_enabled', True)
        self.match_count = 0
        self.optional_enabled = set()

    async def start(self):
        data = await self.store.async_load() or {}
        self.optional_enabled = set(data.get('optional_enabled', [])) & OPTIONAL_FEEDS.keys()
        self.cache = data.get('cache', {})
        self.requests = data.get('requests', [])
        self.backoff = data.get('backoff',0)
        for name, row in data.get('feeds', {}).items():
            if name not in FEEDS:
                continue
            try:
                nets = await self.hass.async_add_executor_job(parse_feed,name,row['raw'])
                self.index[name] = await self.hass.async_add_executor_job(Index,nets)
                self.feeds[name] = row
                self.exact[name] = tuple(str(n.network_address) for n in nets if name in BASE_FEEDS and n.prefixlen==n.max_prefixlen and public_ip(str(n.network_address)))
            except (ValueError, TypeError, KeyError):
                self.errors[name] = 'Invalid cached feed'
        self.prune()
        self.recount()
        self.timer = async_track_time_interval(self.hass,self.schedule,timedelta(minutes=5))
        self.api_status = 'Ready' if self.key else 'Not configured'

    @callback
    def schedule(self, now=None):
        if not self.stop_flag and (self.task is None or self.task.done()):
            self.task = self.entry.async_create_background_task(self.hass,self.cycle(), 'guardian threat refresh')

    def prune(self):
        now = time.time()
        self.cache = {k:v for k,v in self.cache.items() if now-v.get('time',0)<86400}
        self.cache = dict(sorted(self.cache.items(), key=lambda p:p[1]['time'])[-500:])
        self.requests = [t for t in self.requests if now-t<86400][-100:]

    def matching(self, ip, include_optional=False):
        if not self.enabled:
            return []
        now = time.time()
        return [n for n,idx in self.index.items() if (n in BASE_FEEDS or (include_optional and n in self.optional_enabled)) and 0<=now-self.feeds[n]['time']<3*86400 and idx.contains(ip)]

    def recount(self):
        self.match_count = sum(bool(self.matching(ip)) for ip in {e['ip'] for e in self.g.events if e['public']})

    def notify(self):
        self.recount()
        async_dispatcher_send(self.hass,self.g.signal)

    def snapshot(self):
        return {'feeds':self.feeds,'cache':self.cache,'requests':self.requests,'backoff':self.backoff,'optional_enabled':sorted(self.optional_enabled)}

    async def save(self):
        await self.store.async_save(self.snapshot())

    async def fetch(self, url, limit, **kwargs):
        session = async_get_clientsession(self.hass)
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=30), allow_redirects=False, **kwargs) as r:
            if r.status != 200:
                raise RuntimeError(f'HTTP {r.status}')
            result = bytearray()
            async for chunk in r.content.iter_chunked(65536):
                result.extend(chunk)
                if len(result)>limit:
                    raise ValueError('download too large')
            return result.decode('utf-8')

    async def sync(self, force=False):
        if not self.enabled:
            return
        changed = False
        for name,(url,interval,_) in FEEDS.items():
            if name not in BASE_FEEDS and name not in self.optional_enabled: continue
            now = time.time()
            if now-self.attempts.get(name,0)<300:
                continue
            if not force and now-self.feeds.get(name,{}).get('time',0)<interval:
                continue
            self.attempts[name]=now
            try:
                raw = await self.fetch(url,MAX_BYTES)
                nets = await self.hass.async_add_executor_job(parse_feed,name,raw)
                old = self.feeds.get(name,{}).get('count',0)
                if old and (len(nets)>old*4 or len(nets)*4<old):
                    raise ValueError('unexpected feed size change')
                idx = await self.hass.async_add_executor_job(Index,nets)
                self.feeds[name]={'raw':raw,'count':len(nets),'time':time.time()}
                self.index[name]=idx
                self.exact[name]=tuple(str(n.network_address) for n in nets if name in BASE_FEEDS and n.prefixlen==n.max_prefixlen and public_ip(str(n.network_address)))
                changed = True
                self.errors.pop(name,None)
            except (aiohttp.ClientError, TimeoutError, ValueError, TypeError, RuntimeError) as exc:
                self.errors[name] = (
                    str(exc) if isinstance(exc, RuntimeError)
                    else str(exc) if type(exc) is ValueError and str(exc) in {
                        'download too large', 'oversize',
                        'network limit exceeded',
                        'unexpected feed size change',
                        'invalid row', 'invalid metadata',
                        'invalid DShield row', 'expected exact IP',
                        'wrong family', 'overbroad range',
                        'empty or incomplete feed'
                    } else type(exc).__name__
                )
        if changed:
            await self.save()
        self.notify()

    async def lookup(self, value):
        ip = public_ip(value)
        if ip is None:
            raise ValueError('Only globally routable unicast IPs are eligible')
        ip = str(ip)
        self.prune()
        result = {'ip':ip,'feed_matches':self.matching(ip),'abuseipdb':None,'status':'Not configured'}
        if ip in self.cache and self.key:
            result.update(abuseipdb=self.cache[ip]['data'],status='Cached')
        elif self.key:
            now=time.time()
            if now<self.backoff or len(self.requests)>=100:
                result['status']='Rate limited'
            else:
                self.requests.append(now)
                # Persist quota before sending, including failed attempts.
                await self.save()
                try:
                    raw=await self.fetch('https://api.abuseipdb.com/api/v2/check',65536,headers={'Key':self.key,'Accept':'application/json'},params={'ipAddress':ip,'maxAgeInDays':'30'})
                    data=json.loads(raw)['data']
                    if str(public_ip(data['ipAddress']))!=ip:
                        raise ValueError('IP mismatch')
                    score=int(data['abuseConfidenceScore'])
                    reports=int(data['totalReports'])
                    if not 0<=score<=100 or reports<0:
                        raise ValueError('Invalid reputation')
                    info={'score':score,'reports':reports,'last_reported_at':str(data.get('lastReportedAt') or '')[:64]}
                    self.cache[ip]={'time':time.time(),'data':info}
                    result.update(abuseipdb=info,status='OK')
                except (aiohttp.ClientError, TimeoutError, ValueError, TypeError, KeyError, RuntimeError) as exc:
                    result['status']=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__
                    self.backoff=now+(86400 if result['status']=='HTTP 429' else 900)
        self.api_status=result['status']
        self.last_lookup=result
        self.prune()
        await self.save()
        self.notify()
        return result

    async def cycle(self, force=False):
        async with self.lock:
            await self.sync(force)
            self.prune()
            if self.key:
                ips=list(dict.fromkeys(e['ip'] for e in reversed(self.g.events) if e['public'] and not e.get('test_event') and public_ip(e['ip'])))
                for ip in [i for i in ips if i not in self.cache][:5]:
                    if time.time()<self.backoff or len(self.requests)>=100:
                        break
                    await self.lookup(ip)
            self.notify()

    def metrics(self):
        now=time.time()
        result={'feed_matches':self.match_count,'reputation_cache_count':len(self.cache),'abuseipdb_status':self.api_status,'last_lookup_ip':self.last_lookup['ip'] if self.last_lookup else None,'last_lookup_score':(self.last_lookup['abuseipdb'] or {}).get('score') if self.last_lookup else None}
        for name in FEEDS:
            row=self.feeds.get(name,{})
            stamp=row.get('time',0)
            result[f'{name}_status']='Disabled' if not self.enabled or (name not in BASE_FEEDS and name not in self.optional_enabled) else ('Expired' if stamp and now-stamp>=259200 else ('Cached: '+self.errors[name] if stamp and name in self.errors else self.errors.get(name,'Ready' if stamp else 'Pending')))
            result[f'{name}_entries']=row.get('count',0)
            result[f'{name}_last_sync']=datetime.fromtimestamp(stamp,timezone.utc).isoformat() if stamp else None
        return result

    async def stop(self):
        self.stop_flag=True
        if self.timer: self.timer()
        if self.task and not self.task.done():
            self.task.cancel()
            await asyncio.gather(self.task,return_exceptions=True)
        async with self.lock:
            await self.save()
