"""D02: passive monitoring and threat intelligence."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from homeassistant.core import callback
from homeassistant.helpers.storage import Store
from homeassistant.helpers.dispatcher import async_dispatcher_send
from .detector import parse
from .intelligence import synthetic
from .threat import ThreatManager
from .ips import IPS
from .policy import DURATIONS
from .runtime import RuntimeGuard
from .automatic import Automatic
from .production import DEFAULTS
from .preauth import PreAuth, CountryIndex, MODES, BAN_MODES
from .intelligence import FEEDS, OPTIONAL_FEEDS
import re
import logging
_LOGGER = logging.getLogger(__name__)
import ipaddress
from homeassistant.core import SupportsResponse
from homeassistant.helpers.service import async_register_admin_service
from homeassistant.exceptions import HomeAssistantError
import voluptuous as vol

DOMAIN = 'ha_guardian'
LIMIT = 2000
DAYS = 30

class Guardian:
    def __init__(self, hass, entry):
        self.hass = hass
        self.store = Store(hass, 1, f'{DOMAIN}.{entry.entry_id}')
        self.signal = f'{DOMAIN}_{entry.entry_id}'
        self.events = []
        self.unsub = None
        self.tick = None
        self.threat = ThreatManager(self, entry)
        self.ips = IPS(self, entry)
        self.http_guard = None
        self.runtime = RuntimeGuard()
        self.runtime_tick = None
        self.auto = Automatic(self, entry)
        self.preauth = PreAuth(self)

    def http_notify(self):
        async_dispatcher_send(self.hass, self.signal)

    def prune(self):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=DAYS)).isoformat()
        self.events = [e for e in self.events if e['time'] >= cutoff][-LIMIT:]

    def snapshot(self):
        return {'events': self.events.copy()}

    async def start(self):
        from homeassistant.helpers.event import async_track_time_interval
        data = await self.store.async_load()
        if data:
            self.events = data.get('events', [])
        self.prune()
        await self.threat.start()
        await self.ips.start()
        self.unsub = self.hass.bus.async_listen('system_log_event', self.receive)
        self.tick = async_track_time_interval(self.hass, self.refresh, timedelta(hours=1))

    @callback
    def refresh(self, now):
        self.prune()
        self.store.async_delay_save(self.snapshot, 5)
        self.threat.recount()
        async_dispatcher_send(self.hass, self.signal)

    @callback
    def receive(self, event):
        item = parse(event.data)
        if item is None:
            return
        item['time'] = datetime.now(timezone.utc).isoformat()
        item['synthetic'] = synthetic(item) or event.context.user_id is not None
        if item['synthetic']:
            item['test_event'] = True
        self.events.append(item)
        self.refresh(None)
        # No raw URL, credentials or user agent on the emitted event.
        self.hass.bus.async_fire('ha_guardian_detection', {k:v for k,v in item.items() if k != 'user_agent'})
        if item['public']:
            self.threat.schedule()

    def metrics(self):
        events = [e for e in self.events if not synthetic(e) and not e.get('test_event')]
        counts = Counter(e['ip'] for e in events)
        return {'detections': len(events), 'unique_offenders': len(counts), 'repeat_offenders': sum(n > 1 for n in counts.values()), 'public_detections': sum(e['public'] for e in events), 'last_source': events[-1]['ip'] if events else None, 'last_endpoint': events[-1]['path'] if events else None, 'mode': 'IDS / IPS active' if self.auto.mode=='active' else 'IDS only',   **self.threat.metrics(), **self.ips.metrics(), **self.runtime.metrics(), **self.auto.metrics(), **self.preauth_metrics()}

    def preauth_metrics(self):
        p = self.preauth.status()
        return {'preauth_attached': str(p['attached']), 'preauth_fault': str(p['fault']), 'preauth_enabled': str(p['enabled']), 'preauth_blocked_requests': p['blocked_total'], 'geo_status': p['geo_status'], 'geo_ranges': p['geo_ranges'], 'geo_blocked_requests': p['geo_blocks']}

    async def stop(self):
        if self.runtime_tick: self.runtime_tick()
        await self.auto.stop()
        await self.runtime.disable()
        self.preauth.detach()
        if self.unsub: self.unsub()
        if self.tick: self.tick()
        await self.threat.stop()
        await self.ips.save()
        await self.store.async_save(self.snapshot())

async def async_setup(hass, config):
    return True

async def async_setup_entry(hass, entry):
    guardian = Guardian(hass, entry)
    await guardian.start()
    entry.runtime_data = guardian
    try:
        from homeassistant.const import __version__
        from homeassistant.components.http.ban import (KEY_BAN_MANAGER, KEY_FAILED_LOGIN_ATTEMPTS, KEY_LOGIN_THRESHOLD, IpBan, IpBanManager, ban_middleware)
        guardian.runtime.attach(hass.http.app, __version__, KEY_BAN_MANAGER, KEY_FAILED_LOGIN_ATTEMPTS, KEY_LOGIN_THRESHOLD, IpBan, IpBanManager, ban_middleware)
    except Exception:
        guardian.runtime.status='Compatibility check failed'
        _LOGGER.exception('Guardian runtime adapter unavailable; IDS remains operational')
    await guardian.auto.start()
    try:
        guardian.preauth.prepare(ban_middleware)
        if guardian.auto.production.settings['preauth_enabled']:
            guardian.preauth.attach()
    except Exception:
        _LOGGER.exception('RC3 pre-authentication adapter unavailable')
    async def reload_geo():
        try:
            guardian.preauth.geo=await hass.async_add_executor_job(CountryIndex.load,hass.config.path('ha_guardian_country.csv.gz'),10000)
            guardian.preauth.geo_status='Ready'
        except Exception:
            guardian.preauth.geo_status='Load failed — previous database retained' if guardian.preauth.geo else 'Not loaded'
        return guardian.preauth.status()
    await reload_geo()
    from homeassistant.helpers.event import async_track_time_interval
    async def reconcile(now):
        try:
            await guardian.auto.health()
            if guardian.preauth.fault and guardian.auto.mode=='active':
                await guardian.auto.set_mode('disabled')
            await guardian.preauth.flush()
            await guardian.runtime.reconcile(guardian.ips.rules)
            await guardian.auto.production.reconcile()
        except Exception:
            guardian.runtime.active=False
            guardian.auto.mode='disabled'
            guardian.auto.generation+=1
            guardian.auto.production.settings['startup_active']=False
            try:
                await guardian.runtime.disable()
                await guardian.auto.save()
            except Exception:
                _LOGGER.exception('Guardian recovery incomplete; restart Core locally')
            _LOGGER.exception('Guardian runtime reconciliation failed; inspect local recovery')
        guardian.http_notify()
    guardian.runtime_tick=async_track_time_interval(hass,reconcile,timedelta(seconds=5))
    try:
        await hass.config_entries.async_forward_entry_setups(entry, ['sensor'])
    except Exception:
        await guardian.stop()
        raise
    async def sync(call):
        async with guardian.threat.lock:
            await guardian.threat.sync(force=True)
            return {'feeds': guardian.threat.metrics()}
    async def lookup(call):
        try:
            async with guardian.threat.lock:
                return await guardian.threat.lookup(call.data['ip'])
        except ValueError as exc:
            raise HomeAssistantError('Enter a valid public unicast IP address') from exc
    async_register_admin_service(hass, DOMAIN, 'sync_feeds', sync, schema=vol.Schema({}), supports_response=SupportsResponse.OPTIONAL)
    async_register_admin_service(hass, DOMAIN, 'lookup_ip', lookup, schema=vol.Schema({vol.Required('ip'):str}), supports_response=SupportsResponse.OPTIONAL)
    for kind, prefix in (('allow','allowlist'),('deny','blacklist')):
        for op in ('add','remove','list'):
            async def edit(call, kind=kind, op=op):
                result=await guardian.ips.edit(kind,op,call.data)
                await reconcile(None)
                return result
            fields={} if op=='list' else {vol.Required('ip'):str}
            if op=='add':
                fields.update({vol.Optional('description',default=''):str,vol.Optional('duration',default='permanent'):vol.In(DURATIONS)})
            async_register_admin_service(hass,DOMAIN,f'{prefix}_{op}',edit,schema=vol.Schema(fields),supports_response=SupportsResponse.OPTIONAL)
    async def runtime_unban(call):
        try:
            ip=str(ipaddress.ip_address(call.data['ip']))
            guardian.auto.production.desired.pop(ip,None)
            await guardian.auto.save()
            result=await guardian.runtime.remove(ip)
        except ValueError as exc: raise HomeAssistantError(str(exc)) from exc
        guardian.http_notify()
        return {'result':result,'entries':guardian.runtime.inventory()}
    async def runtime_list(call):
        return {'entries':guardian.runtime.inventory(),'status':guardian.runtime.status,'armed':guardian.runtime.active}
    async_register_admin_service(hass,DOMAIN,'runtime_unban',runtime_unban,schema=vol.Schema({vol.Required('ip'):str}),supports_response=SupportsResponse.OPTIONAL)
    async_register_admin_service(hass,DOMAIN,'runtime_list',runtime_list,schema=vol.Schema({}),supports_response=SupportsResponse.OPTIONAL)
    async def automatic_mode(call):
        try:
            await guardian.auto.set_mode(call.data['mode'])
            await reconcile(None)
        except ValueError as exc: raise HomeAssistantError(str(exc)) from exc
    async def automatic_status(call):
        return {'mode':guardian.auto.mode,'health':guardian.auto.metrics(),'audit':guardian.auto.audit[-20:], 'settings':guardian.auto.production.settings.copy()}
    async def automatic_config(call):
        guardian.auto.rep_seconds=call.data['reputation_seconds']
        guardian.auto.feed_seconds=call.data['feed_seconds']
        await guardian.auto.save()
    async_register_admin_service(hass,DOMAIN,'automatic_mode',automatic_mode,schema=vol.Schema({vol.Required('mode'):vol.In(['disabled','active'])}))
    async_register_admin_service(hass,DOMAIN,'automatic_status',automatic_status,schema=vol.Schema({}),supports_response=SupportsResponse.OPTIONAL)
    async_register_admin_service(hass,DOMAIN,'automatic_config',automatic_config,schema=vol.Schema({vol.Required('reputation_seconds'):vol.All(int,vol.Range(min=60,max=604800)),vol.Required('feed_seconds'):vol.All(int,vol.Range(min=60,max=604800))}))
    async def production_config(call):
        prod=guardian.auto.production
        new={**prod.settings,**call.data}
        if 'provider_modes' in call.data: new['provider_modes']={**prod.settings['provider_modes'],**call.data['provider_modes']}
        if new['preauth_enabled'] and not prod.settings['preauth_enabled'] and guardian.auto.mode=='active': raise HomeAssistantError('Disable Guardian enforcement before enabling pre-authentication')
        if new['preauth_enabled'] and not new['restore_bans']: raise HomeAssistantError('Pre-authentication requires Restore bans')
        if new['preauth_enabled'] and (not guardian.preauth.middleware or guardian.preauth.fault or not guardian.runtime.compatible()): raise HomeAssistantError('Pre-authentication compatibility gate failed')
        if new['geo_mode'] in ('allow','deny') and (not guardian.preauth.geo or not new['countries']): raise HomeAssistantError('Load geographic database and select countries first')
        if (new['ban_policy'] in ('high','all','repeat') or any(x in ('temporary','permanent') for x in new['provider_modes'].values())) and not new['restore_bans']: raise HomeAssistantError('Selected ban policy requires Restore bans')
        if call.data.get('startup_active') is True and (guardian.auto.mode!='active' or not guardian.runtime.compatible()):
            raise HomeAssistantError('Commission active mode locally before enabling startup enforcement')
        if new['permanent_escalation'] and not new['restore_bans']:
            raise HomeAssistantError('Permanent escalation requires persistent ban restoration')
        if new['capacity']<len(guardian.runtime.inventory()):
            raise HomeAssistantError('Disable enforcement before reducing capacity below active bans')
        if new['preauth_enabled'] and not guardian.preauth.attach():
            raise HomeAssistantError('Pre-authentication attachment refused')
        if not new['preauth_enabled']:
            guardian.preauth.pending.clear(); guardian.preauth.detach()
        prod.settings=new; guardian.runtime.capacity=new['capacity']
        await guardian.auto.save(); await reconcile(None)
        return {'settings':prod.settings.copy()}
    config_fields={vol.Optional(k):bool for k,v in DEFAULTS.items() if type(v) is bool and k!='rc3_reviewed'}
    config_fields.update({vol.Optional('ban_policy'):vol.In(BAN_MODES),vol.Optional('geo_mode'):vol.In(('off','allow','deny')),vol.Optional('countries'):vol.All([vol.Match(r'^[A-Z]{2}$')],vol.Length(max=250)),vol.Optional('provider_modes'):{vol.Optional(k):vol.In(MODES) for k in FEEDS},vol.Optional('permanent_confidence'):vol.All(int,vol.Range(min=95,max=100)),vol.Optional('permanent_reports'):vol.All(int,vol.Range(min=10,max=10000)),vol.Optional('permanent_age_days'):vol.All(int,vol.Range(min=1,max=30))})
    config_fields.update({vol.Optional('confidence'):vol.All(int,vol.Range(min=75,max=100)),vol.Optional('reports'):vol.All(int,vol.Range(min=1,max=10000)),vol.Optional('age_days'):vol.All(int,vol.Range(min=1,max=30)),vol.Optional('capacity'):vol.All(int,vol.Range(min=10,max=1000))})
    async_register_admin_service(hass,DOMAIN,'production_config',production_config,schema=vol.Schema(config_fields),supports_response=SupportsResponse.OPTIONAL)
    async def ban_promote(call):
        ip=ipaddress.ip_address(call.data['ip'])
        from .policy import eligible
        if not eligible(ip) or getattr(ip,'ipv4_mapped',None): raise HomeAssistantError('Public exact IP required')
        result=await guardian.ips.edit('deny','add',{'ip':str(ip),'description':call.data.get('description','Administrator permanent ban'),'duration':'permanent'})
        guardian.auto.production.desired.pop(str(ip),None)
        if ip in guardian.runtime.owned:
            await guardian.runtime.remove(str(ip))
        await guardian.auto.save(); await reconcile(None)
        return result
    async def ban_inventory(call):
        r=guardian.runtime; prod=guardian.auto.production; prod.prune()
        return {'guardian':r.inventory(),'saved':prod.snapshot()['desired'],'native':[str(ip) for ip,obj in r.lookup.items() if ip not in r.owned or r.owned[ip][0] is not obj], 'rules':guardian.ips.rules, 'settings':prod.settings.copy()}
    async def ban_forget(call):
        ip=str(ipaddress.ip_address(call.data['ip']))
        guardian.auto.production.desired.pop(ip,None)
        guardian.preauth.pending.pop(ip,None)
        await guardian.ips.edit('deny','remove',{'ip':ip})
        await guardian.runtime.remove(ip)
        await guardian.auto.save(); await reconcile(None)
        return {'entries':guardian.runtime.inventory()}
    async_register_admin_service(hass,DOMAIN,'ban_promote',ban_promote,schema=vol.Schema({vol.Required('ip'):str,vol.Optional('description'):str}),supports_response=SupportsResponse.OPTIONAL)
    async_register_admin_service(hass,DOMAIN,'ban_inventory',ban_inventory,schema=vol.Schema({}),supports_response=SupportsResponse.OPTIONAL)
    async_register_admin_service(hass,DOMAIN,'ban_forget',ban_forget,schema=vol.Schema({vol.Required('ip'):str}),supports_response=SupportsResponse.OPTIONAL)
    from .dashboard import overview, feed_page
    async def dashboard_status(call):
        return {**overview(guardian),'preauth':guardian.preauth.status()}
    async def geo_reload(call):
        return await reload_geo()
    async_register_admin_service(hass,DOMAIN,'geo_reload',geo_reload,schema=vol.Schema({}),supports_response=SupportsResponse.OPTIONAL)
    async def feed_entries(call):
        name=call.data['feed']; offset=call.data['offset']; limit=call.data['limit']; query=call.data['query']
        if call.data['matched_only']:
            rows=overview(guardian,full_hits=True)['hits'][name]
            rows=[r for r in rows if query.casefold() in r['ip'].casefold()]
            return {'entries':rows[offset:offset+limit],'total':len(rows),'offset':offset}
        if name=='abuseipdb':
            guardian.threat.prune()
            rows=[{'ip':ip,**row['data']} for ip,row in sorted(guardian.threat.cache.items()) if query.lower() in ip.lower()]
            return {'entries':rows[offset:offset+limit],'total':len(rows),'offset':offset}
        row=guardian.threat.feeds.get(name)
        if not row: return {'entries':[],'total':0,'offset':offset}
        return await hass.async_add_executor_job(feed_page,name,row['raw'],query,offset,limit)
    async def feed_option(call):
        async with guardian.threat.lock:
            name=call.data['feed']
            if call.data['enabled']: guardian.threat.optional_enabled.add(name)
            else: guardian.threat.optional_enabled.discard(name)
            await guardian.threat.save()
        guardian.threat.schedule(); guardian.http_notify()
        return {'enabled':sorted(guardian.threat.optional_enabled)}
    async_register_admin_service(hass,DOMAIN,'dashboard_status',dashboard_status,schema=vol.Schema({}),supports_response=SupportsResponse.OPTIONAL)
    async_register_admin_service(hass,DOMAIN,'feed_entries',feed_entries,schema=vol.Schema({vol.Required('feed'):vol.In([*FEEDS,'abuseipdb']),vol.Optional('offset',default=0):vol.All(int,vol.Range(min=0,max=100000)),vol.Optional('limit',default=100):vol.All(int,vol.Range(min=1,max=200)),vol.Optional('query',default=''):vol.All(str,vol.Length(max=128)),vol.Optional('matched_only',default=False):bool}),supports_response=SupportsResponse.OPTIONAL)
    async_register_admin_service(hass,DOMAIN,'feed_option',feed_option,schema=vol.Schema({vol.Required('feed'):vol.In(OPTIONAL_FEEDS),vol.Required('enabled'):bool}),supports_response=SupportsResponse.OPTIONAL)
    # Startup restoration is explicitly opt-in; fail closed to IDS on version mismatch.
    if guardian.auto.production.settings['startup_active']:
        try:
            await guardian.auto.set_mode('active')
            await reconcile(None)
        except ValueError:
            guardian.auto.production.settings['startup_active']=False
            await guardian.auto.save()
            _LOGGER.warning('Guardian startup activation refused by compatibility gate')
    entry.async_on_unload(entry.add_update_listener(async_reload))
    guardian.threat.schedule()
    return True

async def async_reload(hass, entry):
    await hass.config_entries.async_reload(entry.entry_id)

async def async_unload_entry(hass, entry):
    if not await hass.config_entries.async_unload_platforms(entry, ['sensor']):
        return False
    hass.services.async_remove(DOMAIN, "sync_feeds")
    hass.services.async_remove(DOMAIN, "lookup_ip")
    for name in ("allowlist_add","allowlist_remove","allowlist_list","blacklist_add","blacklist_remove","blacklist_list","runtime_unban","runtime_list","automatic_mode","automatic_status","automatic_config","production_config","ban_promote","ban_inventory","ban_forget","dashboard_status","feed_entries","feed_option","geo_reload"):
        hass.services.async_remove(DOMAIN,name)
    await entry.runtime_data.stop()
    return True
