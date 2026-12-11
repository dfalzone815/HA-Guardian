"""Pure simulation policy. Never changes native bans."""
import ipaddress
import time
from datetime import datetime, timezone

DURATIONS = {'1h':3600,'24h':86400,'7d':604800,'30d':2592000,'permanent':0}

def network(value):
    if '%' in value: raise ValueError('Scoped addresses not supported')
    n=ipaddress.ip_network(value, strict=True)
    if n.version == 6 and n.overlaps(ipaddress.ip_network('::ffff:0:0/96')):
        raise ValueError('Use IPv4 notation for mapped addresses')
    return str(n)

def eligible(ip):
    return ip.is_global and not ip.is_multicast and not ip.is_reserved and not ip.is_loopback and not ip.is_link_local

def decide(value, rules, feeds=(), reputation=None, failures=0, behavioral=False, now=None, confidence=95, reports=10, age_days=30):
    now=time.time() if now is None else now
    ip=ipaddress.ip_address(value)
    if getattr(ip,'ipv4_mapped',None): ip=ip.ipv4_mapped
    if not eligible(ip): return 'protected',None
    for kind in ('allow','deny'):
        for key,row in rules.get(kind,{}).items():
            n=ipaddress.ip_network(key)
            if (not row['expires'] or row['expires']>now) and ip.version==n.version and ip in n:
                return ('allowlisted' if kind=='allow' else 'would_block_manual'),row['expires']
    if feeds: return 'would_block_feed',None
    if reputation:
        try:
            stamp=datetime.fromisoformat(reputation['last_reported_at']).timestamp()
            if reputation['score']>=confidence and reputation['reports']>=reports and 0<=now-stamp<=age_days*86400:
                return 'would_block_reputation',now+604800
        except (KeyError, ValueError, TypeError, OverflowError): pass
    if behavioral and failures>=3: return 'would_block_behavior',now+3600
    return 'allow',None
