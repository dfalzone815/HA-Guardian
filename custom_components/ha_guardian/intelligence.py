"""Bounded, passive threat intelligence. No enforcement or reporting."""
import ipaddress
import json
from bisect import bisect_right

MAX_BYTES = 2 * 1024 * 1024
MAX_NETWORKS = 25000
FEED_NETWORK_LIMITS = {'blocklist_de': 100000}
FEEDS = {
    'spamhaus_v4': ('https://www.spamhaus.org/drop/drop_v4.json', 86400, 4),
    'spamhaus_v6': ('https://www.spamhaus.org/drop/drop_v6.json', 86400, 6),
    'firehol_level1': ('https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset', 21600, 0),
}

BASE_FEEDS = frozenset(FEEDS)
OPTIONAL_FEEDS = {
    'blocklist_de': ('https://lists.blocklist.de/lists/all.txt', 21600, 0),
    'emerging_threats': ('https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 21600, 0),
    'feodo': ('https://feodotracker.abuse.ch/downloads/ipblocklist.txt', 21600, 0),
    'dshield': ('https://feeds.dshield.org/block.txt', 21600, 0),
}
FEEDS.update(OPTIONAL_FEEDS)

def public_ip(value):
    ip = ipaddress.ip_address(value)
    if getattr(ip, 'ipv4_mapped', None):
        ip = ip.ipv4_mapped
    return ip if ip.is_global and not ip.is_multicast and not ip.is_reserved else None

def synthetic(event):
    ip = ipaddress.ip_address(event['ip'])
    return event.get('user_agent') == 'HA-Guardian-D01-Test' and any(ip.version == n.version and ip in n for n in DOC_NETS)

DOC_NETS = tuple(ipaddress.ip_network(s) for s in ('192.0.2.0/24','198.51.100.0/24','203.0.113.0/24','2001:db8::/32'))

def parse_feed(name, raw):
    if len(raw.encode('utf-8')) > MAX_BYTES:
        raise ValueError('oversize')
    family = FEEDS[name][2]
    nets = set()
    metadata = None
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if family:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError('invalid row')
            if 'cidr' not in row:
                if 'timestamp' not in row or 'copyright' not in row or metadata is not None:
                    raise ValueError('invalid metadata')
                metadata = row
                continue
            value = row['cidr']
        else:
            value = line.split('#',1)[0].strip()
            if name == 'dshield':
                if value.startswith(';'): continue
                fields = value.split()
                if len(fields) < 3: raise ValueError('invalid DShield row')
                value = fields[0] + '/' + fields[2]
            if name in ('blocklist_de','emerging_threats','feodo') and '/' in value:
                raise ValueError('expected exact IP')
        net = ipaddress.ip_network(value, strict=True)
        if family and net.version != family:
            raise ValueError('wrong family')
        if net.prefixlen == 0 or (net.prefixlen < (8 if net.version == 4 else 16) and net.network_address.is_global and not net.network_address.is_multicast):
            raise ValueError('overbroad range')
        nets.add(net)
        if len(nets) > FEED_NETWORK_LIMITS.get(name, MAX_NETWORKS):
            raise ValueError('network limit exceeded')
    if not nets or (family and metadata is None):
        raise ValueError('empty or incomplete feed')
    return sorted(nets, key=lambda n:(n.version,int(n.network_address),n.prefixlen))

class Index:
    def __init__(self, networks):
        self.ranges = {}
        for family in (4,6):
            collapsed = list(ipaddress.collapse_addresses(n for n in networks if n.version == family))
            self.ranges[family] = ([int(n.network_address) for n in collapsed], [int(n.broadcast_address) for n in collapsed])
    def contains(self, value):
        ip = public_ip(value)
        if ip is None:
            return False
        starts, ends = self.ranges[ip.version]
        i = bisect_right(starts,int(ip))-1
        return i >= 0 and int(ip) <= ends[i]
