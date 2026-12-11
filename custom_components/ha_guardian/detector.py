"""Pure parser; never retains query strings or credentials."""
import ipaddress
import re
from urllib.parse import urlsplit

PATTERN = re.compile(r"(?:Login attempt or request with invalid authentication from) (.+?)\. Requested URL: '([^']*)'\. \((.*)\)$")

def parse(data):
    if data.get('name') != 'homeassistant.components.http.ban':
        return None
    messages = data.get('message', [])
    if isinstance(messages, str):
        messages = [messages]
    if not isinstance(messages, (list, tuple)):
        return None
    for message in messages:
        if not isinstance(message, str):
            continue
        match = PATTERN.search(message.strip())
        if not match:
            continue
        host, url, agent = match.groups()
        candidate = host.rsplit(' (', 1)[-1].rstrip(')').strip('[]')
        try:
            ip = ipaddress.ip_address(candidate)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            path = urlsplit(url).path
        except ValueError:
            continue
        # Retain only known endpoint paths; arbitrary paths may contain secrets.
        path = path if path in ('/api/config','/api/websocket','/auth/token','/auth/login_flow') else '[other]'
        return {'ip': str(ip), 'public': ip.is_global, 'family': ip.version, 'path': path, 'user_agent': ''.join(c for c in agent[:256] if c.isprintable())}
    return None
