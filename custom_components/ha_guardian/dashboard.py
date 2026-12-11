"""Administrator-only, bounded dashboard read models. No enforcement changes."""
from collections import Counter
from datetime import datetime
import time
from .intelligence import FEEDS, OPTIONAL_FEEDS, parse_feed, synthetic
from .policy import decide


def overview(g, now=None, full_hits=False):
    now = time.time() if now is None else now
    events = []
    for e in g.events:
        try:
            if synthetic(e) or e.get('test_event') or e.get('synthetic'): continue
            stamp = datetime.fromisoformat(e['time']).timestamp()
            if 0 <= now-stamp < 86400: events.append((e, stamp))
        except (ValueError, KeyError, TypeError): continue
    bins = {k:[0]*24 for k in ('detections','public','applied')}
    counts = Counter()
    for e, stamp in events:
        slot = 23-int((now-stamp)//3600)
        bins['detections'][slot]+=1
        if e['public']:
            bins['public'][slot]+=1
            counts[e['ip']]+=1
    for row in g.auto.audit:
        age=now-row['time']
        if 0<=age<86400 and row['result']=='applied': bins['applied'][23-int(age//3600)]+=1
    hits={name:[] for name in (*FEEDS,'abuseipdb')}
    for ip,n in counts.most_common():
        for name in g.threat.matching(ip, include_optional=True):
            hits[name].append({'ip':ip,'hits':n})
        cached=g.threat.cache.get(ip,{})
        rep=cached.get('data')
        if g.threat.key and 0<=now-cached.get('time',0)<86400 and rep:
            settings=g.auto.production.settings
            if decide(ip,{},reputation=rep,now=now,confidence=settings['confidence'],reports=settings['reports'],age_days=settings['age_days'])[0]=='would_block_reputation':
                hits['abuseipdb'].append({'ip':ip,'hits':n,'score':rep['score'],'reports':rep['reports']})
    return {'metrics':g.metrics(),'series':bins,'hits':{k:v if full_hits else v[:5] for k,v in hits.items()},'hit_counts':{k:len(v) for k,v in hits.items()},'optional_enabled':sorted(g.threat.optional_enabled),'durations':{'reputation_seconds':g.auto.rep_seconds,'feed_seconds':g.auto.feed_seconds},'recent':[{'ip':e['ip'],'time':e['time'],'path':e['path']} for e,_ in events[-50:]][::-1], 'audit':g.auto.audit[-50:][::-1], 'time':now}


def feed_page(name, raw, query, offset, limit):
    rows=[str(n) for n in parse_feed(name,raw)]
    if query: rows=[r for r in rows if query.casefold() in r.casefold()]
    return {'entries':rows[offset:offset+limit],'total':len(rows),'offset':offset}
