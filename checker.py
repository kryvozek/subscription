import base64, json, re, time, socket, ipaddress, statistics, copy
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit, unquote, quote, parse_qs, urlencode

SOURCE = 'https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_base64_Sub.txt'
API = 'https://check-host.net'
FAST_PING = 150
MAX_CHECKS = 5
MAX_CANDIDATES = 3
CACHE_TTL = 21600
COOLDOWN = Path("check_cooldown.json")
API_GAP = 10
last_api = 0.0
AUTO_CANDIDATES = 5
CHECK_URL = 'https://cp.cloudflare.com/generate_204'
CACHE = Path('check_cache.json')
FLAG = re.compile(r'[\U0001F1E6-\U0001F1FF]{2}')
PING = re.compile(r'(\d+(?:[.,]\d+)?)\s*(?:ms|мс)\b', re.I)

def fetch(url):
    with urlopen(Request(url, headers={'Accept':'application/json','User-Agent':'VPN-Subscription-Updater'}), timeout=20) as r:
        data = r.read(10000001)
    if len(data)>10000000: raise ValueError('Response too large')
    return data

def api(path, params=None):
    global last_api
    time.sleep(max(0, API_GAP - (time.monotonic() - last_api)))
    last_api = time.monotonic()
    return json.loads(fetch(API+path+('?' + urlencode(params,doseq=True) if params else '')))

def dec(s):
    if isinstance(s,str): s=s.encode('ascii')
    s=b''.join(s.split()); return base64.b64decode(s+b'='*(-len(s)%4),altchars=b'-_',validate=True).decode('utf-8-sig')

def enc(s): return base64.b64encode(s.encode()).decode()

def name(uri):
    return unquote(str(json.loads(dec(uri[8:])).get('ps',''))) if uri.startswith('vmess://') else unquote(uri.partition('#')[2])

def rename(uri,title):
    if uri.startswith('vmess://'):
        d=json.loads(dec(uri[8:])); d['ps']=title; return 'vmess://'+enc(json.dumps(d,ensure_ascii=False))
    return uri.split('#',1)[0]+'#'+quote(title,safe='')

def outbound(uri):
    scheme=uri.split('://',1)[0]
    if scheme=='vmess':
        d=json.loads(dec(uri[8:])); host=str(d['add']); port=int(d['port'])
        q=dict(d); q.update(type=d.get('net') or 'tcp',security=d.get('tls') or 'none',headerType=d.get('type') or 'none',serviceName=d.get('path',''))
        settings={'vnext':[{'address':host,'port':port,'users':[{'id':d['id'],'alterId':int(d.get('aid') or 0),'security':d.get('scy') or 'auto'}]}]}
    elif scheme in ('vless','trojan'):
        u=urlsplit(uri); host=u.hostname; port=u.port
        if not u.username: raise ValueError('Missing credential')
        q={k:v[0] for k,v in parse_qs(u.query,keep_blank_values=True).items()}
        if scheme=='vless':
            user={'id':unquote(u.username),'encryption':q.get('encryption','none')}
            if q.get('flow'): user['flow']=q['flow']
            settings={'vnext':[{'address':host,'port':port,'users':[user]}]}
        else:
            q.setdefault('security','tls'); settings={'servers':[{'address':host,'port':port,'password':unquote(u.username)}]}
    else: raise ValueError('Unsupported protocol')
    if not host or not port or not 1<=port<=65535: raise ValueError('Invalid endpoint')
    network=q.get('type') or 'tcp'; security=q.get('security') or 'none'
    network={'raw':'tcp','splithttp':'xhttp'}.get(network,network)
    s={'network':network,'security':security}
    if security=='tls':
        t={'serverName':q.get('sni') or host,'allowInsecure':False}
        if q.get('fp'): t['fingerprint']=q['fp']
        if q.get('alpn'): t['alpn']=q['alpn'].split(',')
        s['tlsSettings']=t
    elif security=='reality':
        s['realitySettings']={'serverName':q.get('sni') or host,'fingerprint':q.get('fp') or 'chrome','publicKey':q['pbk'],'shortId':q.get('sid',''),'spiderX':q.get('spx','')}
    elif security!='none': raise ValueError('Unsupported security')
    if network=='ws':
        s['wsSettings']={'path':q.get('path') or '/','headers':{'Host':q['host']} if q.get('host') else {}}
    elif network=='grpc': s['grpcSettings']={'serviceName':q.get('serviceName',''),'multiMode':q.get('mode')=='multi'}
    elif network=='httpupgrade': s['httpupgradeSettings']={'host':q.get('host',''),'path':q.get('path') or '/'}
    elif network=='xhttp':
        s['xhttpSettings']={'host':q.get('host',''),'path':q.get('path') or '/','mode':q.get('mode') or 'auto'}
        if q.get('extra'): s['xhttpSettings']['extra']=json.loads(q['extra'])
    elif network!='tcp' or q.get('headerType','none') not in ('','none'): raise ValueError('Unsupported transport')
    return host,port,{'tag':'proxy','protocol':scheme,'settings':settings,'streamSettings':s}

def check(host,port,nodes):
    # Only public unicast endpoints; never probe private addresses.
    addresses=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global or ipaddress.ip_address(a[4][0]).is_multicast for a in addresses): return None
    target=f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    rid=api('/check-tcp',{'host':target,'node':nodes})['request_id']
    deadline=time.monotonic()+45; results={}
    while time.monotonic()<deadline:
        time.sleep(3); results=api('/check-result/'+rid)
        if all(results.get(n) is not None for n in nodes): break
    times=[float(x['time'])*1000 for n in nodes for x in (results.get(n) or []) if isinstance(x,dict) and isinstance(x.get('time'),(int,float)) and not x.get('error')]
    return round(statistics.median(times)) if times else None

def profile(title,proxies):
    return {'remarks':title,'log':{'loglevel':'warning'},'inbounds':[{'tag':'socks-in','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':True}},{'tag':'http-in','listen':'127.0.0.1','port':10809,'protocol':'http','settings':{}}],'outbounds':copy.deepcopy(proxies)+[{'tag':'block','protocol':'blackhole','settings':{}}]}

def auto(proxies):
    p=profile('⚡ Автовыбор',proxies[:AUTO_CANDIDATES]); p['burstObservatory']={'subjectSelector':['proxy-'],'pingConfig':{'destination':CHECK_URL,'interval':'30s','sampling':1,'timeout':'4s'}}
    p['routing']={'domainStrategy':'AsIs','balancers':[{'tag':'auto','selector':['proxy-'],'fallbackTag':proxies[0]['tag'],'strategy':{'type':'leastPing'}}],'rules':[{'type':'field','network':'tcp,udp','balancerTag':'auto'}]}; return p

def main():
    from babel import Locale
    ru=Locale.parse('ru').territories
    groups={}
    for uri in dec(fetch(SOURCE)).splitlines():
        uri=uri.strip()
        try:
            label=name(uri); f=FLAG.search(label); p=PING.search(label)
            if not f or not p: continue
            ms=float(p[1].replace(',','.'))
            if ms<=0: continue
            host,port,o=outbound(uri); groups.setdefault(f[0],[]).append((ms,uri,host,port,o))
        except (ValueError,TypeError,KeyError,AttributeError): continue
    if not groups: raise RuntimeError('No supported configurations')
    try:
        until = json.loads(COOLDOWN.read_text()).get('until', 0)
    except (OSError, ValueError):
        until = 0
    if time.time() < until:
        print('API cooldown active; previous subscription preserved')
        return
    nodes=sorted(n for n,v in api('/nodes/hosts')['nodes'].items() if v.get('location',[''])[0].lower()=='ru')[:2]
    if not nodes: raise RuntimeError('No Russian nodes')
    try: cache=json.loads(CACHE.read_text())
    except (OSError,ValueError): cache={}
    now=time.time(); cache={k:v for k,v in cache.items() if now-v['timestamp']<CACHE_TTL}
    # Round-robin across countries, prioritizing previously unchecked endpoints.
    candidates={f:sorted(g,key=lambda x:x[0])[:MAX_CANDIDATES] for f,g in groups.items()}
    checks=0
    for i in range(MAX_CANDIDATES):
        for f,g in sorted(candidates.items()):
            if i>=len(g): continue
            _,_,host,port,_=g[i]; key=json.dumps([host,port])
            if key in cache or checks>=MAX_CHECKS: continue
            checks+=1
            try: ms=check(host,port,nodes)
            except socket.gaierror: ms=None
            except (HTTPError, URLError, TimeoutError) as error:
                CACHE.write_text(json.dumps(cache,indent=2))
                raise error
            cache[key]={'timestamp':time.time(),'ping':ms}; time.sleep(2)
    CACHE.write_text(json.dumps(cache,indent=2))
    winners=[]
    for f,g in candidates.items():
        good=[]
        for source_ms,uri,host,port,o in g:
            ms=cache.get(json.dumps([host,port]),{}).get('ping')
            if ms is not None: good.append((ms,source_ms,uri,o))
        if good:
            ms,_,uri,o=min(good,key=lambda x:(x[0],x[1])); winners.append((ms,f,uri,o))
    if not winners:
        print('No reachable candidates; previous subscription preserved')
        return
    profiles=[]; proxies=[]; backup=[]
    for i,(ms,f,uri,o) in enumerate(sorted(winners,key=lambda x:x[0])):
        code=''.join(chr(ord(c)-0x1f1e6+65) for c in f); title=f+' '+('⚡ ' if ms<=FAST_PING else '')+ru.get(code,code)
        o['tag']=f'proxy-{i}'; proxies.append(o); profiles.append(profile(title,[o])); backup.append(rename(uri,title)); print(title,ms,'ms TCP')
    profiles.insert(0,auto(proxies))
    Path('subscription.txt').write_text(json.dumps(profiles,ensure_ascii=False,indent=2),encoding='utf-8')
    Path('backup.txt').write_text(enc('\n'.join(backup)),encoding='utf-8')
    print('Countries:',len(winners),'New checks:',checks)

if __name__=='__main__':
    try:
        main()
    except HTTPError as error:
        if error.code != 429:
            raise
        retry = error.headers.get('Retry-After', '') if error.headers else ''
        delay = 3600
        try:
            delay = max(delay, int(retry))
        except ValueError:
            try:
                delay = max(delay, parsedate_to_datetime(retry).timestamp()-time.time())
            except (ValueError, TypeError, OverflowError):
                pass
        COOLDOWN.write_text(json.dumps({'until':time.time()+delay}))
        print('HTTP 429: paused API requests; previous subscription preserved')

