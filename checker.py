import base64, json, re, copy
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.parse import urlsplit, unquote, quote, parse_qs

SOURCE = 'https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_base64_Sub.txt'
# Separate public feed for mobile allow-list conditions.
WHITELIST_SOURCE = 'https://raw.githubusercontent.com/splatedk-web/vless-splate-configs-country/refs/heads/main/subscriptions/whitelist.txt'
# Общий пул с замерами пропускной способности.
SPEED_SOURCE = 'https://raw.githubusercontent.com/splatedk-web/vless-splate-configs-country/refs/heads/main/subscriptions/vless.txt'
WHITELIST_COUNT = 5
GAMING_CANDIDATES = 3
FAST_PING = 150
AUTO_CANDIDATES = 5
CHECK_URL = 'https://cp.cloudflare.com/generate_204'
FLAG = re.compile(r'[\U0001F1E6-\U0001F1FF]{2}')
PING = re.compile(r'(\d+(?:[.,]\d+)?)\s*(?:ms|мс)\b', re.I)

def fetch(url):
    with urlopen(Request(url, headers={'Accept':'application/json','User-Agent':'VPN-Subscription-Updater'}), timeout=20) as r:
        data = r.read(10000001)
    if len(data)>10000000: raise ValueError('Слишком большой ответ источника')
    return data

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

def profile(title,proxies):
    return {'remarks':title,'log':{'loglevel':'warning'},'inbounds':[{'tag':'socks-in','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':True}},{'tag':'http-in','listen':'127.0.0.1','port':10809,'protocol':'http','settings':{}}],'outbounds':copy.deepcopy(proxies)+[{'tag':'block','protocol':'blackhole','settings':{}}]}

def auto(proxies, title='🇪🇺 Автовыбор', limit=AUTO_CANDIDATES):
    # Отдельные теги и независимый пул для каждого профиля.
    chosen = copy.deepcopy(proxies[:limit])
    if not chosen:
        raise ValueError('Нет кандидатов для автовыбора')
    for i, proxy in enumerate(chosen, 1):
        proxy['tag'] = f'candidate-{i}'
    p = profile(title, chosen)
    p['burstObservatory'] = {
        'subjectSelector': ['candidate-'],
        'pingConfig': {
            'destination': CHECK_URL,
            'interval': '30s',
            'sampling': 1,
            'timeout': '4s'
        }
    }
    p['routing'] = {
        'domainStrategy': 'AsIs',
        'balancers': [{
            'tag': 'auto',
            'selector': ['candidate-'],
            'fallbackTag': chosen[0]['tag'],
            'strategy': {'type': 'leastPing'}
        }],
        'rules': [{'type': 'field', 'network': 'tcp,udp', 'balancerTag': 'auto'}]
    }
    return p

def read_feed(url):
    raw = fetch(url)
    plain = raw.decode('utf-8-sig')
    if not any(line.strip().startswith(('vless://', 'vmess://', 'trojan://', 'ss://'))
               for line in plain.splitlines()):
        plain = dec(raw)
    return plain.splitlines()


SPEED_PATTERN = re.compile(
    r'(\d+(?:[.,]\d+)?)\s*(Mbps|Mbit/s|Mb/s|Мбит/с|Gbps|Gbit/s|Гбит/с)(?![A-Za-zА-Яа-я])',
    re.IGNORECASE
)


def measured_speed(label):
    match = SPEED_PATTERN.search(label)
    if not match:
        return None
    speed = float(match[1].replace(',', '.'))
    if match[2].lower() in {'gbps', 'gbit/s', 'гбит/с'}:
        speed *= 1000
    return speed if 0 < speed < 1000000 else None


def speed_profile(normal_uris):
    # Дополнительный источник публикует замеры скорости, а не только пинг.
    # Не выдаём пинг за пропускную способность.
    candidates = []
    try:
        extra_uris = read_feed(SPEED_SOURCE)
    except Exception as error:
        print('Источник скорости недоступен:', type(error).__name__)
        extra_uris = []

    for uri in list(normal_uris) + extra_uris:
        uri = uri.strip()
        if not uri.startswith(('vless://', 'vmess://', 'trojan://')):
            continue
        try:
            label = name(uri)
            if re.search(r'\bTCP\b', label, re.I):
                continue
            mbps = measured_speed(label)
            if mbps is None:
                continue
            p = PING.search(label)
            ms = float(p[1].replace(',', '.')) if p else float('inf')
            host, port, o = outbound(uri)
            candidates.append((-mbps, ms, host.lower(), port, uri, o))
        except (ValueError, TypeError, KeyError, AttributeError):
            continue

    if not candidates:
        print('Замеры скорости отсутствуют; скоростной профиль не создан.')
        return None

    neg_speed, ms, _, _, _, o = min(candidates, key=lambda x: x[:5])
    o['tag'] = 'speed-1'
    print(f'🚀 Высокая скорость: {-neg_speed:g} Мбит/с (данные источника)')
    return profile('🚀 Высокая скорость', [o])


def whitelist_profiles():
    """Rank source-validated candidates; no extra network probes."""
    candidates = []
    for uri in read_feed(WHITELIST_SOURCE):
        uri = uri.strip()
        if not uri.startswith(('vless://', 'vmess://', 'trojan://')):
            continue
        try:
            label = name(uri)
            # The provider explicitly marks port-only tests with TCP.
            if re.search(r'\bTCP\b', label, re.I):
                continue
            ping = PING.search(label)
            if not ping:
                continue
            ms = float(ping[1].replace(',', '.'))
            if not 0 < ms < 10000:
                continue
            speed = re.search(r'(\d+(?:[.,]\d+)?)\s*(?:Mbps|Mbit/s|Мбит/с)', label, re.I)
            mbps = float(speed[1].replace(',', '.')) if speed else 0.0
            host, port, o = outbound(uri)
            candidates.append((ms, -mbps, host.lower().rstrip('.'), port, uri, o))
        except (ValueError, TypeError, KeyError, AttributeError):
            continue

    chosen = []
    hosts = set()
    for ms, neg_speed, host, port, uri, o in sorted(
        candidates, key=lambda x: (x[0], x[1], x[2], x[3], x[4])
    ):
        if host in hosts:
            continue
        hosts.add(host)
        i = len(chosen) + 1
        title = f'🇷🇺 БС №{i}'
        o['tag'] = f'wl-{i}'
        chosen.append((profile(title, [o]), rename(uri, title)))
        print(f'{title}: {ms:g} мс (источник БС)')
        if len(chosen) == WHITELIST_COUNT:
            break
    return chosen


def main():
    from babel import Locale
    ru=Locale.parse('ru').territories
    groups={}
    normal_uris = read_feed(SOURCE)
    for uri in normal_uris:
        uri=uri.strip()
        try:
            label=name(uri); f=FLAG.search(label); p=PING.search(label)
            if not f or not p: continue
            ms=float(p[1].replace(',','.'))
            if ms<=0: continue
            host,port,o=outbound(uri); groups.setdefault(f[0],[]).append((ms,uri,host,port,o))
        except (ValueError,TypeError,KeyError,AttributeError): continue
    if not groups: raise RuntimeError('Нет подходящих конфигураций')
    winners=[]
    for f,g in groups.items():
        ms,uri,host,port,o=min(g,key=lambda x:x[0])
        winners.append((ms,f,uri,o))
    profiles=[]; proxies=[]; backup=[]
    for i,(ms,f,uri,o) in enumerate(sorted(winners,key=lambda x:x[0])):
        code=''.join(chr(ord(c)-0x1f1e6+65) for c in f); title=f+' '+('⚡ ' if ms<=FAST_PING else '')+ru.get(code,code)
        o['tag']=f'proxy-{i}'; proxies.append(o); profiles.append(profile(title,[o])); backup.append(rename(uri,title)); print(title,ms,'мс (источник)')
    # Keep ordinary country selection and its automatic balancer independent.
    profiles.insert(0, auto(proxies))
    profiles.insert(1, auto(proxies, '🎮 Игровой режим', GAMING_CANDIDATES))
    speed = speed_profile(normal_uris)
    if speed is not None:
        profiles.insert(2, speed)
    try:
        extra = whitelist_profiles()
    except Exception as error:
        print('Источник БС недоступен:', type(error).__name__)
        extra = []
    # Place whitelist entries after all ordinary countries.
    if extra:
        profiles.append(auto(
            [p['outbounds'][0] for p, _ in extra],
            '🇪🇺 📡 Глушилки', WHITELIST_COUNT
        ))
    profiles.extend(p for p, _ in extra)
    backup.extend(u for _, u in extra)
    print('Серверы БС:', len(extra), '/', WHITELIST_COUNT)
    Path('subscription.txt').write_text(json.dumps(profiles,ensure_ascii=False,indent=2),encoding='utf-8')
    Path('backup.txt').write_text(enc('\n'.join(backup)),encoding='utf-8')
    print('Стран:',len(winners))

if __name__=='__main__': main()
