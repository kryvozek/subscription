"""Bounded local conversion of untrusted subscription links. Never resolves or dials a host.

Supported dialects: v2rayN's base64 JSON VMess, VMess AEAD/VLESS share links,
and Trojan URIs; native Xray RAW/TCP, WS, gRPC, HTTPUpgrade and XHTTP. Unknown
connection settings are rejected, not removed from an otherwise "working" link.
Share-link specification: https://github.com/XTLS/Xray-core/discussions/716
"""
import base64
import copy
import hashlib
import ipaddress
import json
import re
import uuid
from urllib.parse import quote, unquote, urlsplit

LIMIT = 10_000_000
URI_LIMIT = 65536
SCHEMES = ('vless://', 'trojan://', 'vmess://')
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
_PCT = re.compile(r'%(?![0-9a-fA-F]{2})')
# Common published presets and explicitly supported current named variants.
# Never erase an unknown fingerprint: one invalid TLS field breaks the entire
# multi-outbound client profile. See Xray v26.12.22 transport/internet/tls.
_FINGERPRINTS = frozenset({
    'chrome','firefox','safari','ios','android','edge','qq','360','random',
    'randomized','randomizednoalpn','hellochrome_auto','hellofirefox_auto',
    'helloios_auto','hellosafari_auto','helloedge_auto','helloandroid_11_okhttp',
    'hellofirefox_148','hellochrome_131','hellochrome_133','hellochrome_155','hellosafari_26_3',
})


def fail(message):
    raise ValueError(message)


def dec(data):
    if not isinstance(data, (bytes, str)) or len(data) > LIMIT:
        fail('Invalid base64 length')
    try:
        raw = data.encode('ascii') if isinstance(data, str) else data
        compact = b''.join(raw.split())
        return base64.b64decode(compact + b'=' * (-len(compact) % 4),
                                altchars=b'-_', validate=True).decode('utf-8-sig')
    except (ValueError, UnicodeError):
        raise ValueError('Invalid base64 subscription') from None


def enc(text):
    return base64.b64encode(text.encode('utf-8')).decode('ascii')


def parse_feed(raw):
    if not isinstance(raw, (bytes, str)) or len(raw) > LIMIT:
        fail('Invalid feed size')
    try:
        plain = raw.decode('utf-8-sig') if isinstance(raw, bytes) else raw.lstrip('\ufeff')
    except UnicodeError:
        raise ValueError('Invalid feed encoding') from None
    if not any('://' in line for line in plain.splitlines()):
        plain = dec(plain)
    return [s for line in plain.splitlines()
            if 0 < len(line) <= URI_LIMIT and (s := line.strip()).startswith(SCHEMES)]


def _text(x, maxlen=4096, empty=False):
    if not isinstance(x, str) or len(x) > maxlen or (not x and not empty):
        fail('Invalid string')
    if any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in x):
        fail('Invalid control character')
    return x


def _unquote(x):
    if _PCT.search(x):
        fail('Invalid percent encoding')
    try:
        return unquote(x, errors='strict')
    except UnicodeError:
        raise ValueError('Invalid percent encoding') from None


def _dict(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail('Duplicate field')
        result[key] = value
    return result


def _object(s):
    try:
        obj = json.loads(s, object_pairs_hook=_dict, parse_constant=lambda _: fail('Invalid number'))
        if isinstance(obj, dict):
            return obj
    except (ValueError, RecursionError):
        pass
    fail('Invalid JSON object')


def _legacy(uri):
    return uri.startswith('vmess://') and '@' not in uri[8:].split('#', 1)[0]


def name(uri):
    _text(uri, URI_LIMIT)
    if _legacy(uri):
        label = unquote(_text(_object(dec(uri[8:].split('#', 1)[0])).get('ps', ''), 4096, empty=True))
    else:
        label = unquote(uri.partition('#')[2])
    return _text(label, 4096, empty=True)


def rename(uri, title):
    _text(uri, URI_LIMIT)
    _text(title, 4096)
    if _legacy(uri):
        data = _object(dec(uri[8:].split('#', 1)[0]))
        data['ps'] = title
        return 'vmess://' + enc(json.dumps(data, ensure_ascii=False, separators=(',', ':')))
    return uri.partition('#')[0] + '#' + quote(title, safe='')


def _port(raw):
    if type(raw) not in (str, int) or not re.fullmatch(r'[0-9]{1,5}', str(raw)):
        fail('Invalid endpoint port')
    n = int(raw)
    if not 1 <= n <= 65535:
        fail('Invalid endpoint port')
    return n


def _host(raw):
    """Reject syntactically local/special addresses. This is not a DNS/rebinding check."""
    raw = _text(raw, 254).lower()
    if raw.startswith('[') and raw.endswith(']') and ':' in raw:
        raw = raw[1:-1]
    if any(c in raw for c in '%@/#?\\ '):
        fail('Invalid hostname')
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        try:
            dns = raw.encode('idna').decode('ascii').lower().removesuffix('.')
        except UnicodeError:
            raise ValueError('Invalid hostname') from None
        parts = dns.split('.')
        if (len(parts) < 2 or len(dns) > 253 or not all(_LABEL.fullmatch(s) for s in parts)
            or re.fullmatch(r'(?:0x[0-9a-f]+|[0-9]+)', parts[-1])
            or parts[-1] in {'local', 'localhost', 'home', 'lan', 'internal', 'localdomain', 'onion'}
            or dns == 'home.arpa' or dns.endswith('.home.arpa')):
            fail('Invalid or local hostname')
        return dns
    mapped = getattr(addr, 'ipv4_mapped', None)
    if mapped is not None:
        addr = mapped
    if not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        fail('Non-public address')
    return str(addr)


def _authority(s):
    _text(s, 260)
    if any(c in s for c in '/?#@\\% ') or s.endswith(':'):
        fail('Invalid HTTP authority')
    p = urlsplit('//' + s)
    h = _host(p.hostname)
    if ':' in h:
        h = '[' + h + ']'
    return h + (':' + str(_port(p.port)) if p.port is not None else '')


def _path(s):
    if not _text(s, 8192).startswith('/') or s.startswith('//') or '\\' in s or ' ' in s:
        fail('Invalid HTTP path')
    return s


def _id(s):
    s = _text(s, 64)
    if re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', s):
        return str(uuid.UUID(s))
    if len(s.encode('utf-8')) > 30:
        fail('Invalid user identifier')
    return s


def _query(query):
    if not query:
        return {}
    fields = query.split('&')
    if len(fields) > 64:
        fail('Too many parameters')
    pairs = []
    for field in fields:
        if not field:
            continue
        key, sep, value = field.partition('=')
        if not sep:
            fail('Invalid parameter')
        pairs.append((_text(_unquote(key), 64), _text(_unquote(value), 16384, empty=True)))
    return _dict(pairs)


def _legacy_fields(uri):
    d = _object(dec(uri[8:].split('#', 1)[0]))
    allowed = {'v','ps','add','port','id','aid','scy','net','type','tls','host','sni','alpn',
               'fp','path','serviceName','authority','mode','allowInsecure','insecure',
               'pbk','sid','spx','extra'}
    if set(d) - allowed:
        fail('Unsupported VMess option')
    aid = d.get('aid') or 0
    if str(aid) != '0':
        fail('Legacy VMess authentication is not supported')
    net = d.get('net') or 'tcp'
    q = {k: _text(d[k], 16384, empty=True) for k in ('host','sni','alpn','fp','path',
         'serviceName','authority','mode','pbk','sid','spx','extra') if d.get(k)}
    q.update(type=net, security=d.get('tls') or 'none', encryption=d.get('scy') or 'auto')
    for key in ('allowInsecure','insecure'):
        if key in d:
            q[key] = str(d[key]).lower()
    header = d.get('type') or 'none'
    if net == 'grpc':
        # v2rayN stores the gRPC service/authority/mode in path/host/type.
        for old, new in (('path','serviceName'),('host','authority')):
            if old in q:
                old_value = q.pop(old)
                if new in q and q[new] != old_value:
                    fail('Conflicting gRPC settings')
                q[new] = old_value
        if header not in ('none',''):
            if 'mode' in q and q['mode'] != header:
                fail('Conflicting gRPC mode')
            q['mode'] = header
    elif header not in ('none',''):
        q['headerType'] = header
    return _host(d.get('add')), _port(d.get('port')), _id(d.get('id')), q


def _extra(raw):
    # No nested downloadSettings (another dial target), socket options, unbounded
    # buffers or arbitrary headers. Unsupported profiles are omitted as a whole.
    obj = _object(raw)
    for k, v in obj.items():
        if k in ('noGRPCHeader','noSSEHeader') and type(v) is bool:
            continue
        if k == 'xPaddingBytes' and type(v) in (str,int):
            m = re.fullmatch(r'([0-9]{1,4})(?:-([0-9]{1,4}))?', str(v))
            if m and int(m[1]) <= int(m[2] or m[1]) <= 4096:
                continue
        fail('Unsupported XHTTP extension')
    return obj


def _parse(uri):
    _text(uri, URI_LIMIT)
    if not uri.startswith(SCHEMES):
        fail('Unsupported protocol')
    scheme = uri.split(':', 1)[0]
    if _legacy(uri):
        host, port, user_id, q = _legacy_fields(uri)
    else:
        u = urlsplit(uri)
        if u.netloc.count('@') != 1 or u.password is not None or not u.username or u.path not in ('','/'):
            fail('Malformed link authority')
        host, port = _host(u.hostname), _port(u.port)
        user_id = _text(_unquote(u.username), 4096)
        q = _query(u.query)
    # Ignore only explicitly display-only metadata, never arbitrary settings.
    for k in ('remarks','ps'):
        q.pop(k, None)
    for k in ('allowInsecure','insecure','skip-cert-verify'):
        if k in q and str(q.pop(k)).lower() not in ('0','false'):
            fail('Unverified TLS is not supported')
    network = q.pop('type','tcp')
    network = {'raw':'tcp','splithttp':'xhttp'}.get(network, network)
    security = q.pop('security','tls' if scheme == 'trojan' else 'none')
    if security == 'reality' and network not in ('tcp','xhttp','grpc'):
        fail('Unsupported REALITY transport')
    if scheme == 'trojan':
        if security not in ('tls','reality'):
            fail('Trojan requires verified transport')
        settings = {'servers':[{'address':host,'port':port,'password':user_id}]}
    else:
        user = {'id':_id(user_id)}
        if scheme == 'vless':
            encryption = q.pop('encryption','none')
            if encryption != 'none':
                fail('Unsupported VLESS encryption')
            if security not in ('tls','reality'):
                fail('Public VLESS endpoints require verified transport')
            user['encryption'] = encryption
            flow = q.pop('flow','')
            if flow:
                if flow not in ('xtls-rprx-vision','xtls-rprx-vision-udp443') or network != 'tcp' or security not in ('tls','reality'):
                    fail('Unsupported VLESS flow')
                user['flow'] = flow
        else:
            crypt = q.pop('encryption','auto')
            if crypt not in ('auto','aes-128-gcm','chacha20-poly1305','none','zero'):
                fail('Unsupported VMess security')
            if security == 'none' and crypt in ('none','zero'):
                fail('Unprotected VMess transport')
            user.update(alterId=0, security=crypt)
        settings = {'vnext':[{'address':host,'port':port,'users':[user]}]}
    stream = {'network':network,'security':security}
    if security in ('tls','reality'):
        sni = _host(q.pop('sni', '') or host)
        fp = q.pop('fp','') or ('chrome' if security == 'reality' else '')
        fp = fp.lower()
        if fp and fp not in _FINGERPRINTS:
            fail('Unknown TLS fingerprint')
        if security == 'tls':
            t = {'serverName':sni, 'allowInsecure':False}
            if fp:
                t['fingerprint'] = fp
            alpn = q.pop('alpn','')
            if alpn:
                tokens = [x.strip() for x in alpn.split(',')]
                if len(tokens) > 8 or not all(re.fullmatch(r'[a-zA-Z0-9./_-]{1,64}', x) for x in tokens):
                    fail('Invalid ALPN list')
                t['alpn'] = tokens
            stream['tlsSettings'] = t
        else:
            pub = q.pop('pbk','')
            if not re.fullmatch(r'[A-Za-z0-9_-]{43}',pub) or len(base64.urlsafe_b64decode(pub+'=')) != 32:
                fail('Invalid REALITY credential')
            sid = q.pop('sid','').lower()
            if not re.fullmatch(r'(?:[a-f0-9]{2}){0,8}', sid):
                fail('Invalid short ID')
            spx = q.pop('spx','')
            stream['realitySettings'] = {'serverName':sni,'fingerprint':fp,'publicKey':pub,
                                         'shortId':sid,'spiderX':_path(spx) if spx else ''}
    elif security != 'none':
        fail('Unsupported transport security')
    header = q.pop('headerType','none') or 'none'
    if network == 'tcp':
        if header == 'http':
            paths = [_path(x) for x in (q.pop('path','') or '/').split(',')]
            hosts = [_authority(x) for x in q.pop('host','').split(',') if x]
            req = {'path':paths}
            if hosts:
                req['headers'] = {'Host':hosts}
            stream['tcpSettings'] = {'header':{'type':'http','request':req}}
        elif header != 'none':
            fail('Unsupported TCP header')
    elif header != 'none':
        fail('Unsupported transport header')
    elif network in ('ws','httpupgrade','xhttp'):
        val = q.pop('host','')
        authority = _authority(val) if val else ''
        cfg = {'path':_path(q.pop('path','') or '/')}
        if authority:
            cfg['host'] = authority
        if network == 'xhttp':
            mode = q.pop('mode','auto') or 'auto'
            if mode not in ('auto','packet-up','stream-up','stream-one'):
                fail('Invalid XHTTP mode')
            cfg['mode'] = mode
            extra = q.pop('extra','')
            if extra:
                cfg['extra'] = _extra(extra)
        stream[network+'Settings'] = cfg
    elif network == 'grpc':
        mode = q.pop('mode','gun') or 'gun'
        if mode not in ('gun','multi'):
            fail('Unsupported gRPC mode')
        cfg = {'serviceName':_text(q.pop('serviceName',''),1024, empty=True),'multiMode':mode=='multi'}
        authority = q.pop('authority','')
        if authority:
            cfg['authority'] = _authority(authority)
        stream['grpcSettings'] = cfg
    else:
        fail('Unsupported transport')
    if q:
        fail('Unexpected transport options')
    return host, port, {'tag':'proxy','protocol':scheme,'settings':settings,'streamSettings':stream}


def outbound(uri):
    # Library exceptions (notably urllib's port error) may echo input. Avoid
    # passing any untrusted URI, password or keys to logs or error handlers.
    try:
        return _parse(uri)
    except (ValueError, TypeError, UnicodeError, KeyError, AttributeError, RecursionError):
        raise ValueError('Malformed or unsupported proxy link') from None


def fingerprint(outbound):
    """Full normalized connection identity; display names and routing tags do not count."""
    canonical = _legacy_for_identity(outbound)
    data = {k:v for k,v in canonical.items() if k != 'tag'}
    raw = json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(raw.encode('ascii')).hexdigest()


def endpoint_key(outbound):
    settings = outbound['settings']
    item = settings if 'address' in settings else settings['servers' if outbound['protocol']=='trojan' else 'vnext'][0]
    return _host(item['address']), _port(item['port'])


def modernize_outbound(legacy):
    """Render a normalized single outbound for Xray 26.12.22's flat settings.

    Internal selection and feedback keys always use the pre-render connection.
    No share link, source ACL, or server configuration is changed.
    """
    result = copy.deepcopy(legacy)
    protocol = result['protocol']
    old = result['settings']
    if protocol == 'trojan':
        server, = old['servers']
        flat = server
    elif protocol in ('vless', 'vmess'):
        server, = old['vnext']
        user, = server['users']
        flat = dict(address=server['address'], port=server['port'], **user)
        if flat.pop('alterId', 0) != 0:
            fail('Legacy authentication is not supported')
    else:
        return result  # e.g. the block outbound has no server credentials.
    result['settings'] = flat
    stream = result['streamSettings']
    if 'tlsSettings' in stream:
        if stream['tlsSettings'].pop('allowInsecure', False) is not False:
            fail('Unverified TLS is not supported')
    if 'realitySettings' in stream:
        reality = stream['realitySettings']
        reality['password'] = reality.pop('publicKey')
    if stream.get('network') == 'tcp':
        stream['network'] = 'raw'
        if 'tcpSettings' in stream:
            stream['rawSettings'] = stream.pop('tcpSettings')
    return result


def _legacy_for_identity(outbound):
    """Inverse of modernize_outbound for emitted proxy profiles, not an arbitrary config importer."""
    protocol = outbound.get('protocol')
    if protocol not in ('vless','vmess','trojan') or 'address' not in outbound.get('settings', {}):
        return outbound
    result = copy.deepcopy(outbound)
    flat = result['settings']
    if protocol == 'trojan':
        result['settings'] = {'servers':[flat]}
    else:
        address, port = flat.pop('address'), flat.pop('port')
        if protocol == 'vmess':
            flat.setdefault('alterId',0)
        result['settings'] = {'vnext':[{'address':address,'port':port,'users':[flat]}]}
    stream = result['streamSettings']
    if 'tlsSettings' in stream:
        stream['tlsSettings'].setdefault('allowInsecure',False)
    if 'realitySettings' in stream:
        reality = stream['realitySettings']
        if 'password' in reality:
            reality['publicKey'] = reality.pop('password')
    if stream.get('network') == 'raw':
        stream['network'] = 'tcp'
        if 'rawSettings' in stream:
            stream['tcpSettings'] = stream.pop('rawSettings')
    return result
