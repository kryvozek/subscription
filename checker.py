#!/usr/bin/env python3
import os, re, sys, json, time, base64, socket, ssl, urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

SOURCES_FILE   = "sources.txt"
OUTPUT_FILE    = "subscription.txt"
MAX_WORKERS    = 20
TLS_TIMEOUT    = 6
CHECKHOST_NODES = "ru1.node.check-host.net,ru2.node.check-host.net,ru3.node.check-host.net,ru4.node.check-host.net"
CHECKHOST_POLL = 15
CHECKHOST_MAX_WAIT = 40

FLAG_RE = re.compile(r'([\U0001F1E6-\U0001F1FF]{2})')

def log(m): print(f"[{time.strftime('%H:%M:%S')}] {m}", flush=True)

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read().decode("utf-8", errors="ignore")

def flag_of(name):
    m = FLAG_RE.search(name or "")
    return m.group(1) if m else "UNK"

def frag(raw):
    return urllib.parse.unquote(raw.split("#",1)[1]) if "#" in raw else ""

def parse_vless(raw):
    u = urllib.parse.urlparse(raw); q = urllib.parse.parse_qs(u.query)
    sni = (q.get("sni") or q.get("host") or [u.hostname])[0]
    n = frag(raw)
    return {"raw":raw,"proto":"vless","host":u.hostname,"port":u.port or 443,
            "sni":sni or u.hostname,"flag":flag_of(n),"name":n}

def parse_trojan(raw):
    u = urllib.parse.urlparse(raw); q = urllib.parse.parse_qs(u.query)
    sni = (q.get("sni") or q.get("host") or [u.hostname])[0]
    n = frag(raw)
    return {"raw":raw,"proto":"trojan","host":u.hostname,"port":u.port or 443,
            "sni":sni or u.hostname,"flag":flag_of(n),"name":n}

def parse_vmess(raw):
    b64 = raw[len("vmess://"):].split("?")[0]
    b64 += "=" * (-len(b64) % 4)
    d = json.loads(base64.b64decode(b64).decode("utf-8","ignore"))
    n = d.get("ps","")
    return {"raw":raw,"proto":"vmess","host":d.get("add"),"port":int(d.get("port",443)),
            "sni":d.get("sni") or d.get("host") or d.get("add"),
            "flag":flag_of(n),"name":n}

def parse_all(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        try:
            if   line.startswith("vless://"):  out.append(parse_vless(line))
            elif line.startswith("trojan://"): out.append(parse_trojan(line))
            elif line.startswith("vmess://"):  out.append(parse_vmess(line))
        except Exception: pass
    return out

def tls_ok(cfg):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((cfg["host"], cfg["port"]), timeout=TLS_TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=cfg["sni"]):
                return True
    except Exception:
        return False

def checkhost_ru(host):
    """Возвращает True, если хотя бы одна RU-нода check-host.net достучалась по TCP."""
    try:
        url = "https://check-host.net/check-tcp?host=%s&max_nodes=6" % urllib.parse.quote(host)
        req = urllib.request.Request(url, headers={
            "Accept": "application/json", "User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read())
        rid = data.get("request_id")
        if not rid: return False
        nodes = list(data.get("nodes", {}).keys())
        ru_nodes = [n for n in nodes if n.startswith("ru")]
        if not ru_nodes: return False

        deadline = time.time() + CHECKHOST_MAX_WAIT
        while time.time() < deadline:
            time.sleep(CHECKHOST_POLL)
            with urllib.request.urlopen(
                f"https://check-host.net/check-result/{rid}",
                timeout=15) as r:
                res = json.loads(r.read())
            ok = 0
            for n in ru_nodes:
                v = res.get(n)
                if v and isinstance(v, list) and v[0]:
                    ok += 1
            if ok >= 1:
                return True
            # если все ru-ноды уже отчитались и все fail — выходим
            done = sum(1 for n in ru_nodes if res.get(n) is not None)
            if done == len(ru_nodes) and ok == 0:
                return False
        return False
    except Exception as e:
        log(f"  checkhost err {host}: {e}")
        return False

def check_one(cfg):
    if not tls_ok(cfg):
        return cfg, False, "tls"
    if not checkhost_ru(cfg["host"]):
        return cfg, False, "ru"
    return cfg, True, None

def main():
    if not os.path.exists(SOURCES_FILE):
        log("sources.txt missing"); sys.exit(1)

    urls = [l.strip() for l in open(SOURCES_FILE) if l.strip() and not l.startswith("#")]
    cfgs = []
    for u in urls:
        try:
            log(f"fetch {u}")
            cfgs += parse_all(fetch(u))
        except Exception as e:
            log(f"  fail: {e}")

    # дедуп по (host, port)
    seen = set(); uniq = []
    for c in cfgs:
        k = (c["host"], c["port"])
        if k in seen: continue
        seen.add(k); uniq.append(c)
    log(f"unique configs: {len(uniq)}")

    good = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = [ex.submit(check_one, c) for c in uniq]
        for i, f in enumerate(as_completed(futs), 1):
            cfg, ok, err = f.result()
            if ok:
                log(f"[{i}/{len(uniq)}] OK  {cfg['flag']} {cfg['host']}:{cfg['port']}")
                good.append(cfg)
            else:
                log(f"[{i}/{len(uniq)}] --  {cfg['flag']} {cfg['host']} ({err})")

    # по одному на флаг
    by_flag = {}
    for c in good:
        by_flag.setdefault(c["flag"], []).append(c)
    chosen = [v[0] for v in by_flag.values()]
    log(f"chosen: {len(chosen)}")

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write("# profile-title: RUS-WORKING\n")
        f.write("# profile-update-interval: 1\n")
        f.write(f"# generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}\n")
        f.write(f"# count: {len(chosen)}\n")
        for c in chosen:
            f.write(c["raw"] + "\n")
    log(f"wrote {OUTPUT_FILE} ({len(chosen)} configs)")

if __name__ == "__main__":
    main()
