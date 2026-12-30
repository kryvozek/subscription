#!/usr/bin/env python3
import os, re, sys, json, time, base64, socket, ssl, urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

SOURCES_FILE    = "sources.txt"
OUTPUT_FILE     = "subscription.txt"
MAX_WORKERS     = 20
TLS_TIMEOUT     = 5
GP_API          = "https://api.globalping.io/v1/measurements"
GP_POLL_SEC     = 3
GP_MAX_WAIT     = 30
GP_RU_MIN_OK    = 1     # хотя бы 1 RU-проба должна пройти
GP_LOCATIONS    = [{"country": "RU", "limit": 3}]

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

def _sni(q, host):
    v = (q.get("sni") or q.get("host") or [None])[0]
    return v or host

def parse_vless(raw):
    u = urllib.parse.urlparse(raw); q = urllib.parse.parse_qs(u.query)
    n = frag(raw)
    return {"raw":raw,"proto":"vless","host":u.hostname,"port":u.port or 443,
            "sni":_sni(q, u.hostname),"flag":flag_of(n),"name":n}

def parse_trojan(raw):
    u = urllib.parse.urlparse(raw); q = urllib.parse.parse_qs(u.query)
    n = frag(raw)
    return {"raw":raw,"proto":"trojan","host":u.hostname,"port":u.port or 443,
            "sni":_sni(q, u.hostname),"flag":flag_of(n),"name":n}

def parse_vmess(raw):
    b64 = raw[len("vmess://"):].split("?")[0]
    b64 += "=" * (-len(b64) % 4)
    d = json.loads(base64.b64decode(b64).decode("utf-8","ignore"))
    n = d.get("ps","")
    host = d.get("add") or ""
    return {"raw":raw,"proto":"vmess","host":host,"port":int(d.get("port",443)),
            "sni":d.get("sni") or d.get("host") or host,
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
        except Exception:
            continue
    return out

def tls_ok(cfg):
    host, port, sni = cfg.get("host"), cfg.get("port"), cfg.get("sni")
    if not host or not port:
        return False
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=TLS_TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=sni or host):
                return True
    except Exception:
        return False

# ---------- Globalping ----------

def gp_submit(host, measure_type="ping"):
    payload = {
        "type": measure_type,
        "target": host,
        "locations": GP_LOCATIONS,
        "options": {"packets": 2, "timeout": 4000} if measure_type == "ping" else {},
    }
    req = urllib.request.Request(
        GP_API,
        data=json.dumps(payload).encode(),
        headers={"Content-Type":"application/json","User-Agent":"vpn-checker/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())["id"]

def gp_poll(mid):
    deadline = time.time() + GP_MAX_WAIT
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{GP_API}/{mid}", timeout=15) as r:
                last = json.loads(r.read())
        except Exception:
            time.sleep(GP_POLL_SEC); continue
        if last.get("status") in ("finished","failed"):
            break
        time.sleep(GP_POLL_SEC)
    return last or {}

def gp_ru_ok(host):
    """Возвращает (status, latency):
       status='ok'   — хотя бы одна RU-проба прошла
       status='fail' — RU-пробы были, но все упали
       status='err'  — не удалось получить результат (не считаем провалом)
    """
    try:
        mid = gp_submit(host, "ping")
    except Exception as e:
        log(f"  gp submit err {host}: {e}")
        return "err", None
    res = gp_poll(mid)
    probes = res.get("results") or []
    ru_seen, ru_ok, lats = 0, 0, []
    for p in probes:
        pr = p.get("probe") or {}
        if pr.get("country") != "RU":
            continue
        ru_seen += 1
        r = p.get("result") or {}
        if r.get("status") == "finished":
            avg = (r.get("stats") or {}).get("avg")
            if avg is not None:
                ru_ok += 1; lats.append(avg)
    if ru_ok >= GP_RU_MIN_OK:
        return "ok", (sum(lats)/len(lats) if lats else None)
    if ru_seen > 0:
        return "fail", None
    return "err", None

# ---------- Основной цикл ----------

def check_one(cfg):
    if not tls_ok(cfg):
        return cfg, "dead", None
    st, lat = gp_ru_ok(cfg["host"])
    return cfg, st, lat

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
            log(f"  fetch fail: {e}")

    # дедуп по (host, port, sni)
    seen, uniq = set(), []
    for c in cfgs:
        k = (c["host"], c["port"], c["sni"])
        if k in seen: continue
        seen.add(k); uniq.append(c)
    log(f"unique configs: {len(uniq)}")

    # Параллельная проверка. Globalping-friendly: сначала TLS-префильтр,
    # затем RU-проба. Чтобы не забить API, ограничим частоту submit'ов.
    alive_ru, alive_local = [], []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = [ex.submit(check_one, c) for c in uniq]
        for i, f in enumerate(as_completed(futs), 1):
            cfg, st, lat = f.result()
            if st == "ok":
                log(f"[{i}/{len(uniq)}] RU-OK  {cfg['flag']} {cfg['host']} lat={lat and round(lat)}ms")
                alive_ru.append((lat if lat is not None else 99999, cfg))
            elif st == "err":
                log(f"[{i}/{len(uniq)}] ALIVE  {cfg['flag']} {cfg['host']} (gp err, keep as fallback)")
                alive_local.append(cfg)
            elif st == "fail":
                log(f"[{i}/{len(uniq)}] BLOCK  {cfg['flag']} {cfg['host']} (RU probes failed)")
            else:
                log(f"[{i}/{len(uniq)}] dead   {cfg['flag']} {cfg['host']}")

    # Сортируем RU-OK по латентности; fallback-локальные — в конец
    alive_ru.sort(key=lambda x: x[0])
    chosen = [c for _, c in alive_ru] + alive_local

    log(f"chosen total: {len(chosen)} (ru_ok={len(alive_ru)}, fallback={len(alive_local)})")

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
