
import base64
import copy
import json
import re
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.parse import urlsplit, unquote, quote, parse_qs

# ========== SETTINGS ==========

SOURCE = (
    "https://raw.githubusercontent.com/"
    "mrdevmohamed/v2ray-configs/main/"
    "All_Configs_base64_Sub.txt"
)

FAST_PING = 150
AUTO_CANDIDATES = 5
PROBE_TIMEOUT = "4s"
PROBE_INTERVAL = "30s"
CHECK_URL = "https://cp.cloudflare.com/generate_204"

COUNTRIES = {
    "FI": "Финляндия",
    "DE": "Германия",
    "NL": "Нидерланды",
    "US": "США",
    "GB": "Великобритания",
    "FR": "Франция",
    "AL": "Албания",
    "PL": "Польша",
    "SE": "Швеция",
    "CH": "Швейцария",
    "AT": "Австрия",
    "TR": "Турция",
    "JP": "Япония",
    "SG": "Сингапур",
    "CA": "Канада",
    "IT": "Италия",
    "ES": "Испания",
    "EE": "Эстония",
    "LV": "Латвия",
    "LT": "Литва",
    "CZ": "Чехия",
    "NO": "Норвегия",
    "DK": "Дания",
    "HK": "Гонконг",
    "KR": "Южная Корея",
    "AU": "Австралия",
    "RU": "Россия",
    "KZ": "Казахстан",
    "UA": "Украина",
    "RO": "Румыния",
    "BG": "Болгария",
    "HU": "Венгрия",
    "BE": "Бельгия",
    "IE": "Ирландия",
    "IL": "Израиль",
    "IN": "Индия",
    "ID": "Индонезия",
    "BR": "Бразилия",
    "AR": "Аргентина",
    "MX": "Мексика",
    "PT": "Португалия",
    "GR": "Греция",
    "CY": "Кипр",
    "MD": "Молдова",
    "RS": "Сербия",
    "SK": "Словакия",
    "SI": "Словения",
    "HR": "Хорватия",
    "IS": "Исландия",
    "LU": "Люксембург",
    "AE": "ОАЭ",
    "SA": "Саудовская Аравия",
    "TW": "Тайвань",
    "CN": "Китай",
    "VN": "Вьетнам",
    "TH": "Таиланд",
    "MY": "Малайзия",
    "NZ": "Новая Зеландия",
    "ZA": "ЮАР",
    "AM": "Армения",
    "GE": "Грузия",
    "UZ": "Узбекистан",
    "BY": "Беларусь",
    "AZ": "Азербайджан",
    "IR": "Иран",
    "EG": "Египет",
    "PH": "Филиппины",
    "CL": "Чили",
    "EU": "Европа",
}

FLAG_PATTERN = re.compile(
    r"[\U0001F1E6-\U0001F1FF]{2}"
)

PING_PATTERN = re.compile(
    r"(\d+(?:[.,]\d+)?)\s*(?:ms|мс)\b",
    re.IGNORECASE
)


def decode64(value):
    if isinstance(value, str):
        value = value.encode("ascii")

    value = b"".join(value.split())
    value += b"=" * (-len(value) % 4)

    return base64.b64decode(
        value, altchars=b"-_", validate=True
    ).decode("utf-8-sig")


def encode64(value):
    return base64.b64encode(
        value.encode("utf-8")
    ).decode("ascii")


def country_name(flag):
    code = "".join(
        chr(ord(c) - 0x1F1E6 + 65)
        for c in flag
    )

    return COUNTRIES.get(code, code)


def get_name(uri):
    if uri.startswith("vmess://"):
        data = json.loads(decode64(uri[8:]))
        return unquote(str(data.get("ps", "")))

    return unquote(uri.partition("#")[2])


def rename(uri, name):
    if uri.startswith("vmess://"):
        data = json.loads(decode64(uri[8:]))
        data["ps"] = name

        return "vmess://" + encode64(
            json.dumps(data, ensure_ascii=False)
        )

    return uri.split("#", 1)[0] + "#" + quote(
        name, safe=""
    )


def stream_settings(q, address):
    network = q.get("type", "tcp")

    if network == "raw":
        network = "tcp"

    security = q.get("security", "none")

    if security not in {"none", "tls", "reality"}:
        raise ValueError("Unsupported security")

    stream = {
        "network": network,
        "security": security
    }

    if security == "tls":
        tls = {
            "serverName": q.get("sni") or address,
            "allowInsecure": False
        }

        if q.get("fp"):
            tls["fingerprint"] = q["fp"]

        if q.get("alpn"):
            tls["alpn"] = q["alpn"].split(",")

        stream["tlsSettings"] = tls

    elif security == "reality":
        if not q.get("pbk"):
            raise ValueError("Missing public key")

        stream["realitySettings"] = {
            "serverName": q.get("sni") or address,
            "fingerprint": q.get("fp") or "chrome",
            "publicKey": q["pbk"],
            "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", "")
        }

    if network == "ws":
        ws = {"path": q.get("path") or "/"}

        if q.get("host"):
            ws["headers"] = {"Host": q["host"]}

        stream["wsSettings"] = ws

    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": q.get("serviceName", ""),
            "multiMode": q.get("mode") == "multi"
        }

    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "host": q.get("host", ""),
            "path": q.get("path") or "/"
        }

    elif network in {"xhttp", "splithttp"}:
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = {
            "host": q.get("host", ""),
            "path": q.get("path") or "/",
            "mode": q.get("mode") or "auto"
        }

        if q.get("extra"):
            stream["xhttpSettings"]["extra"] = json.loads(
                q["extra"]
            )

    elif network == "tcp":
        if q.get("headerType", "none") != "none":
            raise ValueError("Unsupported TCP header")

    else:
        raise ValueError("Unsupported transport")

    return stream


def to_outbound(uri, tag):
    scheme = uri.split("://", 1)[0]

    if scheme == "vmess":
        d = json.loads(decode64(uri[8:]))

        address = str(d["add"])
        port = int(d["port"])

        q = {
            "type": d.get("net") or "tcp",
            "security": d.get("tls") or "none",
            "host": d.get("host", ""),
            "path": d.get("path", ""),
            "sni": d.get("sni", ""),
            "fp": d.get("fp", ""),
            "alpn": d.get("alpn", ""),
            "serviceName": d.get("path", ""),
            "headerType": d.get("type") or "none"
        }

        settings = {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [{
                    "id": d["id"],
                    "alterId": int(d.get("aid") or 0),
                    "security": d.get("scy") or "auto"
                }]
            }]
        }

    elif scheme in {"vless", "trojan"}:
        u = urlsplit(uri)

        address = u.hostname
        port = u.port

        q = {
            k: v[0]
            for k, v in parse_qs(
                u.query,
                keep_blank_values=True
            ).items()
        }

        if not address or not port or not u.username:
            raise ValueError("Invalid server")

        if scheme == "vless":
            user = {
                "id": unquote(u.username),
                "encryption": q.get("encryption", "none")
            }

            if q.get("flow"):
                user["flow"] = q["flow"]

            settings = {
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [user]
                }]
            }

        else:
            q.setdefault("security", "tls")

            settings = {
                "servers": [{
                    "address": address,
                    "port": port,
                    "password": unquote(u.username)
                }]
            }

    else:
        raise ValueError("Unsupported protocol")

    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")

    return {
        "tag": tag,
        "protocol": scheme,
        "settings": settings,
        "streamSettings": stream_settings(q, address)
    }


def base_config(name, outbounds):
    return {
        "remarks": name,
        "log": {
            "loglevel": "warning"
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": True
                }
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "settings": {}
            }
        ],
        "outbounds": copy.deepcopy(outbounds) + [
            {
                "tag": "block",
                "protocol": "blackhole",
                "settings": {}
            }
        ]
    }


def make_auto(outbounds):
    proxies = copy.deepcopy(
        outbounds[:AUTO_CANDIDATES]
    )

    config = base_config(
        "⚡ Автовыбор",
        proxies
    )

    config["burstObservatory"] = {
        "subjectSelector": ["proxy-"],
        "pingConfig": {
            "destination": CHECK_URL,
            "connectivity": "",
            "interval": PROBE_INTERVAL,
            "sampling": 1,
            "timeout": PROBE_TIMEOUT
        }
    }

    config["routing"] = {
        "domainStrategy": "AsIs",
        "balancers": [
            {
                "tag": "auto",
                "selector": ["proxy-"],
                "fallbackTag": proxies[0]["tag"],
                "strategy": {
                    "type": "leastPing"
                }
            }
        ],
        "rules": [
            {
                "type": "field",
                "network": "tcp,udp",
                "balancerTag": "auto"
            }
        ]
    }

    return config


def main():
    request = Request(
        SOURCE,
        headers={"User-Agent": "VPN-Updater"}
    )

    with urlopen(request, timeout=30) as response:
        raw = response.read(10_000_001)

    if len(raw) > 10_000_000:
        raise RuntimeError("Source too large")

    configs = decode64(raw).splitlines()

    groups = {}

    for uri in configs:
        uri = uri.strip()

        if not uri.startswith(
            ("vless://", "vmess://", "trojan://")
        ):
            continue

        try:
            name = get_name(uri)

            flag = FLAG_PATTERN.search(name)
            ping = PING_PATTERN.search(name)

            if not flag or not ping:
                continue

            flag = flag.group(0)

            latency = float(
                ping.group(1).replace(",", ".")
            )

            if latency <= 0:
                continue

            outbound = to_outbound(uri, "proxy")

            groups.setdefault(flag, []).append(
                (latency, uri, outbound)
            )

        except (
            ValueError, TypeError,
            KeyError, AttributeError
        ):
            continue

    if not groups:
        raise RuntimeError(
            "No suitable servers. Old files preserved."
        )

    best = []

    for flag, candidates in groups.items():
        latency, uri, outbound = min(
            candidates,
            key=lambda item: item[0]
        )

        best.append(
            (latency, flag, uri, outbound)
        )

    best.sort(key=lambda item: item[0])

    profiles = []
    outbounds = []
    backup = []

    for index, item in enumerate(best):
        latency, flag, uri, outbound = item

        lightning = "⚡ " if latency <= FAST_PING else ""

        name = (
            f"{flag} {lightning}"
            f"{country_name(flag)}"
        )

        outbound["tag"] = f"proxy-{index}"

        outbounds.append(outbound)

        profiles.append(
            base_config(name, [outbound])
        )

        backup.append(rename(uri, name))

        print(f"{name}: {latency:g} ms")

    profiles.insert(
        0, make_auto(outbounds)
    )

    Path("subscription.txt").write_text(
        json.dumps(
            profiles,
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )

    Path("backup.txt").write_text(
        encode64("\n".join(backup)),
        encoding="utf-8"
    )

    print("Source configs:", len(configs))
    print("Selected countries:", len(best))
    print("Auto candidates:", min(
        AUTO_CANDIDATES, len(best)
    ))
    print("Subscription updated!")


if __name__ == "__main__":
    main()
