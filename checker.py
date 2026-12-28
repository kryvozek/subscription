
import base64
import json
import re
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.parse import unquote, parse_qs

# ========== SETTINGS ==========

SOURCE = (
    "https://raw.githubusercontent.com/"
    "mrdevmohamed/v2ray-configs/main/"
    "All_Configs_base64_Sub.txt"
)

PROFILE_NAME = "Free VPN"
PING_TIMEOUT = 5
UPDATE_INTERVAL = 1

CHECK_URL = "https://cp.cloudflare.com/generate_204"

# ==============================

FLAG_PATTERN = re.compile(
    r"[\U0001F1E6-\U0001F1FF]{2}"
)

PING_PATTERN = re.compile(
    r"(\d+(?:[.,]\d+)?)\s*(?:ms|мс)\b",
    re.IGNORECASE
)

SUPPORTED = {
    "vless",
    "vmess",
    "trojan",
    "ss",
    "ssr",
    "hy2",
    "hysteria2",
    "tuic"
}


def decode_base64(data):
    if isinstance(data, str):
        data = data.encode("ascii")

    data = b"".join(data.split())
    data += b"=" * (-len(data) % 4)

    return base64.b64decode(
        data,
        altchars=b"-_",
        validate=True
    ).decode("utf-8-sig")


def get_name(config):
    if config.startswith("vmess://"):
        payload = config.split("://", 1)[1]
        data = json.loads(decode_base64(payload))
        return unquote(str(data.get("ps", "")))

    if config.startswith("ssr://"):
        payload = config.split("://", 1)[1]
        decoded = decode_base64(payload)

        query = decoded.partition("/?")[2]
        remarks = parse_qs(query).get(
            "remarks", [""]
        )[0]

        return decode_base64(remarks)

    return unquote(config.partition("#")[2])


def main():
    print("Downloading source...")

    request = Request(
        SOURCE,
        headers={"User-Agent": "VPN-Updater"}
    )

    with urlopen(request, timeout=30) as response:
        raw = response.read(10_000_001)

    if len(raw) > 10_000_000:
        raise RuntimeError("Source too large")

    configs = decode_base64(raw).splitlines()

    print("Total configs:", len(configs))

    best = {}

    for config in configs:
        config = config.strip()
        scheme = config.split("://", 1)[0].lower()

        if scheme not in SUPPORTED:
            continue

        try:
            name = get_name(config)

            flag = FLAG_PATTERN.search(name)
            ping = PING_PATTERN.search(name)

            if not flag or not ping:
                continue

            country = flag.group(0)

            latency = float(
                ping.group(1).replace(",", ".")
            )

            if latency <= 0:
                continue

            if (
                country not in best
                or latency < best[country][0]
            ):
                best[country] = (latency, config)

        except (ValueError, KeyError, TypeError):
            continue

    if not best:
        raise RuntimeError(
            "No suitable servers found. "
            "Old subscription preserved."
        )

    # Sort countries by latency
    sorted_servers = sorted(
        best.items(),
        key=lambda item: item[1][0]
    )

    selected = []

    for country, (latency, config) in sorted_servers:
        selected.append(config)
        print(f"{country}: {latency:g} ms")

    # Happ subscription parameters
    headers = [
        f"#profile-title: {PROFILE_NAME}",
        f"#profile-update-interval: {UPDATE_INTERVAL}",
        "#subscription-autoconnect: 1",
        "#subscription-autoconnect-type: lowestdelay",
        "#subscription-ping-onopen-enabled: 1",
        "#ping-type: proxy",
        f"#check-url-via-proxy: {CHECK_URL}",
        f"#proxy-ping-timeout: {PING_TIMEOUT}",
        "#subscriptions-sort-type: ping",
    ]

    # Happ plain-text subscription
    result = "\n".join(headers + selected) + "\n"

    Path("subscription.txt").write_text(
        result,
        encoding="utf-8"
    )

    print("-------------------------")
    print("Selected countries:", len(best))
    print("Subscription updated!")
    print("-------------------------")


if __name__ == "__main__":
    main()
