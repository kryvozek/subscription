
import base64
import json
import re
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.parse import unquote

SOURCE = (
    "https://raw.githubusercontent.com/"
    "mrdevmohamed/v2ray-configs/main/"
    "All_Configs_base64_Sub.txt"
)

FLAG_PATTERN = re.compile(
    r"[\U0001F1E6-\U0001F1FF]{2}"
)

PING_PATTERN = re.compile(
    r"(\d+(?:[.,]\d+)?)\s*(?:ms|мс)\b",
    re.IGNORECASE
)

SUPPORTED = {
    "vless", "vmess", "trojan",
    "ss", "ssr", "hy2",
    "hysteria2", "tuic"
}


def decode_base64(data):
    if isinstance(data, str):
        data = data.encode("ascii")

    data = b"".join(data.split())
    data += b"=" * (-len(data) % 4)

    return base64.b64decode(
        data, altchars=b"-_", validate=True
    ).decode("utf-8-sig")


def get_name(config):
    if config.startswith("vmess://"):
        payload = config.split("://", 1)[1]
        data = json.loads(decode_base64(payload))
        return unquote(str(data.get("ps", "")))

    if config.startswith("ssr://"):
        payload = config.split("://", 1)[1]
        decoded = decode_base64(payload)

        from urllib.parse import parse_qs

        query = decoded.partition("/?")[2]
        remarks = parse_qs(query).get("remarks", [""])[0]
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

    selected = []

    for country in sorted(best):
        latency, config = best[country]

        selected.append(config)

        print(f"{country}: {latency:g} ms")

    result = "\n".join(selected)

    encoded = base64.b64encode(
        result.encode("utf-8")
    ).decode("ascii")

    Path("subscription.txt").write_text(
        encoded,
        encoding="utf-8"
    )

    print("Selected countries:", len(best))
    print("Subscription updated!")


if __name__ == "__main__":
    main()
