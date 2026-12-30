"""Private, opt-in measurement of ONE route already selected in your own HTTP proxy.

Examples (N is the 1-based position in the generated backup or JSON list):
  python local_check.py --list-profiles backup.txt
  python local_check.py --authorized --profile backup.txt --index N

Use one worker at a time and pin the same single-node profile in the client first.
Do not use a split-tunnel/direct bypass for cp.cloudflare.com. The TLS-protected
204 probe verifies only this HTTPS request through the selected client, not Mbps,
UDP, anonymity, a specific exit IP, or other Russian networks. No proxy core is
started; no subscription URI, remote node or arbitrary URL can be dialed here.
"""
import argparse
import errno
import http.client
import json
import math
import os
from pathlib import Path
import re
import ssl
import statistics
import sys
import tempfile
import time

CHECK_HOST = "cp.cloudflare.com"
CHECK_PATH = "/generate_204"
DEFAULT_PORT = 10809
SUPPORTED = {"vless", "vmess", "trojan"}
ID = re.compile(r"[0-9a-f]{64}")
PROFILE_MAX = 12 * 1024 * 1024
REPORT_MAX = 1024 * 1024


class InputError(ValueError):
    """Printable, deliberately sanitized diagnostic."""


def bounded_read(path, limit):
    with Path(path).open("rb") as f:
        blob = f.read(limit + 1)
    if len(blob) > limit:
        raise InputError("Файл слишком большой.")
    return blob


def parse_json(blob):
    try:
        return json.loads(blob.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise InputError("Не удалось прочитать JSON.") from None


def profiles(path):
    from subscription_parser import parse_feed
    blob = bounded_read(path, PROFILE_MAX)
    plain = blob.decode("utf-8-sig").lstrip()
    if plain.startswith(("{", "[")):
        value = parse_json(blob)
    else:
        # Source links are read only from the user's file: no downloads or dials.
        # Generated backups contain only supported scheme lines, in client order.
        value = parse_feed(blob)
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list) or not 1 <= len(value) <= 8192:
        raise InputError("Нужен созданный backup.txt либо JSON-профиль Xray.")
    return value


def single_id(profile):
    from subscription_parser import fingerprint, outbound
    if isinstance(profile, str):
        try:
            return fingerprint(outbound(profile)[2])
        except ValueError:
            return None
    if not isinstance(profile, dict) or not isinstance(profile.get("outbounds"), list):
        return None
    # Ignore balancers even if their current pool happens to contain one server.
    if profile.get("routing", {}) or profile.get("burstObservatory") or profile.get("observatory"):
        return None
    out = profile["outbounds"]
    if not out or not all(isinstance(x, dict) for x in out):
        return None
    if out[0].get("protocol") not in SUPPORTED or any(x.get("protocol") != "blackhole" for x in out[1:]):
        return None
    settings = out[0].get("settings")
    key = "servers" if out[0]["protocol"] == "trojan" else "vnext"
    if not isinstance(settings, dict):
        return None
    if key in settings:
        if not isinstance(settings[key], list) or len(settings[key]) != 1:
            return None
    elif not (isinstance(settings.get("address"), str) and type(settings.get("port")) == int):
        return None
    try:
        # Both core generations map to the canonical connection ID from backup.txt.
        return fingerprint(out[0])
    except (ValueError, KeyError, TypeError):
        return None


def opaque_id(value):
    if not ID.fullmatch(value):
        raise InputError("Идентификатор кандидата должен содержать 64 строчных hex-символа.")
    return value


def valid_record(item):
    if not isinstance(item, dict) or set(item) != {"timestamp", "attempts", "successes", "median_ms"}:
        return False
    ts, n, s, med = (item[k] for k in ("timestamp", "attempts", "successes", "median_ms"))
    if not (type(ts) is int and ts >= 0 and type(n) is int and 1 <= n <= 5 and type(s) is int and 0 <= s <= n):
        return False
    return (med is None if s == 0 else
            type(med) in (float, int) and 0 < med < 3_600_000 and math.isfinite(med))


def load_private(path):
    if path.is_symlink():
        raise InputError("Не записываю отчёт в символическую ссылку.")
    try:
        doc = parse_json(bounded_read(path, REPORT_MAX))
    except FileNotFoundError:
        return {"schema": 1, "measurements": {}}
    if not (isinstance(doc, dict) and set(doc) == {"schema", "measurements"} and
            type(doc["schema"]) is int and doc["schema"] == 1 and isinstance(doc["measurements"], dict)
            and all(ID.fullmatch(k) and valid_record(v) for k, v in doc["measurements"].items())):
        raise InputError("Это не локальный отчёт v1. Файл не изменён.")
    return doc


def save_private(path, doc):
    data = json.dumps(doc, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
    if len(data) > REPORT_MAX:
        raise InputError("Отчёт полон; выберите другой файл.")
    # mkstemp uses restricted owner permissions where supported; no shared logs.
    # No directory is created and old contents survive a write/rename failure.
    fd, tmp = tempfile.mkstemp(prefix=".subscription-health-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def probe(port, timeout):
    """Returns application time (ms) for a verified 204, or None for a failed try."""
    # Do not use urlopen/ProxyHandler: environment or no_proxy could bypass the client.
    # Absolute host/port of the only TCP connection this program opens is 127.0.0.1:port.
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=context)
    conn.set_tunnel(CHECK_HOST, 443)
    started = time.monotonic()
    try:
        conn.request("GET", CHECK_PATH, headers={"Host": CHECK_HOST, "Connection": "close"})
        with conn.getresponse() as rsp:
            if rsp.status == 204:
                return max(0.01, round((time.monotonic() - started) * 1000, 2))
    except ConnectionRefusedError:
        raise InputError("На указанном локальном порту нет HTTP-прокси. Результат не записан.") from None
    except ssl.SSLCertVerificationError:
        raise InputError("Сертификат HTTPS не прошёл проверку. Результат не записан.") from None
    except (TimeoutError, http.client.HTTPException, OSError) as exc:
        # Distinguish a missing/denied local listener or a proxy authentication
        # challenge from a failed egress. Never print raw headers, URL or errors.
        if getattr(exc, "errno", None) in (errno.EACCES, errno.EPERM, errno.ENETUNREACH):
            raise InputError("Локальное подключение запрещено. Результат не записан.") from None
        if str(exc).startswith("Tunnel connection failed: 407"):
            raise InputError("Локальный прокси запрашивает авторизацию. Результат не записан.") from None
    finally:
        conn.close()
    return None


def cli(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--list-profiles", type=Path, metavar="FILE", help="показать номера одиночных профилей без запросов")
    g.add_argument("--profile", type=Path, metavar="FILE", help="сгенерированный backup.txt или JSON-профиль")
    g.add_argument("--candidate-id", metavar="64HEX", help="ID одного уже выбранного узла вместо файла профилей")
    p.add_argument("--index", type=int, help="номер записи в файле, начиная с 1")
    p.add_argument("--authorized", action="store_true", help="я вправе использовать выбранный узел и разрешаю проверочные HTTPS-запросы через него")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help="порт HTTP-прокси на 127.0.0.1 (не SOCKS и не веб-панель)")
    p.add_argument("--attempts", type=int, choices=range(1, 6), default=3)
    p.add_argument("--timeout", type=int, choices=range(2, 13), default=5, help="тайм-аут операции сокета, сек.")
    p.add_argument("--output", type=Path, help="личный JSON-файл, по умолчанию ~/subscription-health.json")
    args = p.parse_args(argv)
    try:
        if args.list_profiles:
            if args.index is not None:
                raise InputError("--index используется только с --profile.")
            ids = [(n, single_id(item)) for n, item in enumerate(profiles(args.list_profiles), 1)]
            for n, fid in ids:
                if fid:
                    print(f"{n}: {fid}")
            if not any(fid for _, fid in ids):
                raise InputError("В файле нет одиночных профилей для проверки.")
            return 0
        if not args.authorized:
            raise InputError("Узлы не проверялись. Выберите разрешённый узел в своём клиенте и добавьте --authorized.")
        if not 1 <= args.port <= 65535:
            raise InputError("Недопустимый порт локального HTTP-прокси.")
        if args.profile:
            choices = profiles(args.profile)
            n = args.index if args.index is not None else (1 if len(choices) == 1 else 0)
            if not 1 <= n <= len(choices):
                raise InputError("Укажите --index из --list-profiles (нумерация с 1).")
            fid = single_id(choices[n - 1])
            if not fid:
                raise InputError("Профиль не является одиночным. Автовыбор нельзя приписать одному узлу.")
        else:
            if args.index is not None:
                raise InputError("--index используется только с --profile.")
            fid = opaque_id(args.candidate_id)
        destination = args.output.expanduser() if args.output else Path.home() / "subscription-health.json"
        if not destination.parent.is_dir():
            raise InputError("Выберите существующую папку для личного отчёта.")
        doc = load_private(destination)
        samples = []
        for i in range(args.attempts):
            if i:
                time.sleep(0.25)
            elapsed = probe(args.port, args.timeout)
            if elapsed is not None:
                samples.append(elapsed)
        median = round(statistics.median(samples), 2) if samples else None
        doc["measurements"][fid] = {"timestamp": int(time.time()), "attempts": args.attempts,
                                    "successes": len(samples), "median_ms": median}
        save_private(destination, doc)
        display = f"{median:g} мс" if median is not None else "нет успешных запросов"
        print(f"HTTPS 204: {len(samples)}/{args.attempts}; медиана: {display}. Личный отчёт записан.")
        return 0 if samples else 1
    except InputError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, OverflowError, TypeError, RecursionError, ValueError):
        print("Не удалось обработать файл или выполнить локальную проверку.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(cli())
