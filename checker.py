"""Generate compatible views of the same subscription without probing provider endpoints."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from email.utils import parsedate_to_datetime
from http.client import HTTPException
import json
import os
from pathlib import Path
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from subscription_parser import dec, enc, fingerprint, name, outbound, parse_feed, rename
from ranking import country_groups, country_title, load_feedback, make_candidate, select_candidates

SOURCE = "https://raw.githubusercontent.com/mrdevmohamed/v2ray-configs/main/All_Configs_base64_Sub.txt"
WHITELIST_SOURCE = "https://raw.githubusercontent.com/splatedk-web/vless-splate-configs-country/refs/heads/main/subscriptions/whitelist.txt"
SPEED_SOURCE = "https://raw.githubusercontent.com/splatedk-web/vless-splate-configs-country/refs/heads/main/subscriptions/vless.txt"
SOURCES = {"normal": SOURCE, "speed": SPEED_SOURCE, "mobile": WHITELIST_SOURCE}
CHECK_URL = "https://cp.cloudflare.com/generate_204"
MAX_BYTES = 10_000_000
MAX_ROWS = 75_000
AUTO_CANDIDATES = 10
GAMING_CANDIDATES = 6
SPEED_CANDIDATES = 6
WHITELIST_COUNT = 8
COUNTRY_CANDIDATES = 4


class RefreshError(ValueError):
    """Safe, credential-free message suitable for an Actions log."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url):
    """Only download the three configured source files, with bounded retries."""
    if url not in SOURCES.values():
        raise RefreshError("Неизвестный источник")
    request = Request(url, headers={"Accept": "text/plain,*/*;q=0.1",
                                   "User-Agent": "Subscription-Updater/2"})
    opener = build_opener(_NoRedirect())
    for attempt in range(3):
        wait = 2 ** attempt
        try:
            with opener.open(request, timeout=12) as result:
                if result.status != 200:
                    raise RefreshError("Неполный ответ источника")
                n = result.headers.get("Content-Length")
                if n is not None and (not n.isdecimal() or int(n) > MAX_BYTES):
                    raise RefreshError("Недопустимый размер ответа источника")
                data = result.read(MAX_BYTES + 1)
                if not data or len(data) > MAX_BYTES or (n is not None and len(data) != int(n)):
                    raise RefreshError("Неполный или слишком большой ответ источника")
                return data
        except HTTPError as exc:
            status = exc.code
            hint = exc.headers.get("Retry-After", "") if exc.headers else ""
            exc.close()
            if status not in (408, 425, 429) and not 500 <= status < 600:
                break
            if hint:
                try:
                    hinted = int(hint) if hint.isdecimal() else parsedate_to_datetime(hint).timestamp() - time.time()
                    if hinted > 20:
                        # Respect long server cooldowns without holding the job open:
                        # the scheduled refresh will try again, no immediate retry.
                        break
                    wait = max(wait, hinted)
                except (ValueError, TypeError, OverflowError, OSError):
                    pass
        except (URLError, OSError, HTTPException, RefreshError):
            pass
        if attempt < 2:
            time.sleep(wait)
    raise RefreshError("Источник не ответил полностью") from None


def read_feeds(fetcher=None):
    """Separate download jobs; never treat an unavailable source as an empty list."""
    fetcher = fetch if fetcher is None else fetcher
    output = {}
    failed = []
    with ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        jobs = {key: pool.submit(fetcher, url) for key, url in SOURCES.items()}
        for key, job in jobs.items():
            try:
                raw = job.result()
                if not raw or len(raw) > MAX_BYTES:
                    raise ValueError()
                rows = parse_feed(raw)
                if not rows or len(rows) > MAX_ROWS:
                    raise ValueError()
                output[key] = rows
            except Exception:
                # An exception may contain a full input line or URL. Don't log it.
                failed.append(key)
    if failed:
        raise RefreshError("Не удалось прочитать источники: " + ", ".join(failed))
    return output


def _candidates(feed, source):
    rows = []
    if not isinstance(feed, (list, tuple)) or not 1 <= len(feed) <= MAX_ROWS:
        raise RefreshError("Нет полных данных: " + source)
    for uri in feed:
        try:
            host, port, parsed = outbound(uri)
            candidate = make_candidate(uri, name(uri), parsed, host, port, source)
            if candidate is not None:
                rows.append(candidate)
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            continue
    if not rows:
        raise RefreshError("В источнике нет поддерживаемых конфигураций: " + source)
    return rows


def balanced_profile(title, chosen):
    """A self-contained Xray profile; probe on the importing device, not in CI."""
    if not chosen:
        raise RefreshError("Пустая группа конфигураций")
    outbounds = []
    for i, candidate in enumerate(chosen, 1):
        proxy = deepcopy(candidate.outbound)
        proxy["tag"] = f"candidate-{i}"
        outbounds.append(proxy)
    return {
        "remarks": title,
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": True}},
            {"tag": "http-in", "listen": "127.0.0.1", "port": 10809, "protocol": "http",
             "settings": {}},
        ],
        "outbounds": outbounds + [{"tag": "block", "protocol": "blackhole", "settings": {}}],
        "observatory": {"subjectSelector": ["candidate-"], "probeUrl": CHECK_URL,
                        "probeInterval": "60s", "enableConcurrency": True},
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [{"tag": "select", "selector": ["candidate-"],
                           "strategy": {"type": "leastPing"},
                           "fallbackTag": outbounds[0]["tag"]}],
            "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "select"}],
        },
    }


def build_subscription(feeds, feedback=None, now=None):
    """Pure generation from all required source snapshots. No traffic or writes."""
    if not all(key in feeds for key in SOURCES):
        raise RefreshError("Не все обязательные источники загружены")
    normal, speed, mobile = (_candidates(feeds[key], key) for key in SOURCES)
    rank = {"feedback": feedback, "now": now}
    general = normal + speed
    families = [
        ("🌐 Автовыбор", select_candidates(general, AUTO_CANDIDATES, **rank)),
        ("🎮 Игровой режим", select_candidates(general, GAMING_CANDIDATES, mode="gaming", **rank)),
    ]
    # A speed label is evidence from the source, not a local transfer test.
    fast = select_candidates(general, SPEED_CANDIDATES, mode="speed", **rank)
    if fast:
        families.append(("🚀 Скорость · по данным источника", fast))
    else:
        families.append(("🚀 Резерв · скорость не измерена",
                         select_candidates(speed, SPEED_CANDIDATES, **rank)))
    mobiles = select_candidates(mobile, WHITELIST_COUNT, mobile=True, **rank)
    families.append(("📡 Мобильная сеть · кандидаты БС", mobiles))
    for code, members in sorted(country_groups(general, limit=COUNTRY_CANDIDATES, **rank).items()):
        if members:
            families.append((country_title(code), members))

    for i, candidate in enumerate(mobiles, 1):
        families.append((f"📡 БС №{i} · вручную", [candidate]))

    profiles, backup_uris, seen = [], [], set()
    for title, members in families:
        # A local user may have demonstrated that this entire family fails.
        # Don't reintroduce those nodes or block other healthy families.
        if not members and feedback is not None:
            continue
        p = balanced_profile(title, members)
        if title.endswith("· вручную"):
            # Explicitly selected, fixed connection, so no balancing/HTTP probes.
            # The first (and only) proxy is the default outbound, never DIRECT.
            p.pop("observatory")
            p.pop("routing")
        profiles.append(p)
        for candidate in members:
            if candidate.fingerprint in seen:
                continue
            seen.add(candidate.fingerprint)
            country = country_title(candidate.country) if candidate.country else "Без региона"
            series = "БС" if candidate.source == "mobile" else "Узел"
            label = f"{country} · {series} {len(backup_uris)+1:02d}"
            backup_uris.append(rename(candidate.uri, label))
    if not backup_uris:
        raise RefreshError("Пустая резервная подписка")
    return profiles, backup_uris


def _write_staged(folder, payload):
    """Stage successful output (and previous generation for rollback) off-path."""
    handle = tempfile.NamedTemporaryFile(dir=folder, delete=False)
    path = Path(handle.name)
    try:
        with handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def modern_profiles(profiles):
    """Render the flat settings required by current Xray without touching legacy data."""
    from subscription_parser import modernize_outbound
    return [{**p, "outbounds": [
        modernize_outbound(o) if o["protocol"] != "blackhole" else o.copy()
        for o in p["outbounds"]]} for p in profiles]


def publish_pair(output_dir, profiles, backup_uris):
    """Publish modern JSON, legacy JSON and backup URI views as one generation.

    One git commit (in the workflow) is the externally atomic publication point.
    Readers opening local files independently should not assume a transaction.
    """
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    if not profiles or not backup_uris:
        raise RefreshError("Публикация пустой подписки отменена")
    backups = {fingerprint(outbound(uri)[2]) for uri in backup_uris}
    proxies = {fingerprint(o) for profile in profiles for o in profile["outbounds"]
               if o["protocol"] != "blackhole"}
    if not proxies or proxies != backups or len(backups) != len(backup_uris):
        raise RefreshError("Основная и резервная подписки не совпадают")

    def dump(rows):
        return (json.dumps(rows, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
    targets = [folder / "subscription.txt", folder / "subscription_legacy.txt", folder / "backup.txt"]
    data = [dump(modern_profiles(profiles)), dump(profiles), enc("\n".join(backup_uris)).encode("ascii")]
    if max(map(len, data[:2])) > 16_000_000 or len(data[2]) > MAX_BYTES:
        raise RefreshError("Слишком большой результат; публикация отменена")
    previous = [p.read_bytes() if p.exists() else None for p in targets]
    if previous[-1] is not None:
        try:
            old_count = len([line for line in dec(previous[-1].decode("ascii")).splitlines() if line.strip()])
        except (ValueError, TypeError):
            old_count = 0  # Corrupt old output must not block recovery.
        if old_count >= 12 and len(backup_uris) * 4 < old_count:
            raise RefreshError("Число резервных узлов упало больше чем вчетверо; публикация отменена")

    staged, restore, replaced = [], [], []
    try:
        for i in range(len(targets)):
            staged.append(_write_staged(folder, data[i]))
            restore.append(_write_staged(folder, previous[i]) if previous[i] is not None else None)
        for i, target in enumerate(targets):
            os.replace(staged[i], target)
            replaced.append(i)
    except BaseException:
        for i in reversed(replaced):
            if restore[i] is None:
                targets[i].unlink(missing_ok=True)
            else:
                os.replace(restore[i], targets[i])
        raise
    finally:
        for path in staged + restore:
            if path is not None:
                path.unlink(missing_ok=True)


def run(output_dir=".", fetcher=None, feedback=None):
    profiles, uris = build_subscription(read_feeds(fetcher), feedback)
    publish_pair(output_dir, profiles, uris)
    return {"profiles": len(profiles), "unique_candidates": len(uris)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default=str(Path.home() / "my-subscription"))
    parser.add_argument("--feedback", metavar="PATH", help="Необязательный приватный отчёт локальной проверки")
    args = parser.parse_args()
    try:
        feedback = load_feedback(args.feedback) if args.feedback else None
        stats = run(args.output_dir, feedback=feedback)
    except RefreshError as exc:
        print(f"Обновление отменено: {exc}. Предыдущая локальная подписка сохранена.")
        return 1
    except (ValueError, OSError, TypeError, KeyError):
        print("Обновление отменено: ошибка конфигурации, отчёта или записи файлов.")
        return 1
    print(f"Профилей: {stats['profiles']}; уникальных конфигураций: {stats['unique_candidates']}. "
          "Доступность на вашем провайдере проверяет клиент.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
