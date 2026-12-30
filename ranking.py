"""Offline inventory ranking; no sockets, DNS, geolocation or active proxy probing.

A feed label is an unverified hint from another network. Only a recent private
application-level sample supplied by the operator gets the local evidence tier.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
import ipaddress
import json
import math
from pathlib import Path
import re
import time

from subscription_parser import endpoint_key, fingerprint

FLAG = re.compile(r'[\U0001f1e6-\U0001f1ff]{2}')
# Do not match the tail of a negative, a range, an exponent, or another number.
NUMBER = r'(?<![\w.,+\-−])([0-9]{1,6}(?:[.,][0-9]{1,4})?)\s*'
PING = re.compile(NUMBER + r'(?:ms|мс)(?![a-zа-яё])', re.I)
# Case matters for the b in Mb/s vs MB/s (bits vs bytes).
SPEED = re.compile(NUMBER + r'((?:[GMK]bit/s|[GMK]bps|[GMK][bB]/s|[ГМК]бит/с))(?![a-zа-яё])', re.I)
TCP_ONLY = re.compile(r'(?<![a-zа-я0-9])(?:tcp(?:\s*[-_:/]?\s*(?:only|пинг|ping|check|connect|test))?|port\s*[-_ ]?only)(?![a-zа-я0-9])', re.I)
HEX_ID = re.compile(r'[0-9a-f]{64}\Z')
TTL = 24 * 60 * 60
MAX_REPORT = 2 * 1024 * 1024

# Keep familiar names offline on a stock Python runner. Babel, if installed,
# provides labels for additional territories; unknown codes stay explicit.
REGIONS_RU = {
    'AE': 'ОАЭ', 'AL': 'Албания', 'AM': 'Армения', 'AR': 'Аргентина',
    'AT': 'Австрия', 'AU': 'Австралия', 'AZ': 'Азербайджан',
    'BA': 'Босния и Герцеговина', 'BE': 'Бельгия', 'BG': 'Болгария',
    'BR': 'Бразилия', 'BY': 'Беларусь', 'CA': 'Канада', 'CH': 'Швейцария',
    'CL': 'Чили', 'CN': 'Китай', 'CO': 'Колумбия', 'CY': 'Кипр', 'CZ': 'Чехия',
    'DE': 'Германия', 'DK': 'Дания', 'EE': 'Эстония', 'ES': 'Испания',
    'EU': 'Евросоюз', 'FI': 'Финляндия', 'FR': 'Франция', 'GB': 'Великобритания',
    'GE': 'Грузия', 'GR': 'Греция', 'HK': 'Гонконг', 'HR': 'Хорватия',
    'HU': 'Венгрия', 'ID': 'Индонезия', 'IE': 'Ирландия', 'IL': 'Израиль',
    'IN': 'Индия', 'IS': 'Исландия', 'IT': 'Италия', 'JP': 'Япония',
    'KG': 'Кыргызстан', 'KR': 'Южная Корея', 'KZ': 'Казахстан', 'LT': 'Литва',
    'LU': 'Люксембург', 'LV': 'Латвия', 'MD': 'Молдова', 'ME': 'Черногория',
    'MK': 'Северная Македония', 'MT': 'Мальта', 'MX': 'Мексика', 'MY': 'Малайзия',
    'NL': 'Нидерланды', 'NO': 'Норвегия', 'NZ': 'Новая Зеландия', 'PH': 'Филиппины',
    'PL': 'Польша', 'PT': 'Португалия', 'RO': 'Румыния', 'RS': 'Сербия',
    'RU': 'Россия', 'SE': 'Швеция', 'SG': 'Сингапур', 'SI': 'Словения',
    'SK': 'Словакия', 'TH': 'Таиланд', 'TJ': 'Таджикистан', 'TR': 'Турция',
    'TW': 'Тайвань', 'UA': 'Украина', 'US': 'США', 'UZ': 'Узбекистан',
    'VN': 'Вьетнам', 'ZA': 'ЮАР',
}


@dataclass(frozen=True, repr=False)
class Candidate:
    # Link, human-supplied name and outbound may all contain passwords. Keep
    # their repr private even on failing test/assertion paths.
    uri: str = field(repr=False)
    label: str = field(repr=False)
    outbound: dict = field(repr=False, compare=False, hash=False)
    host: str = field(repr=False)
    port: int
    source: str
    country: str
    ping_ms: float | None
    speed_mbps: float | None
    fingerprint: str = field(repr=False)
    domain: str = field(repr=False)

    def __repr__(self):
        return f'Candidate(source={self.source!r}, country={self.country!r})'


def _metric(pattern, label, speed=False):
    values = set()
    for match in pattern.finditer(label):
        value = float(match[1].replace(',', '.'))
        if speed:
            unit = match[2]
            scale = {'G': 1000, 'Г': 1000, 'M': 1, 'М': 1, 'K': .001, 'К': .001}.get(unit[0].upper())
            if scale is None:  # Unicode case-fold matches outside the supported alphabet.
                continue
            value *= scale
            if unit.endswith('B/s'):
                value *= 8
        if 0 < value <= (100000 if speed else 10000):
            values.add(value)
    # Several distinct values without semantics (up/down, multiple pings) are
    # not a reliable sample. Never silently pick the fastest advertised figure.
    return values.pop() if len(values) == 1 else None


def _domain(host):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Suffix is a loose diversification hint, NOT a provider/ownership claim.
        return '.'.join(host.split('.')[-2:])
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(ipaddress.ip_network((address, 24 if address.version == 4 else 48), strict=False))


def make_candidate(uri, label, outbound, host, port, source):
    if source not in ('normal', 'speed', 'mobile'):
        raise ValueError('unknown feed category')
    if not isinstance(label, str) or len(label) > 2048:
        return None
    canonical_host, canonical_port = endpoint_key(outbound)
    if (canonical_host, canonical_port) != (host.lower().rstrip('.'), port):
        raise ValueError('endpoint does not match parsed outbound')
    port_only = TCP_ONLY.search(label) is not None
    if port_only and source == 'mobile':
        return None
    flags = set(FLAG.findall(label))
    country = ''.join(chr(ord(c) - 0x1f1e6 + 65) for c in flags.pop()) if len(flags) == 1 else ''
    return Candidate(uri, label, outbound, canonical_host, canonical_port, source, country,
                     None if port_only else _metric(PING, label),
                     None if port_only else _metric(SPEED, label, speed=True),
                     fingerprint(outbound), _domain(canonical_host))


@lru_cache(maxsize=256)
def country_title(code):
    if not isinstance(code, str) or not re.fullmatch('[A-Z]{2}', code):
        raise ValueError('invalid country code')
    flag = ''.join(chr(ord(c) - 65 + 0x1f1e6) for c in code)
    name = REGIONS_RU.get(code)
    if name is None:
        try:
            from babel import Locale
            name = Locale.parse('ru').territories.get(code, code)
        except ImportError:
            name = code
    return f'{flag} {name}'


def _number(value):
    return type(value) in (float, int) and abs(value) <= 1e15 and math.isfinite(value)


def _observations(report, now):
    if report is None:
        return {}
    if (not isinstance(report, dict) or type(report.get('schema')) != int or report['schema'] != 1
            or not isinstance(report.get('measurements'), dict) or len(report['measurements']) > 10000):
        raise ValueError('unsupported local measurement report')
    result = {}
    for key, entry in report['measurements'].items():
        if not isinstance(key, str) or not HEX_ID.fullmatch(key) or not isinstance(entry, dict):
            continue
        timestamp = entry.get('timestamp')
        attempts, successes = entry.get('attempts'), entry.get('successes')
        median = entry.get('median_ms')
        if (not _number(timestamp) or not now - TTL <= timestamp <= now + 300
                or type(attempts) != int or type(successes) != int
                or not 1 <= attempts <= 5 or not 0 <= successes <= attempts):
            continue
        if successes and (not _number(median) or not 0 < median <= 120000):
            continue
        if not successes and median is not None:
            continue
        result[key] = (attempts, successes, median)
    return result


def load_feedback(path, now=None):
    """Explicit private file only; nonexistent or malformed files never log data."""
    try:
        with Path(path).open('rb') as f:
            raw = f.read(MAX_REPORT + 1)
        if len(raw) > MAX_REPORT:
            raise ValueError('report exceeds size limit')
        report = json.loads(raw)
        _observations(report, time.time() if now is None else now)
    except (OSError, ValueError, UnicodeError, RecursionError):
        raise ValueError('invalid private measurement report') from None
    return report


def _quality(c, obs, mode):
    # Reliability, then evidence mode. No source label can outrank a confirmed
    # recent working route; a single failed check is demoted rather than purged.
    sample = obs.get(c.fingerprint)
    if sample:
        attempts, successes, latency = sample
        if successes == 0 and attempts >= 2:
            return None
        tier = 0 if successes else 2
        loss = (attempts - successes) / attempts
    else:
        tier, loss, latency = 1, 0, None
    if mode == 'speed' and c.speed_mbps is None:
        return None  # RTT is not a bandwidth estimate.
    ms = latency if latency is not None else c.ping_ms
    ms = ms if ms is not None else float('inf')
    mbps = c.speed_mbps or 0
    if mode == 'speed':
        band = 0 if mbps >= 100 else 1 if mbps >= 20 else 2 if mbps >= 5 else 3
        fine = (-mbps, ms)
    else:
        band = 0 if ms <= 120 else 1 if ms <= 300 else 2 if ms <= 800 else 3 if ms != float('inf') else 4
        # Balanced sort rewards usable throughput without treating raw bandwidth
        # as latency. Cap it so one exaggerated label cannot dominate the pool.
        fine = (ms, -mbps) if mode == 'gaming' else (ms - min(mbps, 100) * .3, -mbps)
    return (tier, loss, band), fine


def _eligible(candidates, obs, mode, mobile):
    # Best evidence wins even when the same endpoint has multiple configurations.
    # Tie-break on full private URI only internally, never in the published labels.
    rows = []
    for c in candidates:
        if (c.source == 'mobile') != mobile:
            continue
        quality = _quality(c, obs, mode)
        if quality is not None:
            rows.append((*quality, c))
    rows.sort(key=lambda r: (r[0], r[1], not bool(r[2].country), r[2].fingerprint, r[2].uri, r[2].source))
    seen_connect, seen_endpoint = set(), set()
    result = []
    for evidence, fine, c in rows:
        endpoint = (c.host, c.port)
        if c.fingerprint not in seen_connect and endpoint not in seen_endpoint:
            seen_connect.add(c.fingerprint)
            seen_endpoint.add(endpoint)
            result.append((evidence, fine, c))
    return result


def _choose(rows, limit, diverse_countries):
    # Within comparable evidence tiers, avoid selecting one hostname/network
    # repeatedly. These are diversity hints, not verified autonomous systems.
    countries, hosts, domains = Counter(), Counter(), Counter()
    result = []
    pool = list(rows)
    while pool and len(result) < limit:
        def key(i):
            evidence, fine, c = pool[i]
            return (evidence, hosts[c.host], domains[c.domain], countries[c.country] if diverse_countries else 0,
                    fine, c.fingerprint, c.uri)
        _, _, c = pool.pop(min(range(len(pool)), key=key))
        result.append(c)
        hosts[c.host] += 1
        domains[c.domain] += 1
        countries[c.country] += 1
    return result


def select_candidates(candidates, limit, mode='balanced', feedback=None, now=None, *,
                      mobile=False, diverse_countries=True):
    if mode not in ('balanced', 'gaming', 'speed'):
        raise ValueError('unknown ranking mode')
    if type(limit) != int or not 0 <= limit <= 256:
        raise ValueError('invalid selection limit')
    obs = _observations(feedback, time.time() if now is None else now)
    return _choose(_eligible(candidates, obs, mode, mobile), limit, diverse_countries)


def country_groups(candidates, limit=4, feedback=None, now=None):
    if type(limit) != int or not 1 <= limit <= 256:
        raise ValueError('invalid country selection limit')
    obs = _observations(feedback, time.time() if now is None else now)
    groups = defaultdict(list)
    for row in _eligible(candidates, obs, 'balanced', False):
        if row[2].country:
            groups[row[2].country].append(row)
    return {code: _choose(groups[code], limit, False) for code in sorted(groups)}
