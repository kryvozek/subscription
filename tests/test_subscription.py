"""Offline behavior checks: synthetic .example.com fixtures, no DNS or public traffic."""
import base64
import contextlib
import io
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from urllib.parse import quote, urlencode

import checker
import subscription_parser as parser
import local_check
import ranking


ID = "00000000-0000-4000-8000-000000000001"
NOW = 1_800_000_000


def uri(endpoint, label="", transport="ws", ident=ID, **options):
    query = {"type": transport, "security": "tls", "sni": "edge.example.com"}
    query.update(options)
    return (f"vless://{ident}@{endpoint}:443?{urlencode(query)}#" + quote(label, safe=""))


def b64(text):
    return base64.b64encode(text.encode()).decode()


def fixtures():
    return {
        "normal": [uri(f"n{i}.example.com", f"🇫🇮 node {i}") for i in range(4)]
        + [uri("n4.example.com", "🇩🇪 33ms"), uri("n5.example.com", "🇩🇪 33ms"),
           uri("n0.example.com", "🇫🇮 same endpoint fast 1ms"), uri("unknown.example.com")],
        "speed": [uri(f"s{i}.example.com", f"🇳🇱 {i+1} MB/s") for i in range(4)],
        "mobile": [uri(f"m{i}.example.com", f"🇸🇪 {10+i} ms") for i in range(4)],
    }


def pool(profile):
    return [o for o in profile["outbounds"] if o["tag"].startswith("candidate-")]


def pool_hosts(profile):
    return [parser.endpoint_key(o)[0] for o in pool(profile)]


class Parsing(unittest.TestCase):
    def test_wire_formats(self):
        uris = [uri("a.example.com", "🇳🇱"), uri("b.example.com", "🇫🇮")]
        raw = "\r\n".join(uris) + "\r\n"
        for payload in (raw.encode(), b64(raw).encode(),
                        base64.urlsafe_b64encode(raw.encode()).rstrip(b"=")):
            with self.subTest(wire=len(payload)):
                self.assertEqual(list(parser.parse_feed(payload)), uris)

    def test_malformed_feed_and_invalid_base64(self):
        for value in (b"====###", b"vless is not a URI", b"\xff", b"PHN2Zz4="):
            with self.subTest(value=value):
                try:
                    parsed = parser.parse_feed(value)
                except (ValueError, UnicodeError):
                    continue
                self.assertFalse(parsed)

    def test_bounded_input(self):
        with self.assertRaises((ValueError, RuntimeError)):
            parser.parse_feed(b"x" * (16 * 1024 * 1024 + 1))

    def test_invalid_endpoints(self):
        for s in ("vless://@a.example.com:443", f"vless://{ID}@a.example.com:65536",
                  f"vless://{ID}@a.example.com:0", f"vless://{ID}@127.0.0.1:443",
                  f"vless://{ID}@[::1]:443", f"vless://{ID}@localhost:443",
                  uri("a.example.com", transport="not-a-transport"),
                  "vmess://###", "file:///etc/hosts"):
            with self.subTest(case=s.split("@")[-1][:50]), self.assertRaises(ValueError):
                parser.outbound(s)

    def test_ws_tls_preserves_routing_fields(self):
        _, _, out = parser.outbound(uri("ws.example.com", "private title",
                                        path="/opt/relay?x=5", host="front.example.com",
                                        alpn="h2,http/1.1"))
        settings = out["streamSettings"]
        self.assertEqual(settings["security"], "tls")
        self.assertEqual(settings["tlsSettings"]["serverName"], "edge.example.com")
        self.assertIsNot(settings["tlsSettings"].get("allowInsecure", False), True)
        self.assertEqual(settings["tlsSettings"]["alpn"], ["h2", "http/1.1"])
        ws = settings["wsSettings"]
        self.assertEqual(ws["path"], "/opt/relay?x=5")
        self.assertEqual(ws.get("host") or ws.get("headers", {}).get("Host"), "front.example.com")

    def test_grpc_and_xhttp(self):
        _, _, g = parser.outbound(uri("gr.example.com", transport="grpc", serviceName="test.svc", mode="multi"))
        self.assertEqual(g["streamSettings"]["grpcSettings"]["serviceName"], "test.svc")
        self.assertTrue(g["streamSettings"]["grpcSettings"]["multiMode"])
        _, _, x = parser.outbound(uri("xh.example.com", transport="xhttp",
                                      path="/demo", host="virtual.example.com", mode="stream-up"))
        self.assertEqual(x["streamSettings"]["xhttpSettings"]["path"], "/demo")
        self.assertEqual(x["streamSettings"]["xhttpSettings"]["mode"], "stream-up")

    def test_unusable_security_options_never_poison_a_profile(self):
        for invalid in (
            f"vless://{ID}@test.example.com:443?security=none&encryption=none",
            uri("test.example.com", fp="not-real-fixture"),
            uri("test.example.com", allowInsecure="true"),
        ):
            with self.subTest(case=invalid.split("?")[1]), self.assertRaises(ValueError):
                parser.outbound(invalid)

    def test_vmess_and_trojan(self):
        v = "vmess://" + b64(json.dumps(dict(v="2", ps="🇫🇮 unit", add="v.example.com",
            port="443", id=ID, aid="0", net="ws", type="none", host="edge.example.com",
            path="/x", tls="tls", sni="edge.example.com")))
        h, port, out = parser.outbound(v)
        self.assertEqual((h, port, out["protocol"]), ("v.example.com", 443, "vmess"))
        self.assertEqual(parser.name(parser.rename(v, "test title")), "test title")
        _, _, t = parser.outbound("trojan://synthetic%3Atest@t.example.com:443?security=tls&sni=edge.example.com#unit")
        self.assertEqual(t["settings"]["servers"][0]["password"], "synthetic:test")

    def test_identity_is_config_not_title(self):
        u = uri("one.example.com", "🇩🇪 demo")
        a = parser.outbound(u)[2]
        b = parser.outbound(parser.rename(u, "private retitle"))[2]
        b["tag"] = "candidate-another"
        self.assertEqual(parser.fingerprint(a), parser.fingerprint(b))
        self.assertRegex(parser.fingerprint(a), r"^[a-f0-9]{64}$")
        c = parser.outbound(uri("one.example.com", path="/other"))[2]
        self.assertNotEqual(parser.fingerprint(a), parser.fingerprint(c))
        self.assertEqual(parser.endpoint_key(a), parser.endpoint_key(c))


class EndToEnd(unittest.TestCase):
    def build(self):
        return checker.build_subscription(fixtures())

    def test_modes_fail_over_on_new_connections(self):
        profiles, _ = self.build()
        for title in ("автовыбор", "игровой", "скорость", "мобиль", "🇫🇮", "🇩🇪"):
            with self.subTest(group=title):
                matches = [p for p in profiles if title in p["remarks"].lower()]
                self.assertTrue(matches, title)
                p = matches[0]
                hosts = pool_hosts(p)
                self.assertGreaterEqual(len(set(hosts)), 2, p["remarks"])
                self.assertEqual(len(hosts), len(set(hosts)))
                if title == "мобиль":
                    self.assertTrue(all(h.startswith("m") for h in hosts))
                if title == "🇫🇮":
                    self.assertTrue(all(h in {f"n{i}.example.com" for i in range(4)} for h in hosts))

    def test_every_balancer_can_reach_only_observed_proxies(self):
        profiles, _ = self.build()
        self.assertEqual(len({p["remarks"] for p in profiles}), len(profiles))
        for p in profiles:
            with self.subTest(name=p["remarks"]):
                candidates = {o["tag"] for o in pool(p)}
                out = p["outbounds"]
                self.assertTrue(candidates)
                self.assertEqual(len({o["tag"] for o in out}), len(out))
                self.assertNotIn("freedom", {o["protocol"] for o in out})
                self.assertTrue(all(i["listen"] in {"127.0.0.1","::1"} for i in p["inbounds"]))
                if p["remarks"].endswith("· вручную"):
                    self.assertEqual(len(candidates),1)
                    self.assertIn(out[0]["tag"],candidates)
                    self.assertNotIn("routing",p)
                    self.assertNotIn("observatory",p)
                    self.assertNotIn("burstObservatory",p)
                    continue
                b = p["routing"]["balancers"][0]
                self.assertEqual(b["strategy"]["type"], "leastPing")
                self.assertIn(b["fallbackTag"], candidates)
                obs = p.get("observatory") or p["burstObservatory"]
                covered = lambda prefixes: {o["tag"] for o in out if any(o["tag"].startswith(pre) for pre in prefixes)}
                self.assertEqual(covered(b["selector"]), candidates)
                self.assertEqual(covered(obs["subjectSelector"]), candidates)
                self.assertTrue(any(r.get("balancerTag") == b["tag"] for r in p["routing"]["rules"]))

    def test_backup_entries_keep_real_transports_but_not_raw_labels(self):
        profiles, backup = self.build()
        known = {parser.fingerprint(o) for p in profiles for o in pool(p)}
        ids = [parser.fingerprint(parser.outbound(u)[2]) for u in backup]
        self.assertTrue(ids)
        self.assertTrue(set(ids).issubset(known))
        self.assertEqual(len(ids),len(set(ids)))

    def test_run_writes_parseable_pair_offline(self):
        with tempfile.TemporaryDirectory() as d:
            raw = b64("\n".join(fixtures()["normal"])).encode()
            with mock.patch("socket.getaddrinfo", side_effect=AssertionError("unexpected network")), \
                 contextlib.redirect_stdout(io.StringIO()) as log:
                checker.run(output_dir=d, fetcher=lambda _url: raw)
            root = Path(d)
            p = json.loads((root / "subscription.txt").read_text(encoding="utf-8"))
            b = base64.b64decode((root / "backup.txt").read_bytes(), validate=True).decode().splitlines()
            self.assertTrue(p and b)
            self.assertTrue(all(pool(config) for config in p))
            self.assertTrue(all(parser.outbound(u) for u in b))
            self.assertNotIn(ID, log.getvalue())
            self.assertNotIn("example.com", log.getvalue())

    def test_outage_and_empty_source_do_not_damage_outputs(self):
        for failure in ("upstream", "empty", "junk"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as d:
                paths = [Path(d)/name for name in ("subscription.txt","backup.txt")]
                for path in paths:
                    path.write_bytes(b"last-known-good")
                def broken(url):
                    if url == checker.WHITELIST_SOURCE:
                        if failure == "upstream":
                            raise OSError("private-upstream-detail")
                        return b"" if failure == "empty" else b"not-a-list"
                    return "\n".join(fixtures()["normal"]).encode()
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf), self.assertRaises(Exception):
                    checker.run(output_dir=d, fetcher=broken)
                self.assertTrue(all(path.read_bytes() == b"last-known-good" for path in paths))
                for private in (ID, "example.com", "private-upstream-detail"):
                    self.assertNotIn(private, buf.getvalue())

    def test_one_unusable_pool_cannot_be_substituted(self):
        for key in ("normal", "speed", "mobile"):
            with self.subTest(key=key):
                f = fixtures()
                f[key] = ["bogus://bad"]
                with self.assertRaises((ValueError, RuntimeError)):
                    checker.build_subscription(f)

class Ranking(unittest.TestCase):
    def make(self, host, label, source="normal", **q):
        u = uri(host, label, **q)
        h, port, outbound = parser.outbound(u)
        return ranking.make_candidate(u, label, outbound, h, port, source)

    @staticmethod
    def report(candidate, timestamp, successes, attempts=3):
        return {"schema": 1, "measurements": {candidate.fingerprint: {
            "timestamp": timestamp, "successes": successes, "attempts": attempts,
            "median_ms": 600 if successes else None}}}

    def test_recent_local_success_beats_false_fast_source_hint(self):
        a,b = self.make("a.example.com", "🇩🇪 999ms"), self.make("b.example.com","🇩🇪 1ms")
        out = ranking.select_candidates([b,a], 2, feedback=self.report(a,NOW,2), now=NOW)
        self.assertEqual(out[0].fingerprint,a.fingerprint)

    def test_only_recent_repeated_failure_excludes(self):
        a = self.make("a.example.com","🇩🇪 1ms")
        for age, attempts, should_keep in ((20,3,False),(20,1,True),(86401,3,True),(-301,3,True)):
            with self.subTest(age=age,attempts=attempts):
                out = ranking.select_candidates([a],1,feedback=self.report(a,NOW-age,0,attempts),now=NOW)
                self.assertEqual(bool(out),should_keep)

    def test_endpoint_duplicates_do_not_consume_failover_slots(self):
        a = self.make("a.example.com","🇩🇪 10ms",path="/one")
        a2 = self.make("a.example.com","🇩🇪 20ms",path="/two")
        b = self.make("b.example.com","🇩🇪 30ms",path="/one")
        chosen = ranking.select_candidates([a,a2,b],3)
        self.assertEqual({c.host for c in chosen},{a.host,b.host})
        self.assertEqual(len(chosen),2)

    def test_no_ping_as_speed_or_mobile_claim(self):
        d = self.make("a.example.com","🇩🇪 1ms")
        self.assertFalse(ranking.select_candidates([d],1,mode="speed"))
        self.assertIsNone(self.make("b.example.com","🇩🇪 TCP only 5ms","mobile"))
        f = fixtures()
        f["speed"] = [uri("s.example.com", "🇩🇪 1ms")]
        p,_ = checker.build_subscription(f)
        self.assertTrue(any("скорость не измерена" in o["remarks"].lower() for o in p))
        self.assertFalse(any("мбит" in o["remarks"].lower() for o in p))

    def test_invalid_feedback_file_cannot_switch_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"report.json"
            p.write_text(json.dumps({"schema": 2,"measurements": {}}))
            with self.assertRaises(ValueError):
                ranking.load_feedback(p)


class RollbackAndCli(unittest.TestCase):
    def test_all_three_outputs_stay_consistent_on_failed_replace(self):
        p, b = checker.build_subscription(fixtures())
        for failure_name in ("subscription.txt","subscription_legacy.txt","backup.txt"):
            with self.subTest(failed=failure_name), tempfile.TemporaryDirectory() as d:
                paths = [Path(d)/n for n in ("subscription.txt","subscription_legacy.txt","backup.txt")]
                originals = {v: bytes([i + 65]) for i,v in enumerate(paths)}
                for path,raw in originals.items():
                    path.write_bytes(raw)
                replace = checker.os.replace
                def reject_one(src,dst):
                    if Path(dst).name == failure_name:
                        raise OSError("test replacement failure")
                    return replace(src,dst)
                with mock.patch.object(checker.os,"replace",side_effect=reject_one), self.assertRaises(OSError):
                    checker.publish_pair(d,p,b)
                self.assertEqual({v:v.read_bytes() for v in paths},originals)
                self.assertEqual(set(Path(d).iterdir()),set(paths))

    def test_modern_legacy_and_backup_match(self):
        feeds = fixtures()
        feeds["normal"].extend([
            "trojan://synthetic%3Atest@t.example.com:443?security=tls&sni=edge.example.com#%F0%9F%87%A7%F0%9F%87%AA",
            "vmess://" + b64(json.dumps(dict(v="2",ps="🇯🇵",add="v.example.com",port="443",id=ID,
                aid="0",net="ws",type="none",host="edge.example.com",path="/x",tls="tls",sni="edge.example.com")))])
        p, b = checker.build_subscription(feeds)
        with tempfile.TemporaryDirectory() as d:
            checker.publish_pair(d,p,b)
            root = Path(d)
            modern=json.loads((root/"subscription.txt").read_text())
            legacy=json.loads((root/"subscription_legacy.txt").read_text())
            backup=base64.b64decode((root/"backup.txt").read_bytes(),validate=True).decode().splitlines()
        self.assertEqual(legacy,p)
        self.assertEqual(backup,b)
        self.assertEqual(len(modern),len(legacy))
        seen_protocols=set()
        for before,after in zip(legacy,modern):
            self.assertEqual({k:v for k,v in before.items() if k != "outbounds"},
                             {k:v for k,v in after.items() if k != "outbounds"})
            self.assertEqual(len(before["outbounds"]),len(after["outbounds"]))
            for a,z in zip(before["outbounds"],after["outbounds"]):
                if a["protocol"] == "blackhole":
                    self.assertEqual(a,z)
                    continue
                seen_protocols.add(z["protocol"])
                self.assertEqual(z,parser.modernize_outbound(a))
                modern_settings=z["settings"]
                self.assertEqual(modern_settings["address"],parser.endpoint_key(a)[0])
                self.assertNotIn("servers",modern_settings)
                self.assertNotIn("vnext",modern_settings)
                self.assertIn("password" if z["protocol"] == "trojan" else "id",modern_settings)
        self.assertEqual(seen_protocols,{"vless","vmess","trojan"})

    def test_checker_cli_success_and_error_are_redacted(self):
        with tempfile.TemporaryDirectory() as d:
            argv = ["checker.py","--output-dir",d]
            f = fixtures()
            mapping = {url: ("\n".join(f[key])).encode() for key,url in checker.SOURCES.items()}
            output = io.StringIO()
            with mock.patch("sys.argv",argv), mock.patch.object(checker,"fetch",side_effect=mapping.__getitem__), \
                 contextlib.redirect_stdout(output):
                self.assertEqual(checker.main(),0)
            before = (Path(d)/"backup.txt").read_bytes()
            with mock.patch("sys.argv",argv), mock.patch.object(checker,"fetch",side_effect=OSError(ID)), \
                 contextlib.redirect_stdout(output):
                self.assertNotEqual(checker.main(),0)
            self.assertEqual(before,(Path(d)/"backup.txt").read_bytes())
            self.assertNotIn(ID,output.getvalue())
            self.assertNotIn("example.com",output.getvalue())
            self.assertNotIn("vless://",output.getvalue())


class LocalDiagnostics(unittest.TestCase):
    def test_refuses_missing_consent_remote_host_and_invalid_port(self):
        cid = "a"*64
        opts = [["--candidate-id",cid],["--authorized","--candidate-id",cid,"--port","0"],
                ["--authorized","--candidate-id","invalid"]]
        for cli_args in opts:
            with self.subTest(argv=cli_args[-1]), mock.patch.object(local_check,"probe") as probe, \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertNotEqual(local_check.cli(cli_args),0)
                probe.assert_not_called()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit), \
             mock.patch.object(local_check,"probe",side_effect=AssertionError("unexpected network")):
            local_check.cli(["--authorized","--candidate-id",cid,"--host","not-local.example.com"])

    def test_generated_backup_diagnostic_accepts_single_node_not_balancer(self):
        p,b = checker.build_subscription(fixtures())
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"backup.txt"
            j=Path(d)/"subscription.txt"
            out=Path(d)/"health.json"
            f.write_text(b64("\n".join(b)))
            j.write_text(json.dumps(p))
            listing=io.StringIO()
            with contextlib.redirect_stdout(listing), mock.patch.object(local_check,"probe") as checker_probe:
                self.assertEqual(local_check.cli(["--list-profiles",str(f)]),0)
                checker_probe.assert_not_called()
            self.assertEqual(listing.getvalue().splitlines()[0],
                             "1: "+parser.fingerprint(parser.outbound(b[0])[2]))
            self.assertNotIn("example.com",listing.getvalue())
            self.assertNotIn(ID,listing.getvalue())
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                 mock.patch.object(local_check,"probe",return_value=54) as checker_probe:
                args=["--authorized","--attempts","1","--index","1","--output",str(out),"--profile"]
                self.assertNotEqual(local_check.cli(args+[str(j)]),0)
                checker_probe.assert_not_called()
                self.assertEqual(local_check.cli(args+[str(f)]),0)
                checker_probe.assert_called_once()
            self.assertIn(parser.fingerprint(parser.outbound(b[0])[2]),json.loads(out.read_bytes())["measurements"])

    def test_private_report_has_only_opaque_id_and_aggregates(self):
        cid = "b"*64
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"health.json"
            with mock.patch.object(local_check,"probe",side_effect=[60,None,20]) as probe, \
                 mock.patch.object(local_check.time,"sleep"), contextlib.redirect_stdout(io.StringIO()):
                status=local_check.cli(["--authorized","--candidate-id",cid,"--output",str(path)])
            self.assertEqual(status,0)
            self.assertEqual(probe.call_count,3)
            doc = json.loads(path.read_text())
            self.assertEqual(set(doc),{"schema","measurements"})
            self.assertEqual(set(doc["measurements"]),{cid})
            item = doc["measurements"][cid]
            self.assertEqual(set(item),{"timestamp","successes","attempts","median_ms"})
            self.assertEqual((item["successes"],item["attempts"],item["median_ms"]),(2,3,40))

    def test_mock_http_proxy_is_loopback_and_tls_verified(self):
        from ssl import CERT_REQUIRED
        with mock.patch.object(local_check.http.client,"HTTPSConnection") as connector:
            conn = connector.return_value
            conn.getresponse.return_value.__enter__.return_value.status = 204
            self.assertIsNotNone(local_check.probe(32112,2))
            self.assertEqual(connector.call_args.args[:2],("127.0.0.1",32112))
            ctx = connector.call_args.kwargs["context"]
            self.assertEqual(ctx.verify_mode, CERT_REQUIRED)
            self.assertTrue(ctx.check_hostname)
            conn.set_tunnel.assert_called_once_with(local_check.CHECK_HOST,443)
            conn.close.assert_called_once()

class NativeXray(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("XRAY_BIN"), "XRAY_BIN not set (optional offline core config test)")
    def test_native_config_validation(self):
        # run -test parses/builds the config and exits; never starts the proxy/core.
        binary=Path(os.environ["XRAY_BIN"]).resolve()
        fixtures_by_scheme = []
        for proto in ("vless","trojan","vmess"):
            for transport in ("tcp","ws","grpc","httpupgrade","xhttp"):
                if proto == "vmess":
                    u="vmess://"+b64(json.dumps(dict(v="2",ps="🇯🇵 unit",add="unit.example.com",port="443",
                        id=ID,aid="0",net=transport,type="none",path="svc" if transport=="grpc" else "" if transport=="tcp" else "/x",
                        tls="tls",sni="unit.example.com")))
                else:
                    d={"serviceName":"svc"} if transport == "grpc" else {"path":"/x"} if transport !="tcp" else {}
                    u=uri("unit.example.com", "🇯🇵 unit", transport, **d)
                    if proto=="trojan":
                        u=u.replace("vless://"+ID+"@", "trojan://synthetic%3Atest@")
                fixtures_by_scheme.append((proto,transport, u))
        fixtures_by_scheme.extend([
            ("vless","tcp-http",uri("unit.example.com","unit", "tcp", headerType="http",
                path="/sample",host="unit.example.com")),
            ("vless","REALITY",uri("unit.example.com","unit","tcp", security="reality",
                pbk=base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("="),
                sid="00",flow="xtls-rprx-vision",fp="chrome")),
        ])
        with tempfile.TemporaryDirectory() as d:
            config = Path(d)/"config.json"
            def verify(profile):
                config.write_text(json.dumps(profile))
                proc=subprocess.run([str(binary),"run","-test","-config",str(config)],cwd=d,
                                    text=True,capture_output=True,timeout=12,check=False)
                # Synthetic config only; do not dump the full config / credentials on failure.
                self.assertEqual(proc.returncode,0, (proc.stderr+proc.stdout)[-1400:])
            for proto,transport,u in fixtures_by_scheme:
                with self.subTest(protocol=proto,transport=transport):
                    f={"normal":[u],"mobile":[u],"speed":[u]}
                    generated,_=checker.build_subscription(f)
                    verify(checker.modern_profiles(generated)[0])
            p,_=checker.build_subscription(fixtures())
            for profile in checker.modern_profiles(p):
                with self.subTest(mode=profile["remarks"]):
                    verify(profile)


if __name__ == "__main__":
    unittest.main()
