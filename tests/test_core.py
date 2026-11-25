"""离线自测：不依赖真实网络也能验证契约、分类规则和增量落库语义。

运行：python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secagent.core.contract import ModuleResult, ModuleSpec, ParamError
from secagent.core.db import Database
from secagent.modules.lan_scan import classify


class TestSpecValidation(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = ModuleSpec(
            name="demo", title="演示", description="x",
            parameters={
                "type": "object",
                "properties": {
                    "n": {"type": "integer", "minimum": 1, "maximum": 10},
                    "flag": {"type": "boolean"},
                    "mode": {"type": "string", "enum": ["a", "b"]},
                },
                "required": ["n"],
                "additionalProperties": False,
            },
            handler=lambda **k: ModuleResult.ok("ok"),
        )

    def test_string_to_int_coercion(self) -> None:
        self.assertEqual(self.spec.validate({"n": "5"})["n"], 5)

    def test_required_missing(self) -> None:
        with self.assertRaises(ParamError):
            self.spec.validate({})

    def test_range(self) -> None:
        with self.assertRaises(ParamError):
            self.spec.validate({"n": 99})

    def test_enum(self) -> None:
        with self.assertRaises(ParamError):
            self.spec.validate({"n": 1, "mode": "c"})

    def test_unknown_param(self) -> None:
        with self.assertRaises(ParamError):
            self.spec.validate({"n": 1, "bogus": 1})


class TestClassify(unittest.TestCase):
    def test_ssh_only_is_linux_server(self) -> None:
        v = classify.classify([22])
        self.assertEqual(v["device_type"], "Linux/Unix 服务器")
        self.assertTrue(v["is_server"])

    def test_rdp_is_windows_server(self) -> None:
        v = classify.classify([135, 139, 445, 3389])
        self.assertEqual(v["device_type"], "Windows 服务器")

    def test_mysql_is_db(self) -> None:
        v = classify.classify([22, 3306])
        self.assertEqual(v["device_type"], "数据库/缓存服务器")

    def test_cups_alone_is_not_printer(self) -> None:
        # 631 单独出现多为 Linux 上的 CUPS，不应判成打印设备
        v = classify.classify([22, 445, 631, 2049])
        self.assertNotEqual(v["device_type"], "打印设备")

    def test_printer_with_vendor(self) -> None:
        v = classify.classify([80, 631], mac="3C:A8:2A:00:00:01")
        self.assertEqual(v["device_type"], "打印设备")
        self.assertFalse(v["is_server"])

    def test_gateway_is_network_device(self) -> None:
        v = classify.classify([23, 80, 443], ip="192.168.8.254",
                              gateway_ip="192.168.8.254")
        self.assertEqual(v["device_type"], "网络设备")
        self.assertFalse(v["is_server"])

    def test_iap_print_port(self) -> None:
        v = classify.classify([9100])
        self.assertEqual(v["device_type"], "打印设备")


class TestDatabaseIncremental(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.db = Database(os.path.join(self.tmp, "t.db"))
        self.scan1 = self.db.begin_scan("lan_scan", "10.0.0.0/24", {})
        self.host = {
            "ip": "10.0.0.5", "mac": "00:0C:29:00:00:01", "vendor": "VMware",
            "hostname": "", "device_type": "Linux/Unix 服务器", "os_guess": "Linux/Unix",
            "is_server": True, "open_ports": "22", "port_count": 1,
            "last_seen": "2026-01-01T00:00:00+08:00",
        }

    def tearDown(self) -> None:
        self.db.close()

    def test_first_seen_preserved_on_rescan(self) -> None:
        hid, created, _ = self.db.upsert_host(self.host, self.scan1)
        self.assertTrue(created)
        row1 = self.db.get_host("10.0.0.5")
        self.assertEqual(row1["scan_count"], 1)

        scan2 = self.db.begin_scan("lan_scan", "10.0.0.0/24", {})
        hid2, created2, _ = self.db.upsert_host(
            dict(self.host, device_type="Web 服务器", open_ports="22,80", port_count=2),
            scan2)
        self.assertFalse(created2)
        self.assertEqual(hid, hid2)
        row2 = self.db.get_host("10.0.0.5")
        self.assertEqual(row2["first_seen"], row1["first_seen"])
        self.assertEqual(row2["scan_count"], 2)
        self.assertEqual(row2["device_type"], "Web 服务器")

    def test_port_closed_when_disappears(self) -> None:
        hid, _, _ = self.db.upsert_host(self.host, self.scan1)
        self.db.sync_ports(hid, [{"port": 22, "service": "ssh", "category": "ssh"}])
        opened, closed = self.db.sync_ports(hid, [{"port": 80, "service": "http",
                                                   "category": "web"}])
        self.assertEqual(opened, [80])
        self.assertEqual(closed, [22])
        states = {r["port"]: r["state"] for r in
                  self.db.conn.execute("SELECT port, state FROM ports WHERE host_id=?", (hid,))}
        self.assertEqual(states[22], "closed")
        self.assertEqual(states[80], "open")

    def test_event_recorded_for_new_host(self) -> None:
        hid, _, _ = self.db.upsert_host(self.host, self.scan1)
        events = [r["event"] for r in
                  self.db.conn.execute("SELECT event FROM host_events WHERE host_id=?", (hid,))]
        self.assertIn("new_host", events)

    def test_mark_down(self) -> None:
        self.db.upsert_host(self.host, self.scan1)
        self.assertEqual(self.db.mark_down(["10.0.0.5"]), 1)
        self.assertEqual(self.db.get_host("10.0.0.5")["status"], "down")
        self.assertEqual(self.db.overview()["hosts_up"], 0)


class TestAssetQuery(unittest.TestCase):
    def setUp(self) -> None:
        from secagent.modules.asset_query import AssetQueryModule
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "q.db")
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        for ip, mac, dtype, ports, is_server in [
            ("10.0.0.1", "00:0C:29:00:00:01", "Web 服务器", "22,80,443", 1),
            ("10.0.0.2", "00:0C:29:00:00:02", "数据库/缓存服务器", "22,3306", 1),
            ("10.0.0.3", "3C:A8:2A:00:00:03", "打印设备", "80,9100", 0),
        ]:
            hid, _, _ = db.upsert_host({
                "ip": ip, "mac": mac, "device_type": dtype, "is_server": bool(is_server),
                "open_ports": ports, "port_count": len(ports.split(",")),
            }, scan)
            db.sync_ports(hid, [{"port": int(p)} for p in ports.split(",")])
        db.finish_scan(scan, "success", {"hosts_alive": 3, "servers": 2})
        db.close()
        self.mod = AssetQueryModule(self.db_path)

    def test_servers_only_default(self) -> None:
        result = self.mod.run()
        self.assertEqual(result.data["count"], 2)

    def test_filter_by_device_type(self) -> None:
        result = self.mod.run(device_type="Web")
        self.assertEqual([h["ip"] for h in result.data["hosts"]], ["10.0.0.1"])

    def test_filter_by_port(self) -> None:
        result = self.mod.run(port=3306)
        self.assertEqual([h["ip"] for h in result.data["hosts"]], ["10.0.0.2"])

    def test_include_non_server(self) -> None:
        result = self.mod.run(server_only=False)
        self.assertEqual(result.data["count"], 3)

    def test_missing_db_is_not_error(self) -> None:
        from secagent.modules.asset_query import AssetQueryModule
        mod = AssetQueryModule(os.path.join(self.tmp, "nope.db"))
        result = mod.run()
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["count"], 0)


class TestAssetTable(unittest.TestCase):
    def setUp(self) -> None:
        from secagent.modules.asset_table import AssetTableModule
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "t.db")
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        rows = [
            ("10.0.0.9", "db01", "数据库/缓存服务器"),
            ("10.0.0.8", "", "Web 服务器"),
            ("10.0.0.7", "web01", "Web 服务器"),
            ("10.0.0.6", "", "数据库/缓存服务器"),
        ]
        for ip, name, dtype in rows:
            db.upsert_host({"ip": ip, "hostname": name, "device_type": dtype,
                            "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {"hosts_alive": 4, "servers": 4})
        db.close()
        self.mod = AssetTableModule(self.db_path)

    def test_named_first_then_by_type(self) -> None:
        result = self.mod.run()
        ips = [r["ip"] for r in result.data["rows"]]
        # 有主机名的按类型(Web→数据库)在前，无主机名的按类型排在后
        self.assertEqual(ips, ["10.0.0.7", "10.0.0.9", "10.0.0.8", "10.0.0.6"])

    def test_last_updated_present(self) -> None:
        result = self.mod.run()
        self.assertTrue(result.data["last_updated"])
        self.assertIn("数据更新时间", result.data["header"])
        self.assertIn("数据更新时间", result.summary)

    def test_markdown_has_headers_and_rows(self) -> None:
        result = self.mod.run()
        md = result.data["markdown"]
        self.assertIn("| IP | 主机名 | 类型 | 开放端口 | 状态 |", md)
        self.assertEqual(md.count("\n| 10.0.0."), 4)

    def test_servers_only_filter(self) -> None:
        result = self.mod.run(servers_only=True)
        self.assertEqual(result.data["count"], 4)

    def test_limit(self) -> None:
        result = self.mod.run(limit=2)
        self.assertEqual(result.data["shown"], 2)
        self.assertEqual(result.data["count"], 4)


class TestCredential(unittest.TestCase):
    def setUp(self) -> None:
        from secagent.modules.credential import CredentialModule
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "c.db")
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "10.0.0.5", "device_type": "Linux/Unix 服务器",
                        "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        self.mod = CredentialModule(self.db_path)

    def _read(self):
        return Database(self.db_path)

    def test_missing_ip_errors(self) -> None:
        r = self.mod.run(ip="", username="root", password="x")
        self.assertEqual(r.status, "error")
        self.assertIn("IP", r.error)

    def test_missing_username_errors(self) -> None:
        r = self.mod.run(ip="10.0.0.5", username="", password="x")
        self.assertEqual(r.status, "error")
        self.assertIn("用户名", r.error)

    def test_missing_secret_errors(self) -> None:
        r = self.mod.run(ip="10.0.0.5", username="root")
        self.assertEqual(r.status, "error")
        self.assertIn("缺少凭证内容", r.error)
        # 未落库
        with Database(self.db_path) as db:
            self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0], 0)

    def test_save_masks_and_encrypts(self) -> None:
        r = self.mod.run(ip="10.0.0.5", username="root", password="S3cret!中文")
        self.assertEqual(r.status, "success")
        self.assertEqual(r.data["secret_masked"], "******")
        self.assertNotIn("S3cret", str(r.data))
        with Database(self.db_path) as db:
            row = db.conn.execute("SELECT secret_enc FROM credentials").fetchone()
            self.assertNotIn("S3cret", row["secret_enc"])
            cred = db.get_credential("10.0.0.5", reveal=True)
            self.assertEqual(cred["secret"], "S3cret!中文")
            self.assertEqual(cred["username"], "root")
            self.assertEqual(db.get_credential("10.0.0.5")["secret"], "******")

    def test_update_keeps_single_row(self) -> None:
        self.mod.run(ip="10.0.0.5", username="root", password="a")
        r2 = self.mod.run(ip="10.0.0.5", username="admin", password="b")
        self.assertEqual(r2.status, "success")
        self.assertFalse(r2.data["created"])
        with Database(self.db_path) as db:
            self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0], 1)
            self.assertEqual(db.get_credential("10.0.0.5", reveal=True)["secret"], "b")

    def test_unknown_host_errors(self) -> None:
        r = self.mod.run(ip="10.0.0.99", username="root", password="x")
        self.assertEqual(r.status, "error")
        self.assertIn("资产库里没有", r.error)

    def test_scan_does_not_touch_credentials(self) -> None:
        self.mod.run(ip="10.0.0.5", username="root", password="keepme")
        with Database(self.db_path) as db:
            scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
            hid, _, _ = db.upsert_host({"ip": "10.0.0.5", "device_type": "Web 服务器",
                                        "is_server": True, "open_ports": "22,80",
                                        "port_count": 2}, scan)
            db.sync_ports(hid, [{"port": 22}, {"port": 80}])
            db.finish_scan(scan, "success", {})
            self.assertEqual(db.get_credential("10.0.0.5", reveal=True)["secret"], "keepme")

    def test_asset_table_has_credential_column(self) -> None:
        from secagent.modules.asset_table import AssetTableModule
        self.mod.run(ip="10.0.0.5", username="root", password="x")
        result = AssetTableModule(self.db_path).run()
        self.assertIn("凭证", result.data["markdown"].split("\n")[0])
        self.assertIn("✓ root", result.data["markdown"])
        self.assertEqual(result.data["credential_count"], 1)

    def test_asset_query_exposes_credential(self) -> None:
        from secagent.modules.asset_query import AssetQueryModule
        self.mod.run(ip="10.0.0.5", username="root", password="x")
        q = AssetQueryModule(self.db_path)
        only = q.run(only_with_credential=True)
        self.assertEqual(only.data["count"], 1)
        self.assertEqual(only.data["hosts"][0]["credential"], "root")
        # 没有凭证的主机不会被这个筛选命中
        self.assertEqual(q.run(only_with_credential=False).data["hosts"][0]["credential"], "root")


class TestAuthCheck(unittest.TestCase):
    def setUp(self) -> None:
        from secagent.modules.auth_check import HostAuthCheckModule
        from secagent.modules.credential import CredentialModule
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "a.db")
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "127.0.0.1", "device_type": "Windows 服务器",
                        "is_server": True, "open_ports": "445", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        CredentialModule(self.db_path).run(ip="127.0.0.1", username="administrator",
                                           password="x")
        self.mod = HostAuthCheckModule(self.db_path)

    def test_requires_explicit_confirm(self) -> None:
        r = self.mod.run(ip="127.0.0.1", confirm=False)
        self.assertEqual(r.status, "error")
        self.assertIn("需要用户明确同意", r.error)
        self.assertIn("未执行", r.summary)

    def test_no_credential_errors(self) -> None:
        from secagent.modules.auth_check import HostAuthCheckModule
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "127.0.0.2", "device_type": "Linux/Unix 服务器",
                        "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        r = HostAuthCheckModule(self.db_path).run(ip="127.0.0.2", confirm=True)
        self.assertEqual(r.status, "error")
        self.assertIn("还没有登记凭证", r.error)

    def test_dry_run_does_not_authenticate(self) -> None:
        r = self.mod.run(ip="127.0.0.1", confirm=True, dry_run=True)
        self.assertEqual(r.status, "success")
        self.assertFalse(r.data["executed"])
        self.assertIn("channels", r.data)

    def test_error_code_mapping(self) -> None:
        from secagent.modules.auth_check.module import CODE_MEANING, _parse_error_code
        self.assertEqual(_parse_error_code("系统发生 1326 错误。"), 1326)
        self.assertEqual(CODE_MEANING[1326], "用户名或密码错误")
        self.assertEqual(CODE_MEANING[1909], "账户已被锁定")


class TestHostFacts(unittest.TestCase):
    def setUp(self) -> None:
        from secagent.modules.credential import CredentialModule
        from secagent.modules.host_facts import HostFactsModule
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "f.db")
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "127.0.0.1", "device_type": "Linux/Unix 服务器",
                        "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        CredentialModule(self.db_path).run(ip="127.0.0.1", username="root", password="x")
        self.mod = HostFactsModule(self.db_path)

    def test_requires_confirm(self) -> None:
        r = self.mod.run(ip="127.0.0.1", confirm=False)
        self.assertEqual(r.status, "error")
        self.assertIn("需要用户明确同意", r.error)

    def test_no_credential(self) -> None:
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "127.0.0.2", "device_type": "Linux/Unix 服务器",
                        "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        r = self.mod.run(ip="127.0.0.2", confirm=True)
        self.assertEqual(r.status, "error")
        self.assertIn("还没有登记凭证", r.error)

    def test_dry_run(self) -> None:
        r = self.mod.run(ip="127.0.0.1", confirm=True, dry_run=True)
        self.assertEqual(r.status, "success")
        self.assertFalse(r.data["executed"])

    def test_parse_and_derive(self) -> None:
        from secagent.modules.host_facts.module import _derive, _parse_sections
        text = ("###os\nCentOS release 6.5 (Final)\n###kernel\n2.6.32-431\n"
                "###cpu\n4\n###mem\nMemTotal:        8193408 kB\n"
                "###disk\n/dev/mapper/lv_root 41G 38G 724M 99% /\n"
                "###uptime\n66974193.44 255834811.88\n")
        sections = _parse_sections(text)
        self.assertEqual(sections["kernel"], "2.6.32-431")
        d = _derive(sections)
        self.assertEqual(d["os_name"], "CentOS release 6.5 (Final)")
        self.assertEqual(d["cpu"], 4)
        self.assertEqual(d["mem_total_mb"], 8001)
        self.assertEqual(d["disk_used_pct"], 99)
        self.assertAlmostEqual(d["uptime_days"], 775.2, places=1)

    def test_save_and_read_facts(self) -> None:
        db = Database(self.db_path)
        host = db.get_host("127.0.0.1")
        db.save_facts(int(host["id"]), "ssh", "basic",
                      {"kernel": "2.6.32"}, {"os_name": "CentOS 6.5", "kernel": "2.6.32"})
        latest = db.latest_facts("127.0.0.1")
        self.assertEqual(latest["os_name"], "CentOS 6.5")
        self.assertEqual(latest["payload"]["kernel"], "2.6.32")
        db.close()

    def test_host_key_pinning_detects_change(self) -> None:
        db = Database(self.db_path)
        host = db.get_host("127.0.0.1")
        db.remember_host_key(int(host["id"]), "ssh-rsa", "aaaa")
        self.assertEqual(db.host_key_fingerprint(int(host["id"]))["fingerprint"], "aaaa")
        db.remember_host_key(int(host["id"]), "ssh-rsa", "bbbb")
        self.assertEqual(db.host_key_fingerprint(int(host["id"]))["fingerprint"], "bbbb")
        db.close()


class TestFactsRefresh(unittest.TestCase):
    def setUp(self) -> None:
        from secagent.modules.credential import CredentialModule
        from secagent.modules.facts_refresh import FactsRefreshModule
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "r.db")
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        for ip in ("10.0.0.1", "10.0.0.2"):
            db.upsert_host({"ip": ip, "device_type": "Linux/Unix 服务器",
                            "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        CredentialModule(self.db_path).run(ip="10.0.0.1", username="root", password="x",
                                           protocol="ssh")
        CredentialModule(self.db_path).run(ip="10.0.0.2", username="admin", password="y",
                                           protocol="rdp")
        self.mod = FactsRefreshModule(self.db_path)

    def test_requires_confirm(self) -> None:
        r = self.mod.run(confirm=False)
        self.assertEqual(r.status, "error")
        self.assertIn("需要用户明确同意", r.error)

    def test_dry_run_lists_only_credentialed_hosts(self) -> None:
        r = self.mod.run(dry_run=True)
        self.assertEqual(r.status, "success")
        self.assertFalse(r.data["executed"])
        self.assertEqual({t["ip"] for t in r.data["targets"]}, {"10.0.0.1", "10.0.0.2"})

    def test_skips_non_ssh_protocol(self) -> None:
        r = self.mod.run(confirm=True)
        self.assertEqual(r.status, "success")
        skipped = [x for x in r.data["results"] if x["status"] == "skipped"]
        self.assertEqual([x["ip"] for x in skipped], ["10.0.0.2"])
        self.assertIn("仅支持 SSH", skipped[0]["reason"])

    def test_no_credential_hosts(self) -> None:
        from secagent.modules.facts_refresh import FactsRefreshModule
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "empty.db")
        db = Database(path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "10.0.0.9", "device_type": "Linux/Unix 服务器",
                        "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        r = FactsRefreshModule(path).run(confirm=True)
        self.assertEqual(r.status, "success")
        self.assertEqual(r.data["total"], 0)
        self.assertIn("还没有任何带凭证的设备", r.summary)

    def test_only_filter(self) -> None:
        r = self.mod.run(dry_run=True, only=["10.0.0.2"])
        self.assertEqual([t["ip"] for t in r.data["targets"]], ["10.0.0.2"])


class TestFactsView(unittest.TestCase):
    def setUp(self) -> None:
        from secagent.modules.facts_view import FactsViewModule
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "v.db")
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        hid, _, _ = db.upsert_host({"ip": "10.0.0.7", "device_type": "Linux/Unix 服务器",
                                    "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.save_facts(hid, "ssh", "basic",
                      {"os": "CentOS release 6.5", "kernel": "2.6.32-431",
                       "cpu": "4", "disk": "/dev/mapper/x 41G 30G 8G 82% /"},
                      {"os_name": "CentOS release 6.5", "kernel": "2.6.32-431",
                       "mem_total_mb": 8001, "disk_used_pct": 82, "uptime_days": 775.9})
        self.hid = hid
        db.close()
        self.mod = FactsViewModule(self.db_path)

    def test_reads_snapshot_from_db(self) -> None:
        r = self.mod.run(ip="10.0.0.7")
        self.assertEqual(r.status, "success")
        self.assertTrue(r.data["has_snapshot"])
        self.assertEqual(r.data["derived"]["os_name"], "CentOS release 6.5")
        self.assertEqual(r.data["derived"]["disk_used_pct"], 82)
        self.assertIn("采集于", r.summary)
        self.assertFalse(r.data["stale"])

    def test_stale_when_old(self) -> None:
        db = Database(self.db_path)
        db.conn.execute("UPDATE host_facts SET collected_at='2020-01-01T00:00:00+08:00'")
        db.conn.commit()
        db.close()
        r = self.mod.run(ip="10.0.0.7")
        self.assertTrue(r.data["stale"])
        self.assertIn("数据已过期", r.summary)

    def test_no_snapshot_returns_hint(self) -> None:
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "10.0.0.8", "device_type": "Linux/Unix 服务器",
                        "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        r = self.mod.run(ip="10.0.0.8")
        self.assertEqual(r.status, "success")
        self.assertFalse(r.data["has_snapshot"])
        self.assertIn("还没有采集过", r.summary)

    def test_unknown_host(self) -> None:
        r = self.mod.run(ip="10.0.0.200")
        self.assertEqual(r.status, "error")


class TestBaseline(unittest.TestCase):
    def _sections(self, **over):
        base = {
            "ssh": "PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords no",
            "empty_pw": "", "uid0": "root", "sudo": "", "suid": "/usr/bin/passwd\n/usr/bin/sudo",
            "fw": "rules=0\ninactive\n", "selinux": "Permissive",
            "pwp": "PASS_MAX_DAYS 99999\nPASS_MIN_LEN 5",
            "kernel": "kernel-2.6.32-754.el6.x86_64  Thu 22 Nov 2018 10:00:00 AM CST",
            "os": "CentOS release 6.5 (Final)",
            "listen": "tcp 0 0 0.0.0.0:1521 0.0.0.0:* LISTEN",
        }
        base.update(over)
        return base

    def test_findings_for_bad_host(self) -> None:
        from secagent.modules.baseline.module import evaluate, summarize
        findings = evaluate(self._sections())
        fm = {f["id"]: f for f in findings}
        self.assertEqual(fm["ssh_root_login"]["status"], "fail")
        self.assertEqual(fm["ssh_root_login"]["severity"], "high")
        self.assertEqual(fm["firewall_disabled"]["status"], "fail")
        self.assertEqual(fm["db_exposed"]["status"], "fail")
        self.assertEqual(fm["os_eol"]["status"], "fail")
        self.assertEqual(fm["password_policy"]["status"], "fail")
        self.assertEqual(fm["kernel_outdated"]["status"], "fail")
        stats = summarize(findings)
        self.assertGreaterEqual(stats["counts"]["high"], 3)

    def test_empty_password_is_critical(self) -> None:
        from secagent.modules.baseline.module import evaluate
        fm = {f["id"]: f for f in evaluate(self._sections(empty_pw="oracle\nnobody"))}
        self.assertEqual(fm["empty_password_accounts"]["status"], "fail")
        self.assertEqual(fm["empty_password_accounts"]["severity"], "critical")

    def test_multiple_uid0_is_critical(self) -> None:
        from secagent.modules.baseline.module import evaluate
        fm = {f["id"]: f for f in evaluate(self._sections(uid0="root\ntoor"))}
        self.assertEqual(fm["uid0_accounts"]["status"], "fail")
        self.assertEqual(fm["uid0_accounts"]["severity"], "critical")

    def test_good_host_passes(self) -> None:
        from secagent.modules.baseline.module import evaluate
        good = self._sections(
            ssh="PermitRootLogin no\nPasswordAuthentication no",
            uid0="root", fw="rules=42\nactive\n",
            selinux="Enforcing", pwp="PASS_MAX_DAYS 90\nPASS_MIN_LEN 12",
            kernel="kernel-5.14.0 x86_64  Mon 01 Sep 2025 10:00:00 AM CST",
            os="Rocky Linux release 9.3 (Blue Onyx)", listen="")
        fm = {f["id"]: f for f in evaluate(good)}
        self.assertEqual(fm["ssh_root_login"]["status"], "pass")
        self.assertEqual(fm["firewall_disabled"]["status"], "pass")
        self.assertEqual(fm["os_eol"]["status"], "pass")

    def test_requires_confirm_and_credential(self) -> None:
        from secagent.modules.baseline import ConfigBaselineModule
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "b.db")
        db = Database(path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "127.0.0.1", "device_type": "Linux/Unix 服务器",
                        "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        mod = ConfigBaselineModule(path)
        r1 = mod.run(ip="127.0.0.1", confirm=True)
        self.assertEqual(r1.status, "error")
        self.assertIn("还没有登记凭证", r1.error)
        from secagent.modules.credential import CredentialModule
        CredentialModule(path).run(ip="127.0.0.1", username="root", password="x")
        r2 = mod.run(ip="127.0.0.1", confirm=False)
        self.assertEqual(r2.status, "error")
        self.assertIn("需要用户明确同意", r2.error)
        r3 = mod.run(ip="127.0.0.1", confirm=True, dry_run=True)
        self.assertEqual(r3.status, "success")
        self.assertFalse(r3.data["executed"])

    def test_save_and_read_run(self) -> None:
        from secagent.modules.baseline.module import evaluate, summarize
        db = Database(os.path.join(tempfile.mkdtemp(), "s.db"))
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        hid, _, _ = db.upsert_host({"ip": "10.0.0.5", "device_type": "Linux/Unix 服务器",
                                    "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        findings = evaluate(TestBaseline()._sections())
        stats = summarize(findings)
        db.save_baseline(hid, "CentOS 6.5", findings, stats["counts"])
        latest = db.latest_baseline("10.0.0.5")
        self.assertEqual(latest["critical"], stats["counts"]["critical"])
        self.assertTrue(any(f["id"] == "ssh_root_login" for f in latest["findings"]))
        db.close()


class TestAssetDiff(unittest.TestCase):
    def setUp(self) -> None:
        from secagent.modules.asset_diff import AssetDiffModule
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "d.db")
        db = Database(self.db_path)
        scan1 = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        a, _, _ = db.upsert_host({"ip": "10.0.0.1", "device_type": "Linux/Unix 服务器",
                                  "is_server": True, "open_ports": "22,80", "port_count": 2}, scan1)
        db.sync_ports(a, [{"port": 22}, {"port": 80}])
        b, _, _ = db.upsert_host({"ip": "10.0.0.2", "device_type": "Web 服务器",
                                  "is_server": True, "open_ports": "80", "port_count": 1}, scan1)
        db.sync_ports(b, [{"port": 80}])
        db.finish_scan(scan1, "success", {"hosts_alive": 2, "servers": 2})
        # 第一次扫描发现的两台算"历史资产"，避免被当成本次新增
        db.conn.execute(
            "UPDATE hosts SET first_seen='2026-01-01T00:00:00+08:00' "
            "WHERE ip IN ('10.0.0.1','10.0.0.2')")
        db.conn.execute(
            "UPDATE ports SET first_seen='2026-01-01T00:00:00+08:00' "
            "WHERE host_id IN (?,?)", (a, b))
        db.conn.commit()

        # 第二次：A 的 22 关闭、8080 新开，新增 C
        scan2 = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        a2, _, _ = db.upsert_host({"ip": "10.0.0.1", "device_type": "Linux/Unix 服务器",
                                   "is_server": True, "open_ports": "80,8080", "port_count": 2}, scan2)
        db.sync_ports(a2, [{"port": 80}, {"port": 8080}])
        c, _, _ = db.upsert_host({"ip": "10.0.0.3", "device_type": "Web 服务器",
                                  "is_server": True, "open_ports": "443", "port_count": 1}, scan2)
        db.sync_ports(c, [{"port": 443}])
        db.finish_scan(scan2, "success", {"hosts_alive": 2, "servers": 2})
        db.mark_down(["10.0.0.2"])

        # A 的两次详情快照：磁盘 50% → 90%（第一次早于时间窗）
        db.save_facts(a, "ssh", "basic", {"os": "CentOS 6.5"},
                      {"os_name": "CentOS 6.5", "disk_used_pct": 50, "uptime_days": 100})
        db.conn.execute(
            "UPDATE host_facts SET collected_at='2026-01-01T00:00:00+08:00' "
            "WHERE id=(SELECT MIN(id) FROM host_facts)")
        db.save_facts(a, "ssh", "basic", {"os": "CentOS 6.5"},
                      {"os_name": "CentOS 6.5", "disk_used_pct": 90, "uptime_days": 100.2})

        # A 的两次基线：root 直登 → 变为防火墙未启用（第一次早于时间窗）
        f1 = [{"id": "ssh_root_login", "title": "允许 root 直接登录 SSH", "status": "fail",
               "severity": "high", "evidence": "PermitRootLogin yes"}]
        f2 = [{"id": "firewall_disabled", "title": "未启用主机防火墙", "status": "fail",
               "severity": "high", "evidence": "iptables 规则行数 0"}]
        db.save_baseline(a, "CentOS 6.5", f1, {"high": 1})
        db.conn.execute(
            "UPDATE baseline_runs SET collected_at='2026-01-01T00:00:00+08:00' "
            "WHERE id=(SELECT MIN(id) FROM baseline_runs)")
        db.save_baseline(a, "CentOS 6.5", f2, {"high": 1})
        db.close()
        self.mod = AssetDiffModule(self.db_path)

    def test_detects_all_change_kinds(self) -> None:
        r = self.mod.run(hours=24)
        self.assertEqual(r.status, "success")
        c = r.data["counts"]
        self.assertEqual(c["hosts_new"], 1)        # 10.0.0.3
        self.assertEqual(c["hosts_down"], 1)       # 10.0.0.2
        self.assertEqual(c["ports_opened"], 1)     # 443
        self.assertEqual(c["ports_closed"], 1)     # 22
        self.assertGreaterEqual(c["facts_changed"], 1)
        self.assertEqual(c["baseline_new"], 1)     # firewall_disabled
        self.assertEqual(c["baseline_fixed"], 1)   # ssh_root_login
        types = {i["type"] for i in r.data["items"]}
        self.assertIn("facts_disk", types)
        self.assertIn("baseline_new", types)
        self.assertIn("baseline_fixed", types)

    def test_disk_jump_is_high(self) -> None:
        r = self.mod.run(hours=24)
        disk = [i for i in r.data["items"] if i["type"] == "facts_disk"][0]
        self.assertEqual(disk["severity"], "high")   # 90% 触发高危
        self.assertIn("50% → 90%", disk["title"])

    def test_window_excludes_everything(self) -> None:
        r = self.mod.run(since="2099-01-01T00:00:00+08:00")
        self.assertEqual(r.data["counts"]["hosts_new"], 0)
        self.assertIn("没有检测到", r.summary)

    def test_ip_filter(self) -> None:
        r = self.mod.run(hours=24, ip="10.0.0.3")
        self.assertEqual(r.data["counts"]["hosts_new"], 1)
        self.assertTrue(all(i["ip"] == "10.0.0.3" for i in r.data["items"]))


class TestRemoteExec(unittest.TestCase):
    def test_build_command_ok(self) -> None:
        from secagent.modules.remote_exec.module import build_command
        self.assertEqual(build_command("disk", {})[0], "df -h")
        self.assertEqual(build_command("memory", {})[0], "free -m")

    def test_unknown_action(self) -> None:
        from secagent.modules.remote_exec.module import build_command
        cmd, err = build_command("rm_rf", {})
        self.assertIsNone(cmd)
        self.assertIn("不支持的操作", err)

    def test_missing_param(self) -> None:
        from secagent.modules.remote_exec.module import build_command
        cmd, err = build_command("service_status", {})
        self.assertIsNone(cmd)
        self.assertIn("缺少参数", err)

    def test_rejects_command_injection(self) -> None:
        from secagent.modules.remote_exec.module import build_command
        for bad in ("nginx; rm -rf /", "nginx && id", "$(whoami)", "a`id`b", "ng inx"):
            cmd, err = build_command("service_status", {"service": bad})
            self.assertIsNone(cmd, bad)
            self.assertIn("非法字符", err)

    def test_rejects_path_traversal(self) -> None:
        from secagent.modules.remote_exec.module import build_command
        for bad in ("/etc/passwd", "/var/log/../../etc/shadow", "/var/log/a;id"):
            cmd, _ = build_command("log_tail", {"path": bad, "lines": 10})
            self.assertIsNone(cmd, bad)

    def test_lines_range(self) -> None:
        from secagent.modules.remote_exec.module import build_command
        self.assertIsNone(build_command("log_tail", {"path": "/var/log/messages", "lines": 0})[0])
        self.assertIsNone(build_command("log_tail", {"path": "/var/log/messages", "lines": 999})[0])
        cmd, _ = build_command("log_tail", {"path": "/var/log/messages", "lines": 50})
        self.assertEqual(cmd, "tail -n 50 /var/log/messages")

    def test_extra_args_rejected(self) -> None:
        from secagent.modules.remote_exec.module import build_command
        cmd, err = build_command("uptime", {"service": "nginx"})
        self.assertIsNone(cmd)
        self.assertIn("不需要参数", err)

    def test_confirm_and_dry_run(self) -> None:
        from secagent.modules.credential import CredentialModule
        from secagent.modules.remote_exec import RemoteExecModule
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "e.db")
        db = Database(path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        db.upsert_host({"ip": "127.0.0.1", "device_type": "Linux/Unix 服务器",
                        "is_server": True, "open_ports": "22", "port_count": 1}, scan)
        db.finish_scan(scan, "success", {})
        db.close()
        mod = RemoteExecModule(path)
        self.assertEqual(mod.run(action="disk", confirm=True).status, "success")  # 无凭证 → 0 台
        CredentialModule(path).run(ip="127.0.0.1", username="root", password="x")
        r = mod.run(action="disk", confirm=False)
        self.assertEqual(r.status, "error")
        self.assertIn("需要用户明确同意", r.error)
        r2 = mod.run(action="disk", dry_run=True)
        self.assertEqual(r2.status, "success")
        self.assertFalse(r2.data["executed"])
        self.assertEqual(r2.data["targets"], ["127.0.0.1"])


if __name__ == "__main__":
    unittest.main()
