"""凭证表格导入的解析与预检测试。"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from secagent.core.db import Database
from secagent.modules.credential_import import reader
from secagent.modules.credential_import.module import CredentialImportModule


def _write_csv(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8-sig")
    return path


class TestReader(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())

    def test_detects_chinese_headers(self) -> None:
        path = _write_csv(self.tmp / "a.csv",
                          "IP地址,用户名,密码\n192.168.8.10,root,Passw0rd\n")
        table = reader.read_table(path)
        mapping = reader.resolve_mapping(table.headers)
        self.assertEqual(mapping["ip"], 0)
        self.assertEqual(mapping["username"], 1)
        self.assertEqual(mapping["secret"], 2)
        records, issues = reader.build_records(table, mapping)
        self.assertEqual(len(records), 1)
        self.assertEqual(issues, [])
        self.assertEqual(records[0]["ip"], "192.168.8.10")
        self.assertEqual(records[0]["port"], 22)
        self.assertEqual(records[0]["protocol"], "ssh")

    def test_skips_title_row_and_blank_rows(self) -> None:
        path = _write_csv(self.tmp / "b.csv",
                          "凭证清单,,,\n"
                          "ip,user,password,端口\n"
                          "10.0.0.1,admin,secret1,2222\n"
                          ",,,\n"
                          "10.0.0.2,root,secret2,\n")
        table = reader.read_table(path)
        self.assertEqual(table.header_row, 2)
        records, issues = reader.build_records(table, reader.resolve_mapping(table.headers))
        self.assertEqual([r["ip"] for r in records], ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(records[0]["port"], 2222)
        self.assertEqual(records[1]["port"], 22)
        self.assertEqual(issues, [])

    def test_reports_bad_rows_with_line_numbers(self) -> None:
        path = _write_csv(self.tmp / "c.csv",
                          "ip,用户名,密码\n"
                          "192.168.8.10,root,ok\n"
                          "192.168.8.999,root,bad-ip\n"
                          "192.168.8.11,,empty-user\n"
                          "192.168.8.12,root,\n")
        table = reader.read_table(path)
        records, issues = reader.build_records(table, reader.resolve_mapping(table.headers))
        self.assertEqual([r["ip"] for r in records], ["192.168.8.10"])
        reasons = {i["row"]: i["reason"] for i in issues}
        self.assertEqual(set(reasons), {3, 4, 5})
        self.assertIn("IP", reasons[3])
        self.assertIn("用户名", reasons[4])
        self.assertIn("密码", reasons[5])

    def test_duplicate_ip_kept_once(self) -> None:
        path = _write_csv(self.tmp / "d.csv",
                          "ip,用户名,密码\n10.0.0.1,root,a\n10.0.0.1,root,b\n")
        table = reader.read_table(path)
        records, issues = reader.build_records(table, reader.resolve_mapping(table.headers))
        self.assertEqual(len(records), 1)
        self.assertEqual(len(issues), 1)
        self.assertIn("重复", issues[0]["reason"])

    def test_key_column_and_protocol(self) -> None:
        path = _write_csv(self.tmp / "e.csv",
                          "ip,用户名,私钥,端口\n10.0.0.1,root,key-material,2222\n")
        table = reader.read_table(path)
        records, _ = reader.build_records(table, reader.resolve_mapping(table.headers))
        self.assertEqual(records[0]["secret_type"], "password")  # 普通文本按密码处理
        self.assertEqual(records[0]["port"], 2222)

        path2 = _write_csv(self.tmp / "f.csv",
                           "ip,用户名,private_key\n10.0.0.2,root,-----BEGIN RSA PRIVATE KEY-----\n")
        table2 = reader.read_table(path2)
        records2, _ = reader.build_records(table2, reader.resolve_mapping(table2.headers))
        self.assertEqual(records2[0]["secret_type"], "key")

    def test_preview_masks_secret(self) -> None:
        path = _write_csv(self.tmp / "g.csv", "ip,用户名,密码\n10.0.0.1,root,TopSecret\n")
        info = reader.preview(path)
        self.assertEqual(info["rows"], 1)
        self.assertEqual(info["usable"], 1)
        self.assertEqual(info["columns"]["secret"], "密码")
        self.assertNotIn("TopSecret", str(info))
        self.assertEqual(info["preview"][0]["ip"], "10.0.0.1")

    def test_column_override_by_index(self) -> None:
        path = _write_csv(self.tmp / "h.csv", "a,b,c\n10.0.0.1,root,pw\n")
        table = reader.read_table(path)
        mapping = reader.resolve_mapping(table.headers, {"ip": "1", "username": "2", "secret": "3"})
        records, issues = reader.build_records(table, mapping)
        self.assertEqual(records[0]["ip"], "10.0.0.1")
        self.assertEqual(issues, [])

    def test_reads_xlsx(self) -> None:
        from openpyxl import Workbook

        wb = Workbook()
        ws = wb.active
        ws.append(["IP", "账号", "密码"])
        ws.append(["10.0.0.5", "admin", "pw5"])
        path = self.tmp / "i.xlsx"
        wb.save(path)

        table = reader.read_table(path)
        records, _ = reader.build_records(table, reader.resolve_mapping(table.headers))
        self.assertEqual(records[0]["ip"], "10.0.0.5")
        self.assertEqual(records[0]["username"], "admin")

    def test_rejects_unknown_suffix(self) -> None:
        path = self.tmp / "x.txt2"
        path.write_text("x", encoding="utf-8")
        with self.assertRaises(ValueError):
            reader.read_table(path)


class TestCredentialImport(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "imp.db")
        db = Database(self.db_path)
        scan = db.begin_scan("lan_scan", "10.0.0.0/24", {})
        for ip in ("10.0.0.1", "10.0.0.2"):
            hid, _, _ = db.upsert_host({"ip": ip, "device_type": "Linux 服务器",
                                        "is_server": True, "open_ports": "22"}, scan)
            db.sync_ports(hid, [{"port": 22}])
        db.finish_scan(scan, "success", {"hosts_alive": 2})
        db.close()
        self.mod = CredentialImportModule(self.db_path)
        self.csv = Path(self.tmp) / "cred.csv"
        _write_csv(self.csv,
                   "ip,用户名,密码\n"
                   "10.0.0.1,root,pass1\n"
                   "10.0.0.2,admin,pass2\n"
                   "10.0.0.9,root,pass9\n"
                   "10.0.0.300,root,bad\n")

    def test_dry_run_does_not_write(self) -> None:
        result = self.mod.run(source=str(self.csv))
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["importable"], 2)
        self.assertEqual(result.data["skipped_missing_host"], ["10.0.0.9"])
        self.assertEqual(len(result.data["invalid"]), 1)
        with Database(self.db_path) as db:
            self.assertEqual(db.credential_map(), {})

    def test_confirm_writes_and_skips_missing_host(self) -> None:
        result = self.mod.run(source=str(self.csv), dry_run=False, confirm=True)
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["created"], 2)
        self.assertEqual(result.data["skipped_missing_host"], ["10.0.0.9"])
        with Database(self.db_path) as db:
            self.assertEqual(db.credential_map(), {"10.0.0.1": "root", "10.0.0.2": "admin"})
            self.assertEqual(db.get_credential("10.0.0.1", reveal=True)["secret"], "pass1")

    def test_existing_credential_not_overwritten_by_default(self) -> None:
        self.mod.run(source=str(self.csv), dry_run=False, confirm=True)
        result = self.mod.run(source=str(self.csv), dry_run=False, confirm=True)
        self.assertEqual(result.data["created"], 0)
        self.assertEqual(len(result.data["skipped_existing"]), 2)

    def test_overwrite_updates(self) -> None:
        self.mod.run(source=str(self.csv), dry_run=False, confirm=True)
        self.csv.write_text("ip,用户名,密码\n10.0.0.1,root,newpass\n", encoding="utf-8")
        result = self.mod.run(source=str(self.csv), dry_run=False, confirm=True, overwrite=True)
        self.assertEqual(result.data["updated"], 1)
        with Database(self.db_path) as db:
            self.assertEqual(db.get_credential("10.0.0.1", reveal=True)["secret"], "newpass")

    def test_write_requires_confirm(self) -> None:
        result = self.mod.run(source=str(self.csv), dry_run=False)
        self.assertEqual(result.status, "success")
        self.assertTrue(result.data["need_confirm"])
        with Database(self.db_path) as db:
            self.assertEqual(db.credential_map(), {})

    def test_missing_source_fails(self) -> None:
        result = self.mod.run(source="upload:deadbeef")
        self.assertEqual(result.status, "error")

    def test_summary_never_contains_secret(self) -> None:
        result = self.mod.run(source=str(self.csv), dry_run=False, confirm=True)
        text = result.summary + str(result.data)
        self.assertNotIn("pass1", text)
        self.assertNotIn("pass2", text)


if __name__ == "__main__":
    unittest.main()
