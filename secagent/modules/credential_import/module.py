"""credential_import：从表格批量导入设备凭证。

流程（两步，防止一口气写错一表人）：
1. 预检（dry_run=true，默认）：解析表格 → 报告能导入几台、哪些不在资产库、哪些已有凭证、哪些行有问题；
2. 执行（dry_run=false 且 confirm=true）：逐台加密写库，返回每台的结果。

安全约束：
- 表格里的密码只在内存里经过，落库走 core.secrets 加密；
- 预览、摘要、data 里一律不出现明文密码；
- 上传的文件在成功导入后立即删除；服务器上的原始路径文件不动；
- 默认不覆盖已有凭证，要覆盖必须显式说 overwrite=true。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from ...core.contract import ModuleResult, ModuleSpec
from ...core.db import Database

from . import reader

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB = PROJECT_ROOT / "data" / "secops.db"
UPLOAD_DIR = PROJECT_ROOT / "data" / "uploads"


class CredentialImportModule:
    name = "credential_import"

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB
        self._spec = self._build_spec()

    def _build_spec(self) -> ModuleSpec:
        return ModuleSpec(
            name=self.name,
            title="批量导入凭证",
            description=(
                "从用户上传的表格（xlsx / csv）批量登记多台设备的登录凭证。"
                "用户上传表格后，消息里会带 upload:<id> 形式的文件标识，把它作为 source 传入。"
                "必须先 dry_run 预检并报告账目（可导入几台、哪些不在资产库、哪些已有凭证、哪些行有问题），"
                "用户确认后再用 dry_run=false 且 confirm=true 真正写库。"
                "默认不覆盖已登记凭证，用户明确要求覆盖时才传 overwrite=true。"
                "任何情况下都不要在回复里写出表格里的密码。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "source": {"type": "string",
                               "description": "上传文件标识（upload:xxxxxxxx）或服务器上的文件路径"},
                    "sheet": {"type": "string", "description": "xlsx 的工作表名，缺省用第一个"},
                    "ip_col": {"type": "string", "description": "IP 列（列名或 1 基列号），识别不出时指定"},
                    "username_col": {"type": "string", "description": "用户名列"},
                    "secret_col": {"type": "string", "description": "密码/私钥列"},
                    "port_col": {"type": "string", "description": "端口列，缺省按协议推断"},
                    "protocol_col": {"type": "string", "description": "协议/认证方式列"},
                    "note_col": {"type": "string", "description": "备注列"},
                    "dry_run": {"type": "boolean", "default": True,
                                "description": "true=只预检不写库（默认）；false=配合 confirm 真正写入"},
                    "overwrite": {"type": "boolean", "default": False,
                                  "description": "已有凭证的设备是否覆盖，默认 false"},
                    "confirm": {"type": "boolean", "default": False,
                                "description": "写库必须显式 true；用户没说确认就不要传"},
                    "db_path": {"type": "string", "description": "SQLite 路径，缺省 data/secops.db"},
                },
                "required": ["source"],
                "additionalProperties": False,
            },
            handler=self.run,
            risk="high",
            destructive=True,
            tags=["credential", "import", "batch", "secret"],
            keywords=["导入", "上传", "表格", "批量", "凭证"],
            title_en="Bulk import credentials",
            description_en=(
                "Imports credentials from an uploaded xlsx/csv sheet: validates rows, pre-checks against "
                "the inventory (dry-run by default) and writes only after explicit confirmation."
            ),
            keywords_en=["import", "upload", "spreadsheet", "bulk", "credentials"],
            examples=["导入我上传的凭证表",
                      "把这个表格里的账号密码批量登记进去"],
            category="凭证与登录",
        )

    def spec(self) -> ModuleSpec:
        return self._spec

    # ------------------------------------------------------------------ 入口
    def run(self, source: str = "", sheet: str = "",
            ip_col: str = "", username_col: str = "", secret_col: str = "",
            port_col: str = "", protocol_col: str = "", note_col: str = "",
            dry_run: bool = True, overwrite: bool = False, confirm: bool = False,
            db_path: Optional[str] = None) -> ModuleResult:
        source = (source or "").strip()
        if not source:
            return ModuleResult.fail(
                "缺少表格来源：请先在界面点「上传表格」选择 xlsx / csv，"
                "或在 source 里给出服务器上的文件路径。",
                summary="没有收到表格来源，未做任何操作。")

        try:
            path, is_upload = self._resolve(source)
        except (FileNotFoundError, ValueError) as exc:
            return ModuleResult.fail(str(exc), summary=f"找不到表格：{exc}")

        try:
            table = reader.read_table(path, sheet)
            overrides = {"ip": ip_col, "username": username_col, "secret": secret_col,
                         "port": port_col, "protocol": protocol_col, "note": note_col}
            mapping = reader.resolve_mapping(table.headers, overrides)
            records, issues = reader.build_records(table, mapping)
        except ValueError as exc:
            return ModuleResult.fail(str(exc), summary=f"表格解析失败：{exc}")
        except Exception as exc:  # noqa: BLE001
            return ModuleResult.fail(f"读取表格出错：{type(exc).__name__}: {exc}",
                                     summary="表格读不出来，可能文件已损坏或格式不对。")

        db_file = Path(db_path).expanduser() if db_path else self.db_path
        if not db_file.exists():
            return ModuleResult.fail("资产库还不存在，请先执行一次 lan_scan 建立台账。")

        with Database(db_file) as db:
            host_ips = {r["ip"] for r in db.conn.execute("SELECT ip FROM hosts")}
            existing = db.credential_map()

            missing = [r for r in records if r["ip"] not in host_ips]
            present = [r for r in records if r["ip"] in existing and r["ip"] in host_ips]
            fresh = [r for r in records if r["ip"] in host_ips and r["ip"] not in existing]

            target = fresh + (present if overwrite else [])
            skipped_existing = [] if overwrite else present

            if dry_run or not confirm:
                return self._preview_result(
                    path, table, records, issues, missing, skipped_existing,
                    target, overwrite, confirm=confirm, is_upload=is_upload)

            # ---- 真正写库 ----
            written: List[Dict[str, Any]] = []
            failed: List[Dict[str, Any]] = []
            for rec in target:
                try:
                    info = db.set_credential(
                        ip=rec["ip"], username=rec["username"], secret=rec["secret"],
                        secret_type=rec["secret_type"], protocol=rec["protocol"],
                        port=rec["port"], note=rec["note"])
                except Exception as exc:  # noqa: BLE001
                    failed.append({"row": rec["row"], "ip": rec["ip"],
                                   "error": f"{type(exc).__name__}: {exc}"})
                    continue
                written.append({"row": rec["row"], "ip": rec["ip"],
                                "username": rec["username"], "protocol": rec["protocol"],
                                "port": rec["port"],
                                "action": "created" if info["created"] else "updated"})

        created = sum(1 for w in written if w["action"] == "created")
        updated = sum(1 for w in written if w["action"] == "updated")

        if is_upload and written:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

        parts = [f"已从「{path.name}」导入凭证：新建 {created} 台、更新 {updated} 台。"]
        if failed:
            parts.append(f"{len(failed)} 台写入失败（{'、'.join(f['ip'] for f in failed[:3])}）。")
        if skipped_existing:
            parts.append(f"{len(skipped_existing)} 台已有凭证，按默认策略未覆盖。")
        if missing:
            parts.append(f"{len(missing)} 台不在资产库，已跳过（{'、'.join(m['ip'] for m in missing[:5])}）。")
        if issues:
            parts.append(f"另有 {len(issues)} 行格式有问题被忽略。")
        if is_upload and written:
            parts.append("上传的表格文件已删除，密码只以密文形式留在库里。")

        return ModuleResult.ok("".join(parts), data={
            "file": path.name,
            "rows": len(table.rows),
            "created": created,
            "updated": updated,
            "skipped_existing": [{"ip": r["ip"], "username": r["username"]} for r in skipped_existing],
            "skipped_missing_host": [r["ip"] for r in missing],
            "invalid": issues,
            "failed": failed,
            "written": written,
            "overwrite": overwrite,
            "storage": "SQLite credentials 表（密文）",
        })

    # ------------------------------------------------------------------ 预检
    def _preview_result(self, path: Path, table: reader.Table,
                        records: List[Dict[str, Any]], issues: List[Dict[str, Any]],
                        missing: List[Dict[str, Any]], skipped_existing: List[Dict[str, Any]],
                        target: List[Dict[str, Any]], overwrite: bool, confirm: bool,
                        is_upload: bool) -> ModuleResult:
        head = f"表格「{path.name}」共 {len(table.rows)} 行数据，识别出 {len(records)} 行有效凭证。"
        parts = [head]
        if not confirm:
            parts.append(f"可导入 {len(target)} 台")
        else:
            parts.append(f"待写入 {len(target)} 台")
        if missing:
            sample = "、".join(m["ip"] for m in missing[:5])
            more = f" 等 {len(missing)} 台" if len(missing) > 5 else ""
            parts.append(f"；{len(missing)} 台不在资产库，会跳过（{sample}{more}）")
        if skipped_existing:
            parts.append(f"；{len(skipped_existing)} 台已有凭证，默认不覆盖")
        if issues:
            parts.append(f"；{len(issues)} 行格式有问题")
        parts.append("。")

        if target:
            if confirm:
                parts.append("请确认后以 dry_run=false、confirm=true 执行。")
            else:
                parts.append("要继续写入，请回复「继续」或说明「覆盖已有凭证」。")
        else:
            parts.append("没有可导入的行。")

        return ModuleResult.ok(
            "".join(parts),
            data={
                "file": path.name,
                "is_upload": is_upload,
                "sheet": table.sheet,
                "headers": table.headers,
                "rows": len(table.rows),
                "usable": len(records),
                "importable": len(target),
                "overwrite": overwrite,
                "skipped_existing": [{"ip": r["ip"], "username": r["username"]}
                                     for r in skipped_existing][:20],
                "skipped_missing_host": [r["ip"] for r in missing][:20],
                "invalid": issues[:20],
                "preview": [reader.masked(r) for r in records[:5]],
                "need_confirm": bool(target),
            })

    # ------------------------------------------------------------------ 路径
    def _resolve(self, source: str):
        """upload:<id> → data/uploads 下的文件；否则按路径解析。"""
        if source.startswith("upload:"):
            uid = source.split(":", 1)[1].strip()
            if not uid:
                raise ValueError("upload 标识为空，请重新上传表格")
            matches = sorted(UPLOAD_DIR.glob(f"{uid}__*"))
            if not matches:
                raise FileNotFoundError(
                    f"找不到上传的文件 {uid}（可能已导入删除或服务重启过），请重新上传")
            return matches[0], True

        path = Path(source).expanduser()
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        if not path.exists():
            raise FileNotFoundError(f"文件不存在：{source}")
        if not path.is_file():
            raise ValueError(f"不是文件：{source}")
        return path, False
