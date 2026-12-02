"""巡护 → 威胁评估 交接签收领域服务。

本模块把题目描述的交接业务落成一套可持久化、可追溯的工作流：

1. 交接批次（原批/本批）：把多起已审阅的源巡护事件组成批次，附真实巡护依据，
   生成“评估交接清单”。
2. 评估来源整组签收：评估组对批次内本组承接的事件整组签收，产生签收事实。
3. 签收请求队列与先到先得：两个评估组可对同一事件分别发出签收请求（待受理），
   评估工作台按到达顺序受理，同一事件只有一笔中签，后到请求判为冲突。
4. 初查登记：评估员在现场登记初查，初查与具体来源巡护、评估报告绑定且不可串用。
5. 撤回 + 实际替代事件：巡护负责人签收后可登记撤回理由与一条真实替代巡护事件；
   撤回在巡护端生效即作为权威来源状态，与“替换现场通知”是否送达评估工作台无关。
6. 报告签发来源闸：尚未签发的报告不能以已撤回的甲事件为有效来源进入签发；
   此前已实际签发的报告保留原签发与初查依据，并生成负责人重新核对任务。
7. 追溯：事件时间线、两组交接记录、评估来源证明、审计日志均可查询。

所有工作流台账保存在 Store 同一个 SQLite 库的 ho_* 表中；模块记录
（patrol_record / threat_assessment）上同步写入可供通用接口读取的投影字段。
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime
from typing import Any

from app.store import store


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def loads(text: str | None, default: Any = None) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return default


class HandoverError(Exception):
    """业务校验错误；code 供调用方程序化判断。"""

    def __init__(self, message: str, code: str = "HANDOVER_ERROR", http_status: int = 200):
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status


SCHEMA_SQL = [
    """
    CREATE TABLE IF NOT EXISTS ho_batches (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        batch_no TEXT UNIQUE,
        title TEXT,
        patrol_ids TEXT NOT NULL,
        created_by TEXT,
        status TEXT DEFAULT '已建立',
        created_at TEXT,
        payload TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ho_sheets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sheet_no TEXT UNIQUE,
        batch_no TEXT,
        group_name TEXT NOT NULL,
        signer TEXT,
        mode TEXT DEFAULT '整组签收',
        event_ids TEXT NOT NULL,
        queue_mode INTEGER DEFAULT 0,
        status TEXT DEFAULT '已受理',
        created_at TEXT,
        payload TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ho_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_no TEXT UNIQUE,
        seq INTEGER UNIQUE,
        event_key TEXT NOT NULL,
        patrol_id INTEGER NOT NULL,
        batch_no TEXT,
        sheet_id INTEGER,
        group_name TEXT NOT NULL,
        requester TEXT,
        client_ref TEXT,
        status TEXT NOT NULL,
        created_at TEXT,
        decided_at TEXT,
        decision TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ho_signoffs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        signoff_no TEXT UNIQUE,
        request_id INTEGER,
        sheet_id INTEGER,
        batch_no TEXT,
        patrol_id INTEGER NOT NULL UNIQUE,
        event_key TEXT NOT NULL,
        group_name TEXT NOT NULL,
        signer TEXT,
        basis TEXT NOT NULL,
        status TEXT DEFAULT '有效',
        created_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ho_withdrawals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        withdrawal_no TEXT UNIQUE,
        patrol_id INTEGER NOT NULL,
        batch_no TEXT,
        leader TEXT,
        reason TEXT NOT NULL,
        replacement_patrol_id INTEGER NOT NULL,
        match_check TEXT,
        source_basis TEXT,
        replacement_basis TEXT,
        status TEXT DEFAULT '已办成',
        created_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ho_notices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        notice_no TEXT UNIQUE,
        kind TEXT DEFAULT '替换现场通知',
        withdrawal_id INTEGER,
        patrol_id INTEGER,
        replacement_patrol_id INTEGER,
        group_name TEXT,
        title TEXT,
        body TEXT,
        status TEXT DEFAULT '待送达',
        created_at TEXT,
        delivered_at TEXT,
        delivered_by TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ho_initial_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        check_no TEXT UNIQUE,
        assessment_id INTEGER NOT NULL,
        patrol_id INTEGER NOT NULL,
        signoff_id INTEGER,
        investigator TEXT,
        location TEXT,
        finding TEXT,
        checked_at TEXT,
        created_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ho_recheck_tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_no TEXT UNIQUE,
        withdrawal_id INTEGER,
        patrol_id INTEGER,
        assessment_id INTEGER,
        leader TEXT,
        reason TEXT,
        status TEXT DEFAULT '待核对',
        created_at TEXT,
        resolved_at TEXT,
        resolution TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ho_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT,
        actor TEXT,
        action TEXT,
        entity_type TEXT,
        entity_id TEXT,
        detail TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_ho_requests_patrol ON ho_requests(patrol_id)",
    "CREATE INDEX IF NOT EXISTS idx_ho_requests_status ON ho_requests(status)",
    "CREATE INDEX IF NOT EXISTS idx_ho_signoffs_group ON ho_signoffs(group_name)",
    "CREATE INDEX IF NOT EXISTS idx_ho_withdrawals_patrol ON ho_withdrawals(patrol_id)",
    "CREATE INDEX IF NOT EXISTS idx_ho_notices_status ON ho_notices(status)",
    "CREATE INDEX IF NOT EXISTS idx_ho_checks_assessment ON ho_initial_checks(assessment_id)",
    "CREATE INDEX IF NOT EXISTS idx_ho_tasks_status ON ho_recheck_tasks(status)",
]


class WorkflowRepository:
    """ho_* 台账的轻量 SQLite 仓库；每次操作一个连接，写事务 BEGIN IMMEDIATE。"""

    def __init__(self, path):
        self.path = path
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def init_schema(self) -> None:
        with closing(self.connect()) as db:
            for sql in SCHEMA_SQL:
                db.execute(sql)
            db.commit()

    @staticmethod
    def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        return dict(row) if row is not None else None


class HandoverService:
    """交接签收工作流服务（单例见模块末尾 handover_service）。"""

    def __init__(self) -> None:
        self.repo = WorkflowRepository(store.path)

    # ───────────────────────── 基础读取 ─────────────────────────
    def _patrol_rows(self) -> dict[int, dict[str, Any]]:
        return {int(r["id"]): r for r in store.rows("patrol_record") if r.get("id") is not None}

    def _assessment_rows(self) -> dict[int, dict[str, Any]]:
        return {int(r["id"]): r for r in store.rows("threat_assessment") if r.get("id") is not None}

    def get_patrol(self, patrol_id: Any) -> dict[str, Any] | None:
        try:
            return self._patrol_rows().get(int(patrol_id))
        except (TypeError, ValueError):
            return None

    def get_assessment(self, assessment_id: Any) -> dict[str, Any] | None:
        try:
            return self._assessment_rows().get(int(assessment_id))
        except (TypeError, ValueError):
            return None

    def patrol_basis(self, patrol: dict[str, Any]) -> dict[str, Any]:
        """源巡护的真实交接依据快照（签收时刻固化，不随后续撤回/替代变化）。"""
        return {
            "patrol_id": patrol.get("id"),
            "巡护路线": patrol.get("巡护路线", ""),
            "巡护人员": patrol.get("巡护人员", ""),
            "发现情况": patrol.get("发现情况", ""),
            "威胁类型": patrol.get("威胁类型", ""),
            "处置措施": patrol.get("处置措施", ""),
            "巡护日期": patrol.get("巡护日期", ""),
            "环境条件": patrol.get("环境条件", ""),
            "源状态": patrol.get("status", ""),
            "备注说明": patrol.get("备注说明", ""),
        }

    @staticmethod
    def sector_key(route: str) -> str:
        """从巡护路线中提取区段/地点标识：优先括号内地点，否则取路线全文。"""
        text = str(route or "").strip()
        for open_ch, close_ch in (("(", ")"), ("（", "）")):
            if open_ch in text and close_ch in text[text.index(open_ch):]:
                inner = text[text.index(open_ch) + 1:text.index(close_ch, text.index(open_ch))]
                if inner.strip():
                    return inner.strip()
        for sep in ("-", "—", "–", "·", "/"):
            if sep in text:
                head = text.split(sep, 1)[0].strip()
                if head:
                    return head
        return text

    def same_sector(self, a: dict[str, Any], b: dict[str, Any]) -> bool:
        return self.sector_key(str(a.get("巡护路线", ""))) == self.sector_key(str(b.get("巡护路线", "")))

    # ───────────────────────── 审计 ─────────────────────────
    def audit(
        self,
        action: str,
        *,
        actor: str = "",
        entity_type: str = "",
        entity_id: str = "",
        detail: Any = None,
        db: sqlite3.Connection | None = None,
    ) -> None:
        payload = dumps(detail) if detail is not None else ""
        if db is not None:
            db.execute(
                "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                (now_str(), actor, action, entity_type, str(entity_id), payload),
            )
            return
        with closing(self.repo.connect()) as conn:
            conn.execute(
                "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                (now_str(), actor, action, entity_type, str(entity_id), payload),
            )
            conn.commit()

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with closing(self.repo.connect()) as db:
            rows = db.execute(
                "SELECT * FROM ho_audit ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),)
            ).fetchall()
        return [dict(r) for r in rows]

    # ───────────────────────── 批次 / 交接清单 ─────────────────────────
    def create_batch(
        self,
        patrol_ids: list[Any],
        *,
        title: str = "",
        created_by: str = "",
    ) -> dict[str, Any]:
        ids: list[int] = []
        for raw in patrol_ids or []:
            try:
                pid = int(raw)
            except (TypeError, ValueError):
                raise HandoverError(f"巡护事件编号无效：{raw!r}", "INVALID_PATROL_ID")
            if pid not in ids:
                ids.append(pid)
        patrol_map = self._patrol_rows()
        missing = [pid for pid in ids if pid not in patrol_map]
        if missing:
            raise HandoverError(f"以下巡护事件不存在：{missing}", "PATROL_NOT_FOUND", 404)
        if not ids:
            raise HandoverError("交接批次至少包含一起巡护事件", "EMPTY_BATCH")

        ts = now_str()
        with closing(self.repo.connect()) as db:
            cur = db.execute(
                "INSERT INTO ho_batches(title, patrol_ids, created_by, status, created_at, payload) "
                "VALUES (?,?,?,?,?,?)",
                (title or f"巡护交接批次（{len(ids)}起事件）", dumps(ids), created_by, "已建立", ts, "{}"),
            )
            pk = cur.lastrowid
            batch_no = f"HB-{pk:04d}"
            db.execute("UPDATE ho_batches SET batch_no=? WHERE id=?", (batch_no, pk))
            db.execute(
                "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                (ts, created_by, "建立交接批次", "batch", batch_no, dumps({"patrol_ids": ids})),
            )
            db.commit()
        batch = self.get_batch(batch_no)
        checklist = self.build_checklist(batch_no)
        return {"ok": True, "batch": batch, "checklist": checklist}

    def list_batches(self) -> list[dict[str, Any]]:
        with closing(self.repo.connect()) as db:
            rows = db.execute("SELECT * FROM ho_batches ORDER BY id DESC").fetchall()
        items = []
        for r in rows:
            item = dict(r)
            item["patrol_ids"] = loads(r["patrol_ids"], [])
            item["checklist_lines"] = len(item["patrol_ids"])
            items.append(item)
        return items

    def add_batch_events(self, batch_ref: Any, patrol_ids: list[Any]) -> dict[str, Any]:
        """把后续事件（如撤回后的实际替代事件）补登到原批清单；已在批内的不重复。"""
        batch = self.get_batch(batch_ref)
        if batch is None:
            raise HandoverError(f"交接批次 {batch_ref} 不存在", "BATCH_NOT_FOUND", 404)
        patrol_map = self._patrol_rows()
        ids = [int(x) for x in batch["patrol_ids"]]
        added: list[int] = []
        for raw in patrol_ids or []:
            pid = self._coerce_pid(raw)
            if pid not in patrol_map:
                raise HandoverError(f"巡护事件 {raw} 不存在", "PATROL_NOT_FOUND", 404)
            if pid not in ids:
                ids.append(pid)
                added.append(pid)
        with closing(self.repo.connect()) as db:
            db.execute("UPDATE ho_batches SET patrol_ids=? WHERE batch_no=?", (dumps(ids), batch["batch_no"]))
            db.execute(
                "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                (now_str(), "巡护负责人", "原批补登替代事件", "batch", batch["batch_no"],
                 dumps({"added": added, "patrol_ids": ids})),
            )
            db.commit()
        return {"ok": True, "message": f"原批 {batch['batch_no']} 补登事件 {added}",
                "batch": self.get_batch(batch["batch_no"]), "checklist": self.build_checklist(batch["batch_no"])}

    def resolve_batch_ref(self, ref: Any, db: sqlite3.Connection | None = None) -> str | None:
        """批次引用可以是 HB-0001 批次号或整数主键。"""
        if ref is None:
            return None
        text = str(ref).strip()
        if not text:
            return None
        if text.startswith("HB-"):
            return text
        try:
            pk = int(text)
        except ValueError:
            return text
        if db is not None:
            row = db.execute("SELECT batch_no FROM ho_batches WHERE id=?", (pk,)).fetchone()
        else:
            with closing(self.repo.connect()) as conn:
                row = conn.execute("SELECT batch_no FROM ho_batches WHERE id=?", (pk,)).fetchone()
        return row["batch_no"] if row else None

    def get_batch(self, batch_ref: Any) -> dict[str, Any] | None:
        batch_no = self.resolve_batch_ref(batch_ref)
        if not batch_no:
            return None
        with closing(self.repo.connect()) as db:
            row = db.execute("SELECT * FROM ho_batches WHERE batch_no=?", (batch_no,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["patrol_ids"] = loads(row["patrol_ids"], [])
        return item

    def get_signoff_for_patrol(self, patrol_id: Any, db: sqlite3.Connection | None = None) -> dict[str, Any] | None:
        try:
            pid = int(patrol_id)
        except (TypeError, ValueError):
            return None
        if db is not None:
            row = db.execute("SELECT * FROM ho_signoffs WHERE patrol_id=?", (pid,)).fetchone()
        else:
            with closing(self.repo.connect()) as conn:
                row = conn.execute("SELECT * FROM ho_signoffs WHERE patrol_id=?", (pid,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["basis"] = loads(row["basis"], {})
        return item

    def get_latest_withdrawal(self, patrol_id: Any) -> dict[str, Any] | None:
        try:
            pid = int(patrol_id)
        except (TypeError, ValueError):
            return None
        with closing(self.repo.connect()) as db:
            row = db.execute(
                "SELECT * FROM ho_withdrawals WHERE patrol_id=? ORDER BY id DESC LIMIT 1", (pid,)
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["match_check"] = loads(row["match_check"], {})
        item["source_basis"] = loads(row["source_basis"], {})
        item["replacement_basis"] = loads(row["replacement_basis"], {})
        return item

    def build_checklist(self, batch_ref: Any) -> dict[str, Any]:
        """评估交接清单：逐起事件给出真实巡护依据与当前签收/撤回状态。"""
        batch = self.get_batch(batch_ref)
        if batch is None:
            raise HandoverError(f"交接批次 {batch_ref} 不存在", "BATCH_NOT_FOUND", 404)
        patrol_map = self._patrol_rows()
        lines: list[dict[str, Any]] = []
        for pid in batch["patrol_ids"]:
            patrol = patrol_map.get(int(pid))
            signoff = self.get_signoff_for_patrol(pid)
            withdrawal = self.get_latest_withdrawal(pid)
            line: dict[str, Any] = {
                "patrol_id": pid,
                "巡护路线": (patrol or {}).get("巡护路线", f"巡护事件#{pid}（记录缺失）"),
                "区段": self.sector_key(str((patrol or {}).get("巡护路线", ""))),
                "巡护人员": (patrol or {}).get("巡护人员", ""),
                "威胁类型": (patrol or {}).get("威胁类型", ""),
                "发现情况": (patrol or {}).get("发现情况", ""),
                "巡护日期": (patrol or {}).get("巡护日期", ""),
                "源巡护状态": (patrol or {}).get("status", ""),
                "源巡护已审阅": bool(patrol and patrol.get("status") == "已审阅"),
                "签收状态": "已签收" if signoff else ("已撤回" if withdrawal else "待签收"),
                "签收组": signoff["group_name"] if signoff else "",
                "签收人": signoff["signer"] if signoff else "",
                "签收单号": signoff["signoff_no"] if signoff else "",
                "签收时间": signoff["created_at"] if signoff else "",
                "撤回单号": withdrawal["withdrawal_no"] if withdrawal else "",
                "撤回理由": withdrawal["reason"] if withdrawal else "",
                "替代巡护id": withdrawal["replacement_patrol_id"] if withdrawal else None,
            }
            lines.append(line)
        return {
            "batch_no": batch["batch_no"],
            "title": batch["title"],
            "created_by": batch.get("created_by", ""),
            "created_at": batch.get("created_at", ""),
            "total": len(lines),
            "signed_count": sum(1 for ln in lines if ln["签收单号"]),
            "withdrawn_count": sum(1 for ln in lines if ln["撤回单号"]),
            "lines": lines,
        }

    # ───────────────────────── 签收请求队列与先到先得 ─────────────────────────
    def _insert_request(
        self,
        db: sqlite3.Connection,
        *,
        patrol_id: int,
        group: str,
        requester: str,
        batch_no: str | None,
        sheet_id: int | None,
        client_ref: str | None,
    ) -> int:
        ts = now_str()
        cur = db.execute(
            "INSERT INTO ho_requests(request_no, seq, event_key, patrol_id, batch_no, sheet_id, "
            "group_name, requester, client_ref, status, created_at) "
            "VALUES (NULL, NULL, ?, ?, ?, ?, ?, ?, ?, '待受理', ?)",
            (f"patrol_record:{patrol_id}", patrol_id, batch_no, sheet_id, group, requester, client_ref, ts),
        )
        rid = int(cur.lastrowid)
        db.execute(
            "UPDATE ho_requests SET request_no=?, seq=? WHERE id=?",
            (f"Q-{rid:04d}", rid, rid),
        )
        return rid

    def _request_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["decision"] = loads(row["decision"], None)
        return item

    def _decide_request(
        self, db: sqlite3.Connection, request_id: int, patrol_map: dict[int, dict[str, Any]]
    ) -> dict[str, Any]:
        """在写事务内按到达顺序裁决一笔待受理请求：同事件先到中签，后到冲突。"""
        row = db.execute("SELECT * FROM ho_requests WHERE id=?", (request_id,)).fetchone()
        if row is None:
            raise HandoverError(f"签收请求 {request_id} 不存在", "REQUEST_NOT_FOUND", 404)
        req = self._request_dict(row)
        pid = int(row["patrol_id"])
        ts = now_str()

        existing = db.execute(
            "SELECT * FROM ho_signoffs WHERE patrol_id=?", (pid,)
        ).fetchone()
        if existing is not None:
            winner = dict(existing)
            decision = {
                "outcome": "conflict",
                "reason": "EVENT_ALREADY_CLAIMED",
                "message": (
                    f"事件#{pid}已由{winner['group_name']}凭签收单{winner['signoff_no']}先到签收"
                    f"（请求{self._request_no_of(db, winner['request_id'])}，{winner['created_at']}），"
                    f"本组请求{req['request_no']}受理冲突，未取得甲事件评估资格"
                ),
                "winner": {
                    "signoff_no": winner["signoff_no"],
                    "request_no": self._request_no_of(db, winner["request_id"]),
                    "group_name": winner["group_name"],
                    "signer": winner["signer"],
                    "created_at": winner["created_at"],
                },
            }
            db.execute(
                "UPDATE ho_requests SET status='冲突未受理', decided_at=?, decision=? WHERE id=?",
                (ts, dumps(decision), request_id),
            )
            db.execute(
                "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                (ts, req["requester"] or req["group_name"], "签收冲突驳回", "request", req["request_no"],
                 dumps({"patrol_id": pid, "group": req["group_name"], "winner_group": winner["group_name"]})),
            )
            return {
                "ok": False,
                "outcome": "conflict",
                "code": "EVENT_ALREADY_CLAIMED",
                "message": decision["message"],
                "request": self._fetch_request(db, request_id),
                "signoff": self._signoff_dict(existing),
            }

        patrol = patrol_map.get(pid, {})
        basis = self.patrol_basis(patrol) if patrol else {"patrol_id": pid}
        cur = db.execute(
            "INSERT INTO ho_signoffs(signoff_no, request_id, sheet_id, batch_no, patrol_id, event_key, "
            "group_name, signer, basis, status, created_at) VALUES (NULL,?,?,?,?,?,?,?,?,'有效',?)",
            (request_id, row["sheet_id"], row["batch_no"], pid, f"patrol_record:{pid}",
             row["group_name"], row["requester"], dumps(basis), ts),
        )
        signoff_id = int(cur.lastrowid)
        signoff_no = f"SO-{signoff_id:04d}"
        db.execute("UPDATE ho_signoffs SET signoff_no=? WHERE id=?", (signoff_no, signoff_id))
        decision = {
            "outcome": "accepted",
            "reason": "FIRST_ARRIVAL",
            "message": f"请求{req['request_no']}先到受理：{row['group_name']}取得巡护事件#{pid}的评估接领资格",
            "signoff_no": signoff_no,
        }
        db.execute(
            "UPDATE ho_requests SET status='已受理', decided_at=?, decision=? WHERE id=?",
            (ts, dumps(decision), request_id),
        )
        db.execute(
            "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
            (ts, row["requester"] or row["group_name"], "签收受理中签", "signoff", signoff_no,
             dumps({"patrol_id": pid, "group": row["group_name"], "request_no": req["request_no"]})),
        )
        signoff_row = db.execute("SELECT * FROM ho_signoffs WHERE id=?", (signoff_id,)).fetchone()
        return {
            "ok": True,
            "outcome": "accepted",
            "code": "ACCEPTED",
            "message": decision["message"],
            "request": self._fetch_request(db, request_id),
            "signoff": self._signoff_dict(signoff_row),
        }

    @staticmethod
    def _request_no_of(db: sqlite3.Connection, request_id: Any) -> str:
        if not request_id:
            return ""
        row = db.execute("SELECT request_no FROM ho_requests WHERE id=?", (request_id,)).fetchone()
        return row["request_no"] if row else ""

    def _fetch_request(self, db: sqlite3.Connection, request_id: int) -> dict[str, Any]:
        return self._request_dict(db.execute("SELECT * FROM ho_requests WHERE id=?", (request_id,)).fetchone())

    @staticmethod
    def _signoff_dict(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["basis"] = loads(row["basis"], {})
        return item

    def _sync_patrol_signoff(self, signoff: dict[str, Any]) -> None:
        """把中标签收事实投影回巡护记录，供通用列表/详情/导出直接读取。"""
        pid = int(signoff["patrol_id"])

        def mutate(row: dict[str, Any]) -> bool:
            if int(row.get("id", -1)) != pid:
                return False
            row["签收状态"] = "已签收"
            row["签收组"] = signoff.get("group_name", "")
            row["签收人"] = signoff.get("signer", "") or ""
            row["签收单号"] = signoff.get("signoff_no", "")
            row["签收请求号"] = (signoff.get("request") or {}).get("request_no", "") if isinstance(
                signoff.get("request"), dict) else ""
            row["签收时间"] = signoff.get("created_at", "")
            row["交接批次号"] = signoff.get("batch_no") or row.get("交接批次号", "")
            return True

        with store.edit("patrol_record"):
            for row in store.rows("patrol_record"):
                mutate(row)

    def enqueue_claim(
        self,
        *,
        patrol_id: Any,
        group: str,
        requester: str = "",
        actor: str = "",
        batch_id: Any = None,
        client_ref: str = "",
    ) -> dict[str, Any]:
        pid = self._coerce_pid(patrol_id)
        group = str(group or "").strip()
        if not group:
            raise HandoverError("缺少接领评估组（group）", "GROUP_REQUIRED")
        patrol = self.get_patrol(pid)
        if patrol is None:
            raise HandoverError(f"巡护事件 {patrol_id} 不存在", "PATROL_NOT_FOUND", 404)
        batch_no = self.resolve_batch_ref(batch_id) if batch_id else None
        if batch_id and batch_no is None:
            raise HandoverError(f"交接批次 {batch_id} 不存在", "BATCH_NOT_FOUND", 404)
        person = str(requester or actor or "").strip()
        with closing(self.repo.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                rid = self._insert_request(
                    db, patrol_id=pid, group=group, requester=person,
                    batch_no=batch_no, sheet_id=None, client_ref=client_ref or None,
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
        return {"ok": True, "message": f"签收请求 Q-{rid:04d} 已发出，等待评估工作台受理",
                "request": self.get_request(rid)}

    def get_request(self, request_id: Any) -> dict[str, Any] | None:
        try:
            rid = int(request_id)
        except (TypeError, ValueError):
            return None
        with closing(self.repo.connect()) as db:
            row = db.execute("SELECT * FROM ho_requests WHERE id=?", (rid,)).fetchone()
        return self._request_dict(row) if row else None

    def list_requests(
        self, *, status: str = "", group: str = "", patrol_id: Any = None
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM ho_requests WHERE 1=1"
        args: list[Any] = []
        if status:
            sql += " AND status=?"
            args.append(status)
        if group:
            sql += " AND group_name=?"
            args.append(group)
        if patrol_id not in (None, ""):
            sql += " AND patrol_id=?"
            args.append(self._coerce_pid(patrol_id))
        sql += " ORDER BY id ASC"
        with closing(self.repo.connect()) as db:
            rows = db.execute(sql, args).fetchall()
        return [self._request_dict(r) for r in rows]

    def process_pending(self, limit: int | None = None) -> dict[str, Any]:
        """评估工作台受理队列：按请求到达顺序（id/seq）逐笔先到先得裁决。"""
        patrol_map = self._patrol_rows()
        with closing(self.repo.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                sql = "SELECT id FROM ho_requests WHERE status='待受理' ORDER BY id ASC"
                args: list[Any] = []
                if limit:
                    sql += " LIMIT ?"
                    args.append(max(1, int(limit)))
                ids = [r["id"] for r in db.execute(sql, args).fetchall()]
                outcomes = [self._decide_request(db, rid, patrol_map) for rid in ids]
                db.commit()
            except Exception:
                db.rollback()
                raise
        for outcome in outcomes:
            if outcome.get("ok") and outcome.get("signoff"):
                self._sync_patrol_signoff(outcome["signoff"])
        accepted = [o for o in outcomes if o.get("outcome") == "accepted"]
        conflicts = [o for o in outcomes if o.get("outcome") == "conflict"]
        return {
            "ok": True,
            "message": f"工作台受理完成：中签 {len(accepted)} 笔，冲突驳回 {len(conflicts)} 笔",
            "processed": len(outcomes),
            "accepted": accepted,
            "conflicts": conflicts,
            "results": outcomes,
        }

    def accept_request(self, request_id: Any) -> dict[str, Any]:
        rid = self._coerce_rid(request_id)
        req = self.get_request(rid)
        if req is None:
            raise HandoverError(f"签收请求 {request_id} 不存在", "REQUEST_NOT_FOUND", 404)
        if req["status"] != "待受理":
            return {"ok": req["status"] == "已受理", "message": f"请求{req['request_no']}已裁决：{req['status']}",
                    "request": req, "decision": req.get("decision")}
        patrol_map = self._patrol_rows()
        with closing(self.repo.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                outcome = self._decide_request(db, rid, patrol_map)
                db.commit()
            except Exception:
                db.rollback()
                raise
        if outcome.get("ok") and outcome.get("signoff"):
            self._sync_patrol_signoff(outcome["signoff"])
        return outcome

    def claim_now(
        self,
        *,
        patrol_id: Any,
        group: str,
        signer: str = "",
        requester: str = "",
        actor: str = "",
        batch_id: Any = None,
    ) -> dict[str, Any]:
        """单事件即时签收：请求入队与受理在同一裁决事务内完成（原子先到先得）。"""
        pid = self._coerce_pid(patrol_id)
        group = str(group or "").strip()
        if not group:
            raise HandoverError("缺少接领评估组（group）", "GROUP_REQUIRED")
        if self.get_patrol(pid) is None:
            raise HandoverError(f"巡护事件 {patrol_id} 不存在", "PATROL_NOT_FOUND", 404)
        batch_no = self.resolve_batch_ref(batch_id) if batch_id else None
        person = str(signer or requester or actor or "").strip()
        patrol_map = self._patrol_rows()
        with closing(self.repo.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                rid = self._insert_request(
                    db, patrol_id=pid, group=group, requester=person,
                    batch_no=batch_no, sheet_id=None, client_ref=None,
                )
                outcome = self._decide_request(db, rid, patrol_map)
                db.commit()
            except Exception:
                db.rollback()
                raise
        if outcome.get("ok") and outcome.get("signoff"):
            self._sync_patrol_signoff(outcome["signoff"])
        return outcome

    def group_sign(
        self,
        *,
        batch_id: Any,
        group: str,
        signer: str = "",
        actor: str = "",
        event_ids: list[Any] | None = None,
        queue: bool = False,
    ) -> dict[str, Any]:
        """评估来源整组签收：对批次内（默认全部或指定）事件一次性整组接领。

        queue=True 时只生成待受理签收请求（模拟请求已发出、工作台尚未响应），
        随后调用 process_pending 按先到先得受理；queue=False 时整组当场受理。
        """
        batch = self.get_batch(batch_id)
        if batch is None:
            raise HandoverError(f"交接批次 {batch_id} 不存在", "BATCH_NOT_FOUND", 404)
        group = str(group or "").strip()
        if not group:
            raise HandoverError("缺少签收评估组（group）", "GROUP_REQUIRED")
        person = str(signer or actor or group).strip()
        wanted = [int(x) for x in (event_ids if event_ids is not None else batch["patrol_ids"])]
        patrol_map = self._patrol_rows()
        missing = [pid for pid in wanted if pid not in patrol_map]
        if missing:
            raise HandoverError(f"批次内巡护事件不存在：{missing}", "PATROL_NOT_FOUND", 404)
        if not wanted:
            raise HandoverError("整组签收至少选择一起事件", "EMPTY_SELECTION")

        ts = now_str()
        results: list[dict[str, Any]] = []
        with closing(self.repo.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cur = db.execute(
                    "INSERT INTO ho_sheets(sheet_no, batch_no, group_name, signer, mode, event_ids, "
                    "queue_mode, status, created_at, payload) VALUES (NULL,?,?,?,'整组签收',?,?,?,?,?)",
                    (batch["batch_no"], group, person, dumps(wanted), 1 if queue else 0,
                     "待受理" if queue else "已受理", ts, "{}"),
                )
                sheet_id = int(cur.lastrowid)
                sheet_no = f"GS-{sheet_id:04d}"
                db.execute("UPDATE ho_sheets SET sheet_no=? WHERE id=?", (sheet_no, sheet_id))
                db.execute(
                    "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                    (ts, person, "评估来源整组签收", "sheet", sheet_no,
                     dumps({"batch_no": batch["batch_no"], "group": group, "event_ids": wanted, "queue": queue})),
                )
                for pid in wanted:
                    rid = self._insert_request(
                        db, patrol_id=pid, group=group, requester=person,
                        batch_no=batch["batch_no"], sheet_id=sheet_id, client_ref=None,
                    )
                    if queue:
                        results.append({
                            "ok": True, "outcome": "queued", "patrol_id": pid,
                            "message": f"整组签收请求 {f'Q-{rid:04d}'} 已进入受理队列",
                            "request": self._fetch_request(db, rid),
                        })
                    else:
                        outcome = self._decide_request(db, rid, patrol_map)
                        outcome["patrol_id"] = pid
                        results.append(outcome)
                sheet_status = "待受理" if queue else (
                    "部分冲突" if any(r.get("outcome") == "conflict" for r in results) else "已受理"
                )
                db.execute("UPDATE ho_sheets SET status=? WHERE id=?", (sheet_status, sheet_id))
                db.commit()
            except Exception:
                db.rollback()
                raise

        for outcome in results:
            if outcome.get("ok") and outcome.get("signoff"):
                self._sync_patrol_signoff(outcome["signoff"])

        sheet = self.get_sheet(sheet_no)
        checklist = self.build_checklist(batch["batch_no"])
        accepted = [r for r in results if r.get("outcome") == "accepted"]
        conflicts = [r for r in results if r.get("outcome") == "conflict"]
        queued = [r for r in results if r.get("outcome") == "queued"]
        if queue:
            message = f"甲组/评估组「{group}」整组签收请求已入队 {len(queued)} 笔，等待工作台受理"
        elif conflicts:
            message = f"整组签收完成：中签 {len(accepted)} 起，冲突 {len(conflicts)} 起"
        else:
            message = f"评估组「{group}」整组签收 {len(accepted)} 起事件，已生成评估交接清单"
        return {
            "ok": True, "message": message, "sheet": sheet,
            "results": results, "accepted_count": len(accepted),
            "conflict_count": len(conflicts), "queued_count": len(queued),
            "checklist": checklist,
        }

    def get_sheet(self, sheet_ref: Any) -> dict[str, Any] | None:
        try:
            sid = int(sheet_ref)
            where = "id=?"
            arg: Any = sid
        except (TypeError, ValueError):
            where = "sheet_no=?"
            arg = str(sheet_ref)
        with closing(self.repo.connect()) as db:
            row = db.execute(f"SELECT * FROM ho_sheets WHERE {where}", (arg,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["event_ids"] = loads(row["event_ids"], [])
        item["payload"] = loads(row["payload"], {})
        return item

    def list_sheets(self) -> list[dict[str, Any]]:
        with closing(self.repo.connect()) as db:
            rows = db.execute("SELECT * FROM ho_sheets ORDER BY id DESC").fetchall()
        items = []
        for r in rows:
            item = dict(r)
            item["event_ids"] = loads(r["event_ids"], [])
            items.append(item)
        return items

    # ───────────────────────── 撤回 + 实际替代事件 ─────────────────────────
    def withdraw(
        self,
        *,
        patrol_id: Any,
        reason: str,
        replacement_patrol_id: Any,
        leader: str = "",
        batch_id: Any = None,
    ) -> dict[str, Any]:
        """巡护负责人对已签收的原事件登记撤回理由与一条实际替代事件。"""
        pid = self._coerce_pid(patrol_id)
        xid = self._coerce_pid(replacement_patrol_id)
        reason = str(reason or "").strip()
        leader = str(leader or "").strip() or "巡护负责人"
        source = self.get_patrol(pid)
        replacement = self.get_patrol(xid)
        if source is None:
            raise HandoverError(f"原巡护事件 {patrol_id} 不存在", "PATROL_NOT_FOUND", 404)
        if replacement is None:
            raise HandoverError(f"替代巡护事件 {replacement_patrol_id} 不是真实登记的巡护记录",
                                 "REPLACEMENT_NOT_FOUND", 404)
        if xid == pid:
            raise HandoverError("替代事件不能与被撤回的原事件是同一条巡护记录", "SAME_EVENT")
        if not reason:
            raise HandoverError("登记撤回必须填写撤回理由", "WITHDRAW_REASON_REQUIRED")
        signoff = self.get_signoff_for_patrol(pid)
        if signoff is None:
            raise HandoverError(
                f"巡护事件#{pid}尚未完成评估签收；签收后才能从原事件登记撤回与替代",
                "NOT_SIGNED")
        batch_no = self.resolve_batch_ref(batch_id) if batch_id else signoff.get("batch_no")
        match_check = {
            "same_threat_type": str(source.get("威胁类型", "")) == str(replacement.get("威胁类型", "")),
            "source_threat_type": source.get("威胁类型", ""),
            "replacement_threat_type": replacement.get("威胁类型", ""),
            "different_sector": not self.same_sector(source, replacement),
            "source_sector": self.sector_key(str(source.get("巡护路线", ""))),
            "replacement_sector": self.sector_key(str(replacement.get("巡护路线", ""))),
            "same_route": str(source.get("巡护路线", "")) == str(replacement.get("巡护路线", "")),
        }
        ts = now_str()
        source_basis = self.patrol_basis(source)
        replacement_basis = self.patrol_basis(replacement)

        # 找出所有以甲事件为来源的评估报告（撤回影响面）。
        assessments = self._assessment_rows()
        affected = [a for a in assessments.values()
                    if self._assessment_source_pid(a) == pid]

        with closing(self.repo.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cur = db.execute(
                    "INSERT INTO ho_withdrawals(withdrawal_no, patrol_id, batch_no, leader, reason, "
                    "replacement_patrol_id, match_check, source_basis, replacement_basis, status, created_at) "
                    "VALUES (NULL,?,?,?,?,?,?,?,?, '已办成', ?)",
                    (pid, batch_no, leader, reason, xid, dumps(match_check),
                     dumps(source_basis), dumps(replacement_basis), ts),
                )
                wid = int(cur.lastrowid)
                wd_no = f"WD-{wid:04d}"
                db.execute("UPDATE ho_withdrawals SET withdrawal_no=? WHERE id=?", (wd_no, wid))

                notice_body = (
                    f"巡护负责人{leader}已撤回原事件#{pid}（{source.get('巡护路线','')}）：{reason}。"
                    f"实际替代事件为#{xid}（{replacement.get('威胁类型','')}，"
                    f"{replacement.get('巡护路线','')}）。替代事件是独立来源，不得并入原事件证据。"
                )
                ncur = db.execute(
                    "INSERT INTO ho_notices(notice_no, kind, withdrawal_id, patrol_id, replacement_patrol_id, "
                    "group_name, title, body, status, created_at) VALUES (NULL,'替换现场通知',?,?,?,?,?,?, '待送达', ?)",
                    (wid, pid, xid, signoff.get("group_name", ""),
                     f"替换现场通知：事件#{pid}撤回，替代为事件#{xid}", notice_body, ts),
                )
                nid = int(ncur.lastrowid)
                notice_no = f"NT-{nid:04d}"
                db.execute("UPDATE ho_notices SET notice_no=? WHERE id=?", (notice_no, nid))

                impacts: list[dict[str, Any]] = []
                for a in affected:
                    aid = int(a["id"])
                    impact: dict[str, Any] = {
                        "assessment_id": aid,
                        "评估对象": a.get("评估对象", ""),
                        "assessment_status": a.get("status", ""),
                        "action": "withdrawal_recorded",
                        "recheck_task": None,
                    }
                    if a.get("status") == "已签发":
                        tcur = db.execute(
                            "INSERT INTO ho_recheck_tasks(task_no, withdrawal_id, patrol_id, assessment_id, "
                            "leader, reason, status, created_at) VALUES (NULL,?,?,?,?,?, '待核对', ?)",
                            (wid, pid, aid, leader,
                             f"报告{a.get('评估对象','')}已实际签发，受撤回事件#{pid}影响，"
                             f"请负责人按受影响的甲事件重新核对；撤回理由：{reason}", ts),
                        )
                        tid = int(tcur.lastrowid)
                        task_no = f"RC-{tid:04d}"
                        db.execute("UPDATE ho_recheck_tasks SET task_no=? WHERE id=?", (task_no, tid))
                        impact["action"] = "recheck_task_created"
                        impact["recheck_task"] = {"task_id": tid, "task_no": task_no, "status": "待核对"}
                    impacts.append(impact)

                db.execute(
                    "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                    (ts, leader, "登记撤回并指定替代事件", "withdrawal", wd_no,
                     dumps({"patrol_id": pid, "replacement_patrol_id": xid, "reason": reason,
                            "notice_no": notice_no, "affected_assessments": [i["assessment_id"] for i in impacts]})),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise

        # ── 投影回模块记录（独立事务，避免与台账事务嵌套）──
        self._patch_patrol_withdrawal(pid, wd_no, reason, xid, replacement, ts)
        self._patch_assessments_withdrawal(pid, wd_no, reason, xid, replacement, ts, impacts)

        withdrawal = self.get_withdrawal(wd_no)
        notice = self.get_notice(notice_no)
        return {
            "ok": True,
            "message": f"撤回已在巡护端办成（{wd_no}）：事件#{pid}撤回，替代事件#{xid}；"
                       f"替换现场通知{notice_no}待评估工作台返网送达",
            "withdrawal": withdrawal,
            "notice": notice,
            "match_check": match_check,
            "impacts": impacts,
        }

    def _patch_patrol_withdrawal(self, pid, wd_no, reason, xid, replacement, ts) -> None:
        def mutate(row: dict[str, Any]) -> bool:
            if int(row.get("id", -1)) != pid:
                return False
            row["撤回状态"] = "已撤回"
            row["撤回单号"] = wd_no
            row["撤回理由"] = reason
            row["撤回时间"] = ts
            row["撤回负责人"] = ""  # 由调用上下文在 service 层补齐下方字段
            row["替代巡护id"] = xid
            row["替代事件路线"] = replacement.get("巡护路线", "")
            row["替代威胁类型"] = replacement.get("威胁类型", "")
            row["来源有效性"] = "已撤回"
            return True
        with store.edit("patrol_record"):
            for row in store.rows("patrol_record"):
                mutate(row)

    def _patch_assessments_withdrawal(self, pid, wd_no, reason, xid, replacement, ts, impacts) -> None:
        task_by_aid = {
            i["assessment_id"]: (i.get("recheck_task") or {}).get("task_no")
            for i in impacts if i.get("recheck_task")
        }
        record = {
            "撤回单号": wd_no,
            "来源巡护id": pid,
            "撤回理由": reason,
            "撤回时间": ts,
            "替代巡护id": xid,
            "替代事件路线": replacement.get("巡护路线", ""),
            "说明": "替代事件为独立来源，不得作为本报告（甲事件）的既有证据",
        }
        with store.edit("threat_assessment"):
            for row in store.rows("threat_assessment"):
                if self._assessment_source_pid(row) != pid:
                    continue
                history = row.get("撤回记录")
                if not isinstance(history, list):
                    history = []
                if not any(isinstance(h, dict) and h.get("撤回单号") == wd_no for h in history):
                    history.append(record)
                row["撤回记录"] = history
                row["来源撤回状态"] = "已撤回"
                row["撤回单号"] = wd_no
                row["撤回理由"] = reason
                if int(row.get("id", -1)) in task_by_aid:
                    row["复核状态"] = "待负责人核对"
                    row["复核任务号"] = task_by_aid[int(row["id"])]
                    row["受影响撤回单号"] = wd_no
                else:
                    row["复核状态"] = "撤回已登记（来源失效，不得据此新签发）"

    @staticmethod
    def _assessment_source_pid(assessment: dict[str, Any]) -> int | None:
        for key in ("来源巡护id", "source_patrol_id", "源巡护id"):
            value = assessment.get(key)
            if value not in (None, ""):
                try:
                    return int(value)
                except (TypeError, ValueError):
                    continue
        source = assessment.get("来源巡护")
        if isinstance(source, dict) and source.get("patrol_id") is not None:
            try:
                return int(source["patrol_id"])
            except (TypeError, ValueError):
                return None
        return None

    def list_withdrawals(self) -> list[dict[str, Any]]:
        with closing(self.repo.connect()) as db:
            rows = db.execute("SELECT * FROM ho_withdrawals ORDER BY id DESC").fetchall()
        result = []
        for r in rows:
            item = dict(r)
            for key in ("match_check", "source_basis", "replacement_basis"):
                item[key] = loads(r[key], {})
            result.append(item)
        return result

    def get_withdrawal(self, ref: Any) -> dict[str, Any] | None:
        try:
            wid = int(ref)
            where, arg = "id=?", wid
        except (TypeError, ValueError):
            where, arg = "withdrawal_no=?", str(ref)
        with closing(self.repo.connect()) as db:
            row = db.execute(f"SELECT * FROM ho_withdrawals WHERE {where}", (arg,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        for key in ("match_check", "source_basis", "replacement_basis"):
            item[key] = loads(row[key], {})
        return item

    # ───────────────────────── 替换现场通知（返网送达） ─────────────────────────
    def list_notices(self, *, status: str = "", group: str = "") -> list[dict[str, Any]]:
        sql = "SELECT * FROM ho_notices WHERE 1=1"
        args: list[Any] = []
        if status:
            sql += " AND status=?"
            args.append(status)
        if group:
            sql += " AND group_name=?"
            args.append(group)
        sql += " ORDER BY id DESC"
        with closing(self.repo.connect()) as db:
            rows = db.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    def get_notice(self, ref: Any) -> dict[str, Any] | None:
        try:
            nid = int(ref)
            where, arg = "id=?", nid
        except (TypeError, ValueError):
            where, arg = "notice_no=?", str(ref)
        with closing(self.repo.connect()) as db:
            row = db.execute(f"SELECT * FROM ho_notices WHERE {where}", (arg,)).fetchone()
        return dict(row) if row else None

    def deliver_notice(self, notice_ref: Any, *, delivered_by: str = "") -> dict[str, Any]:
        notice = self.get_notice(notice_ref)
        if notice is None:
            raise HandoverError(f"通知 {notice_ref} 不存在", "NOTICE_NOT_FOUND", 404)
        if notice["status"] == "已送达":
            return {"ok": True, "message": f"通知{notice['notice_no']}此前已送达", "notice": notice, "already": True}
        ts = now_str()
        with closing(self.repo.connect()) as db:
            db.execute("UPDATE ho_notices SET status='已送达', delivered_at=?, delivered_by=? WHERE id=?",
                       (ts, delivered_by or "评估工作台", notice["id"]))
            db.execute(
                "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                (ts, delivered_by or "评估工作台", "替换现场通知送达（返网同步）", "notice",
                 notice["notice_no"], dumps({"withdrawal_id": notice["withdrawal_id"]})),
            )
            db.commit()
        return {"ok": True, "message": f"替换现场通知{notice['notice_no']}已送达评估工作台",
                "notice": self.get_notice(notice["notice_no"])}

    def deliver_all_notices(self, *, group: str = "", delivered_by: str = "") -> dict[str, Any]:
        pending = self.list_notices(status="待送达", group=group)
        delivered = [self.deliver_notice(n["notice_no"], delivered_by=delivered_by)["notice"] for n in pending]
        return {"ok": True, "message": f"返网同步完成，送达通知 {len(delivered)} 条", "delivered": delivered}

    # ───────────────────────── 初查登记 ─────────────────────────
    def register_initial_check(
        self,
        *,
        assessment_id: Any,
        patrol_id: Any = None,
        investigator: str = "",
        location: str = "",
        finding: str = "",
        checked_at: str = "",
    ) -> dict[str, Any]:
        aid = self._coerce_aid(assessment_id)
        assessment = self.get_assessment(aid)
        if assessment is None:
            raise HandoverError(f"评估报告 {assessment_id} 不存在", "ASSESSMENT_NOT_FOUND", 404)
        pid = self._assessment_source_pid(assessment)
        if patrol_id not in (None, ""):
            pid = self._coerce_pid(patrol_id)
        if pid is None:
            raise HandoverError("初查必须绑定来源巡护事件（请提供 patrol_id 或先在评估上登记来源巡护id）",
                                "SOURCE_PATROL_REQUIRED")
        patrol = self.get_patrol(pid)
        if patrol is None:
            raise HandoverError(f"初查来源巡护事件#{pid}不存在", "PATROL_NOT_FOUND", 404)
        investigator = str(investigator or assessment.get("评估人") or "").strip()
        location = str(location or patrol.get("巡护路线", "")).strip()
        finding = str(finding or "").strip()
        checked_at = checked_at or now_str()
        signoff = self.get_signoff_for_patrol(pid)
        ts = now_str()
        with closing(self.repo.connect()) as db:
            cur = db.execute(
                "INSERT INTO ho_initial_checks(check_no, assessment_id, patrol_id, signoff_id, investigator, "
                "location, finding, checked_at, created_at) VALUES (NULL,?,?,?,?,?,?,?,?)",
                (aid, pid, signoff["id"] if signoff else None, investigator, location, finding, checked_at, ts),
            )
            cid = int(cur.lastrowid)
            check_no = f"IC-{cid:04d}"
            db.execute("UPDATE ho_initial_checks SET check_no=? WHERE id=?", (check_no, cid))
            db.execute(
                "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                (ts, investigator, "登记现场初查", "initial_check", check_no,
                 dumps({"assessment_id": aid, "patrol_id": pid, "location": location})),
            )
            db.commit()

        check = {
            "check_no": check_no,
            "assessment_id": aid,
            "patrol_id": pid,
            "signoff_no": signoff["signoff_no"] if signoff else "",
            "初查人": investigator,
            "初查地点": location,
            "初查情况": finding,
            "初查时间": checked_at,
            "登记时间": ts,
        }

        def mutate(row: dict[str, Any]) -> bool:
            if int(row.get("id", -1)) != aid:
                return False
            row["来源巡护id"] = pid
            row["初查"] = check
            row["初查人"] = investigator
            row["初查地点"] = location
            row["初查时间"] = checked_at
            return True

        with store.edit("threat_assessment"):
            for row in store.rows("threat_assessment"):
                mutate(row)
        return {"ok": True, "message": f"初查 {check_no} 已登记并绑定评估报告#{aid}与来源巡护事件#{pid}",
                "initial_check": check, "assessment": self.get_assessment(aid)}

    def list_initial_checks(self, *, assessment_id: Any = None, patrol_id: Any = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM ho_initial_checks WHERE 1=1"
        args: list[Any] = []
        if assessment_id not in (None, ""):
            sql += " AND assessment_id=?"
            args.append(self._coerce_aid(assessment_id))
        if patrol_id not in (None, ""):
            sql += " AND patrol_id=?"
            args.append(self._coerce_pid(patrol_id))
        sql += " ORDER BY id ASC"
        with closing(self.repo.connect()) as db:
            rows = db.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    # ───────────────────────── 负责人重新核对任务 ─────────────────────────
    def list_recheck_tasks(self, *, status: str = "") -> list[dict[str, Any]]:
        sql = "SELECT * FROM ho_recheck_tasks WHERE 1=1"
        args: list[Any] = []
        if status:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY id DESC"
        with closing(self.repo.connect()) as db:
            rows = db.execute(sql, args).fetchall()
        return [dict(r) for r in rows]

    def resolve_recheck_task(self, task_ref: Any, *, leader: str = "", conclusion: str = "") -> dict[str, Any]:
        try:
            tid = int(task_ref)
            where, arg = "id=?", tid
        except (TypeError, ValueError):
            where, arg = "task_no=?", str(task_ref)
        with closing(self.repo.connect()) as db:
            row = db.execute(f"SELECT * FROM ho_recheck_tasks WHERE {where}", (arg,)).fetchone()
            if row is None:
                raise HandoverError(f"核对任务 {task_ref} 不存在", "TASK_NOT_FOUND", 404)
            task = dict(row)
            if task["status"] == "已核对":
                return {"ok": True, "message": f"任务{task['task_no']}已核对", "task": task, "already": True}
            ts = now_str()
            db.execute("UPDATE ho_recheck_tasks SET status='已核对', resolved_at=?, resolution=? WHERE id=?",
                       (ts, conclusion or "负责人已按受影响甲事件重新核对，原签发与初查依据保留归档", task["id"]))
            db.execute(
                "INSERT INTO ho_audit(ts, actor, action, entity_type, entity_id, detail) VALUES (?,?,?,?,?,?)",
                (ts, leader or task.get("leader") or "巡护负责人", "完成受影响事件重新核对",
                 "recheck_task", task["task_no"], dumps({"conclusion": conclusion})),
            )
            db.commit()
        aid = task["assessment_id"]
        if aid is not None:
            def mutate(row: dict[str, Any]) -> bool:
                if int(row.get("id", -1)) != int(aid):
                    return False
                row["复核状态"] = "负责人已重新核对"
                row["复核结论"] = conclusion or "已按受影响甲事件重新核对，原签发与初查依据保留"
                row["复核时间"] = ts
                return True
            with store.edit("threat_assessment"):
                for row in store.rows("threat_assessment"):
                    mutate(row)
        return {"ok": True, "message": f"核对任务 {task['task_no']} 已完成，原报告签发与初查依据保留",
                "task": self._get_task(task["id"])}

    def _get_task(self, tid: int) -> dict[str, Any]:
        with closing(self.repo.connect()) as db:
            row = db.execute("SELECT * FROM ho_recheck_tasks WHERE id=?", (tid,)).fetchone()
        return dict(row) if row else {}

    # ───────────────────────── 追溯 / 回看 ─────────────────────────
    def event_trace(self, patrol_id: Any) -> dict[str, Any]:
        pid = self._coerce_pid(patrol_id)
        patrol = self.get_patrol(pid)
        if patrol is None:
            raise HandoverError(f"巡护事件 {patrol_id} 不存在", "PATROL_NOT_FOUND", 404)
        requests = self.list_requests(patrol_id=pid)
        signoff = self.get_signoff_for_patrol(pid)
        withdrawals = self.list_withdrawals()
        withdrawals = [w for w in withdrawals if int(w["patrol_id"]) == pid]
        notices = [n for n in self.list_notices() if int(n["patrol_id"]) == pid]
        checks = self.list_initial_checks(patrol_id=pid)
        existing_check_nos = {c.get("check_no") for c in checks}
        for embedded in self._embedded_checks_for_patrol(pid):
            if embedded.get("check_no") not in existing_check_nos:
                checks.append(embedded)
        assessments = [
            a for a in self._assessment_rows().values()
            if self._assessment_source_pid(a) == pid
        ]
        batches = []
        for b in self.list_batches():
            if pid in [int(x) for x in b["patrol_ids"]]:
                batches.append({"batch_no": b["batch_no"], "title": b["title"], "created_at": b["created_at"]})

        winner_group = signoff["group_name"] if signoff else ""
        conflict_requests = [r for r in requests if r["status"] == "冲突未受理"]
        resolution = None
        if signoff:
            first_req = next((r for r in requests if r["request_no"] == signoff.get("signoff_no") or r["id"] == signoff.get("request_id")), None)
            resolution = {
                "归属组": winner_group,
                "归属人": signoff.get("signer", ""),
                "中标签收单": signoff["signoff_no"],
                "中签请求": (first_req or {}).get("request_no", ""),
                "受理时间": signoff["created_at"],
                "裁决规则": "同一事件签收请求按工作台到达顺序先到先得；仅一笔取得评估开始资格",
                "冲突请求": [
                    {"request_no": r["request_no"], "group": r["group_name"], "requester": r.get("requester"),
                     "arrival_seq": r["seq"], "status": r["status"],
                     "reason": (r.get("decision") or {}).get("message", "")}
                    for r in conflict_requests
                ],
            }

        return {
            "patrol": patrol,
            "basis": self.patrol_basis(patrol),
            "batches": batches,
            "requests": requests,
            "signoff": signoff,
            "resolution": resolution,
            "withdrawals": withdrawals,
            "notices": notices,
            "initial_checks": checks,
            "assessments": [self._assessment_brief(a) for a in assessments],
            "timeline": self._build_event_timeline(pid, requests, signoff, withdrawals, notices, checks, assessments),
        }

    def _build_event_timeline(self, pid, requests, signoff, withdrawals, notices, checks, assessments):
        events: list[dict[str, Any]] = []
        for r in requests:
            events.append({"time": r["created_at"], "type": "签收请求", "text":
                           f"{r['group_name']}({r.get('requester') or '工作台'}) 发出请求 {r['request_no']}，状态：{r['status']}"})
        if signoff:
            events.append({"time": signoff["created_at"], "type": "签收事实",
                           "text": f"{signoff['group_name']} 中签 {signoff['signoff_no']}，取得事件#{pid}评估资格"})
        for w in withdrawals:
            events.append({"time": w["created_at"], "type": "撤回",
                           "text": f"负责人{w.get('leader','')}撤回 {w['withdrawal_no']}：{w['reason']}；替代事件#{w['replacement_patrol_id']}"})
        for n in notices:
            events.append({"time": n["created_at"], "type": "替换通知",
                           "text": f"通知 {n['notice_no']} 生成（{n['status']}）" +
                                   (f"，{n.get('delivered_at','')} 送达" if n["status"] == "已送达" else "，返网前未送达")})
        for c in checks:
            check_time = c.get("created_at") or c.get("登记时间") or c.get("初查时间") or ""
            investigator = c.get("investigator") or c.get("初查人") or ""
            events.append({"time": check_time, "type": "初查登记",
                           "text": f"{investigator} 登记初查 {c.get('check_no','')}（评估报告#{c.get('assessment_id','')}）"})
        for a in assessments:
            events.append({"time": a.get("评估日期") or "", "type": "评估报告",
                           "text": f"评估报告#{a['id']}「{a.get('评估对象','')}」状态：{a.get('status','')}"})
        events.sort(key=lambda e: e.get("time") or "")
        return events

    def _assessment_brief(self, a: dict[str, Any]) -> dict[str, Any]:
        return {
            "assessment_id": a["id"],
            "评估对象": a.get("评估对象", ""),
            "威胁类别": a.get("威胁类别", ""),
            "状态": a.get("status", ""),
            "评估人": a.get("评估人", ""),
            "来源巡护id": self._assessment_source_pid(a),
            "签收单号": a.get("签收单号", ""),
            "承接组": a.get("承接组", ""),
            "初查": a.get("初查"),
            "签发事实": a.get("签发事实"),
            "来源撤回状态": a.get("来源撤回状态", ""),
            "复核状态": a.get("复核状态", ""),
        }

    def _embedded_checks_for_patrol(self, pid: int) -> list[dict[str, Any]]:
        """通用动作直接写在评估记录上的初查（与 ho_initial_checks 台账互补）。"""
        out: list[dict[str, Any]] = []
        for a in self._assessment_rows().values():
            check = a.get("初查")
            if isinstance(check, dict) and int(check.get("patrol_id", -1)) == pid:
                out.append(dict(check, _source="assessment_record", assessment_id=a["id"]))
        return out

    def _all_checks_for_assessment(self, aid: int) -> list[dict[str, Any]]:
        checks = self.list_initial_checks(assessment_id=aid)
        assessment = self.get_assessment(aid)
        if assessment and isinstance(assessment.get("初查"), dict):
            embedded = dict(assessment["初查"], _source="assessment_record")
            if not any(c.get("check_no") == embedded.get("check_no") for c in checks):
                checks.append(embedded)
        return checks

    def assessment_provenance(self, assessment_id: Any) -> dict[str, Any]:
        """评估来源证明：原签收事实 + 巡护依据快照 + 初查 + 撤回理由 + 签发/复核。

        明确把替代事件作为独立轨道列出，证明新事件没有被当作甲的既有证据。
        """
        aid = self._coerce_aid(assessment_id)
        assessment = self.get_assessment(aid)
        if assessment is None:
            raise HandoverError(f"评估报告 {assessment_id} 不存在", "ASSESSMENT_NOT_FOUND", 404)
        pid = self._assessment_source_pid(assessment)
        signoff = self.get_signoff_for_patrol(pid) if pid is not None else None
        withdrawals = [w for w in self.list_withdrawals() if pid is not None and int(w["patrol_id"]) == pid]
        checks = self._all_checks_for_assessment(aid)
        tasks = [t for t in self.list_recheck_tasks() if t.get("assessment_id") == aid]
        # 替代轨道：撤回中指向的替代事件及其评估/初查（与本报告隔离）
        replacement_tracks = []
        for w in withdrawals:
            xid = int(w["replacement_patrol_id"])
            x_assessments = [
                self._assessment_brief(a) for a in self._assessment_rows().values()
                if self._assessment_source_pid(a) == xid
            ]
            replacement_tracks.append({
                "withdrawal_no": w["withdrawal_no"],
                "replacement_patrol_id": xid,
                "replacement_basis": w.get("replacement_basis", {}),
                "replacement_signoff": self.get_signoff_for_patrol(xid),
                "replacement_initial_checks": (
                    self.list_initial_checks(patrol_id=xid) + self._embedded_checks_for_patrol(xid)
                ),
                "replacement_assessments": x_assessments,
                "isolated": True,
            })
        return {
            "assessment": assessment,
            "assessment_brief": self._assessment_brief(assessment),
            "source_patrol_id": pid,
            "source_basis": signoff.get("basis") if signoff else (self.patrol_basis(self.get_patrol(pid)) if pid else None),
            "signoff_fact": signoff,
            "initial_checks": checks,
            "withdrawals": withdrawals,
            "issuance_facts": assessment.get("签发记录") or ([assessment["签发事实"]] if assessment.get("签发事实") else []),
            "recheck_tasks": tasks,
            "replacement_tracks": replacement_tracks,
            "separation_assertion": (
                "本报告来源固定为原巡护事件，签收事实与初查均绑定该事件；"
                "撤回理由已归档；替代巡护事件及其评估/初查在 replacement_tracks 中独立列示，未并入本报告证据"
            ),
        }

    def list_groups(self) -> list[dict[str, Any]]:
        with closing(self.repo.connect()) as db:
            rows = db.execute("SELECT group_name, COUNT(*) AS n FROM ho_signoffs GROUP BY group_name ORDER BY group_name").fetchall()
            req_rows = db.execute("SELECT group_name, status, COUNT(*) AS n FROM ho_requests GROUP BY group_name, status").fetchall()
        groups = {r["group_name"]: {"group": r["group_name"], "signed_events": r["n"], "requests": {}} for r in rows}
        for r in req_rows:
            g = groups.setdefault(r["group_name"], {"group": r["group_name"], "signed_events": 0, "requests": {}})
            g["requests"][r["status"]] = r["n"]
        return list(groups.values())

    def group_handovers(self, group: str) -> dict[str, Any]:
        group = str(group or "").strip()
        if not group:
            raise HandoverError("请提供评估组名称", "GROUP_REQUIRED")
        signoffs = []
        with closing(self.repo.connect()) as db:
            so_rows = db.execute("SELECT * FROM ho_signoffs WHERE group_name=? ORDER BY id ASC", (group,)).fetchall()
            rq_rows = db.execute("SELECT * FROM ho_requests WHERE group_name=? ORDER BY id ASC", (group,)).fetchall()
            sheet_rows = db.execute("SELECT * FROM ho_sheets WHERE group_name=? ORDER BY id ASC", (group,)).fetchall()
        for r in so_rows:
            so = self._signoff_dict(r)
            pid = int(so["patrol_id"])
            assessments = [self._assessment_brief(a) for a in self._assessment_rows().values()
                           if self._assessment_source_pid(a) == pid]
            so["assessments"] = assessments
            group_checks = self.list_initial_checks(patrol_id=pid)
            group_check_nos = {c.get("check_no") for c in group_checks}
            for embedded in self._embedded_checks_for_patrol(pid):
                if embedded.get("check_no") not in group_check_nos:
                    group_checks.append(embedded)
            so["initial_checks"] = group_checks
            signoffs.append(so)
        requests = [self._request_dict(r) for r in rq_rows]
        sheets = [dict(r) for r in sheet_rows]
        # 同批次中本组未中签/冲突但仍可继续的其他事件：来自本组请求与签收
        continuable = [
            {"patrol_id": s["patrol_id"], "signoff_no": s["signoff_no"], "route": s["basis"].get("巡护路线", ""),
             "threat_type": s["basis"].get("威胁类型", ""), "batch_no": s.get("batch_no"),
             "assessment_ids": [a["assessment_id"] for a in s["assessments"]]}
            for s in signoffs
        ]
        conflicted = [
            {"request_no": r["request_no"], "patrol_id": r["patrol_id"], "status": r["status"],
             "decision": r.get("decision")}
            for r in requests if r["status"] == "冲突未受理"
        ]
        return {
            "group": group,
            "won_events": signoffs,
            "requests": requests,
            "sheets": sheets,
            "continuable_events": continuable,
            "conflicted_claims": conflicted,
            "summary": {
                "won_count": len(signoffs),
                "conflict_count": len(conflicted),
                "continuable_count": len(continuable),
                "message": f"「{group}」中签并可继续处置 {len(signoffs)} 起事件；冲突未取得 {len(conflicted)} 起（不影响本批其他已承接事件）",
            },
        }

    def overview(self) -> dict[str, Any]:
        with closing(self.repo.connect()) as db:
            def count(table: str, where: str = "", args: tuple = ()) -> int:
                return int(db.execute(f"SELECT COUNT(*) AS c FROM {table} {where}", args).fetchone()["c"])
            data = {
                "batches": count("ho_batches"),
                "sheets": count("ho_sheets"),
                "requests_pending": count("ho_requests", "WHERE status='待受理'"),
                "requests_accepted": count("ho_requests", "WHERE status='已受理'"),
                "requests_conflict": count("ho_requests", "WHERE status='冲突未受理'"),
                "signoffs": count("ho_signoffs"),
                "withdrawals": count("ho_withdrawals"),
                "notices_pending": count("ho_notices", "WHERE status='待送达'"),
                "notices_delivered": count("ho_notices", "WHERE status='已送达'"),
                "initial_checks": count("ho_initial_checks"),
                "recheck_tasks_pending": count("ho_recheck_tasks", "WHERE status='待核对'"),
                "recheck_tasks_done": count("ho_recheck_tasks", "WHERE status='已核对'"),
                "audit_events": count("ho_audit"),
            }
        return {"ok": True, "overview": data}

    # ───────────────────────── 一键演练场景 ─────────────────────────
    def provision_demo(self) -> dict[str, Any]:
        """按题目完整叙事预置一套可直接回看的演练数据（每次调用带独立标记）。

        全部通过本服务与模块服务的正式接口路径构造，与 scripts/accept_scenario.py 同构。
        """
        from app.services import SERVICES

        tag = datetime.now().strftime("%m%d%H%M%S")
        patrol_svc = SERVICES["patrol_record"]
        threat_svc = SERVICES["threat_assessment"]
        leader = "巡护负责人·老段"
        group_a, group_b = "甲组", "乙组"
        assessor = "甲评估员·周合规"
        reviewer_b = "乙复核员·阿果"
        a_route = "卧龙保护区巡护线·甲区段(五一棚)"
        x_route = "卧龙保护区巡护线·另一区段(核桃坪)"
        a2_route = "可可西里巡护一号线·甲区段(卓乃湖西)"
        b1_route = "扎龙湿地边界·乙区段(扎龙湖)"
        b2_route = "三江源索加乡·乙区段(索加)"

        def make_patrol(route, person, found, threat, note, date="2026-12-01"):
            entry, missing = patrol_svc.create_entry({
                "巡护路线": route, "巡护人员": person, "发现情况": found,
                "威胁类型": threat, "处置措施": "现场处置+拍照取证+上报工作台",
                "巡护日期": date, "环境条件": "晴", "备注说明": f"演练{tag} {note}",
            })
            if entry is None:
                raise HandoverError(f"演练巡护登记失败：{missing}", "DEMO_SETUP_FAILED")
            pid = int(entry["id"])
            patrol_svc.run_action(pid, "提交日志")
            patrol_svc.run_action(pid, "审阅通过")
            return pid

        def make_assessment(obj, threat, severity, scope, date, pid, note):
            entry, missing = threat_svc.create_entry({
                "评估对象": f"{obj}({tag})", "威胁类别": threat, "威胁程度": severity,
                "影响范围": scope, "缓解建议": "加强巡逻+红外监控+联合执法+社区共管",
                "评估人": assessor, "评估日期": date,
                "备注说明": f"演练{tag} {note}", "来源巡护id": pid,
            })
            if entry is None:
                raise HandoverError(f"演练评估登记失败：{missing}", "DEMO_SETUP_FAILED")
            return int(entry["id"])

        A = make_patrol(a_route, "张文龙/索南", f"甲事件所在地发现盗猎陷阱2处({tag})", "非法盗猎", "事件甲")
        X = make_patrol(x_route, "李雪茹/刘洋", f"另一区段发现同类盗猎套索({tag})", "非法盗猎", "替代事件X")
        A2 = make_patrol(a2_route, "张凤龙/索南", "甲区段拆除非法铁丝网3处", "人为设施", "甲组其他A2")
        B1 = make_patrol(b1_route, "王国栋/赵强", "乙区段湿地农药污染迹象", "环境污染", "乙组B1")
        B2 = make_patrol(b2_route, "李雪茹/扎西", "乙区段雪豹捕食家畜核实", "人兽冲突", "乙组B2")

        batch = self.create_batch([A, A2, B1, B2], title=f"巡护评估交接原批(演练{tag})", created_by=leader)
        HB = batch["batch"]["batch_no"]

        R0 = make_assessment("甲事件A盗猎威胁既往评估R0", "非法盗猎", "中", a_route, "2026-12-01", A, "R0此前已签发")
        R1 = make_assessment("甲事件A盗猎威胁当前评估R1", "非法盗猎", "中", a_route, "2026-12-02", A, "R1撤回时在办")

        gs_a = self.group_sign(batch_id=HB, group=group_a, signer="甲工作台·组长",
                               event_ids=[A, A2], queue=True)
        q_b_a = self.enqueue_claim(patrol_id=A, group=group_b, requester=reviewer_b, batch_id=HB)
        self.group_sign(batch_id=HB, group=group_b, signer=reviewer_b, event_ids=[B1, B2], queue=False)
        processed = self.process_pending()
        conflict = next(c for c in processed["conflicts"]
                        if int(c["signoff"]["patrol_id"]) == A)
        so_a = conflict["signoff"]["signoff_no"]
        q_b_no = q_b_a["request"]["request_no"]

        self.register_initial_check(assessment_id=R0, patrol_id=A, investigator=assessor,
                                     location=a_route, finding=f"R0初查({tag})：陷阱点位与巡护A一致",
                                     checked_at="2026-12-01 16:20")
        threat_svc.run_action_ex(R0, "开始评估", {"actor": assessor})
        r0_issue = threat_svc.run_action_ex(R0, "签发报告", {"actor": assessor})

        self.register_initial_check(assessment_id=R1, patrol_id=A, investigator=assessor,
                                     location=a_route, finding=f"R1初查({tag})：已登记，尚未收到替换通知",
                                     checked_at="2026-12-02 09:30")
        threat_svc.run_action_ex(R1, "开始评估", {"actor": assessor})

        wd = self.withdraw(patrol_id=A, reason=f"现场复核确认甲点位({tag})痕迹系历史遗留且点位登记偏差",
                           replacement_patrol_id=X, leader=leader, batch_id=HB)
        WD, NT = wd["withdrawal"]["withdrawal_no"], wd["notice"]["notice_no"]
        rc_no = next(i["recheck_task"]["task_no"] for i in wd["impacts"]
                     if i["assessment_id"] == R0 and i.get("recheck_task"))
        try:
            _entry, r1_block_msg, r1_meta = threat_svc.run_action_ex(
                R1, "签发报告", {"actor": assessor})
            r1_blocked = {"ok": False, "code": r1_meta.get("code"), "message": r1_block_msg}
        except Exception as exc:  # noqa: BLE001
            r1_blocked = {"ok": False, "code": "DEMO_ISSUE_ERROR", "message": str(exc)}

        self.deliver_notice(NT, delivered_by="甲工作台·同步员")
        self.resolve_recheck_task(rc_no, leader=leader,
                                  conclusion="已按受影响甲事件重新核对：R0原签发与初查保留归档，后续由X轨道跟进")

        self.add_batch_events(HB, [X])
        sign_x = self.claim_now(patrol_id=X, group=group_a, signer=assessor, batch_id=HB)
        so_x = sign_x["signoff"]["signoff_no"]

        R2 = make_assessment("替代事件X核桃坪盗猎评估R2", "非法盗猎", "中", x_route, "2026-12-02", X, "替代轨道")
        self.register_initial_check(assessment_id=R2, patrol_id=X, investigator=assessor,
                                     location=x_route, finding=f"R2替代初查({tag})：核桃坪同类套索独立点位",
                                     checked_at="2026-12-02 11:05")
        threat_svc.run_action_ex(R2, "开始评估", {"actor": assessor})
        r2_issue = threat_svc.run_action_ex(R2, "签发报告", {"actor": assessor})
        threat_svc.run_action_ex(R1, "继续评估", {"actor": assessor,
                                                  "note": "演练：撤回通知已送达；原轨道保留A依据与初查，不引用X"})

        return {
            "ok": True,
            "message": f"演练场景已预置（标记 {tag}）：甲A=巡护#{A} 归{group_a}（{so_a}），"
                       f"乙组冲突请求 {q_b_no} 已驳回；撤回 {WD}、通知 {NT}、核对 {rc_no}；"
                       f"替代X=巡护#{X} 单独签收 {so_x} 并由评估#{R2} 独立处置",
            "tag": tag,
            "ids": {
                "A": A, "X": X, "A2": A2, "B1": B1, "B2": B2,
                "batch": HB, "R0": R0, "R1": R1, "R2": R2,
                "withdrawal": WD, "notice": NT, "recheck_task": rc_no,
                "signoff_A": so_a, "signoff_X": so_x, "conflict_request_B": q_b_no,
            },
            "r0_issued": bool(r0_issue[0] is not None),
            "r1_issuance_blocked": r1_blocked,
            "r2_issued": bool(r2_issue[0] is not None),
            "trace_A": self.event_trace(A)["resolution"],
        }


    # ───────────────────────── 工具 ─────────────────────────
    @staticmethod
    def _coerce_pid(value: Any) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            raise HandoverError(f"巡护事件编号无效：{value!r}", "INVALID_PATROL_ID")

    @staticmethod
    def _coerce_aid(value: Any) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            raise HandoverError(f"评估报告编号无效：{value!r}", "INVALID_ASSESSMENT_ID")

    @staticmethod
    def _coerce_rid(value: Any) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            raise HandoverError(f"签收请求编号无效：{value!r}", "INVALID_REQUEST_ID")


handover_service = HandoverService()
