"""模块服务基类：共享查询、登记、动作和统计骨架；支持跨模块数据验证。"""
from __future__ import annotations

from typing import Any
from contextvars import ContextVar

from app.store import store

# 动作执行上下文：路由把 ActionPayload.data（操作人、组、理由、来源等结构化参数）
# 放入该 ContextVar，领域服务的 _run_action 无需改变既有签名即可读取。
action_context: ContextVar[dict[str, Any]] = ContextVar("action_context", default={})


class BaseModuleService:
    MODULE = ""
    ENTITY = ""
    LIST_FIELDS: list[str] = []
    REQUIRED_FIELDS: list[str] = []
    STATUS_ORDER: list[str] = []
    ACTION_RULES: dict[str, str] = {}
    NEGATIVE_ACTIONS: list[str] = []
    ACTION_HOLD = None

    # 跨模块验证：{目标字段: (来源模块, 来源字段, 状态条件)}
    CROSS_VALIDATE: dict[str, tuple[str, str, list[str] | None]] = {}
    # 创建后副作用：{(目标模块, action, filter_field, filter_value)}
    CREATE_SIDE_EFFECTS: list[tuple[str, str, str, str]] = []

    def list_entries(
        self,
        *,
        filters: dict[str, str] | None = None,
        keyword: str | None = None,
        status: str | None = None,
        page: int = 1,
        size: int = 20,
    ) -> tuple[list[dict[str, Any]], int]:
        rows = list(store.rows(self.MODULE))
        for field, expected in (filters or {}).items():
            if field in self.LIST_FIELDS:
                rows = [
                    row for row in rows
                    if expected.casefold() in str(row.get(field, "")).casefold()
                ]
        if keyword and self.LIST_FIELDS:
            field = self.LIST_FIELDS[0]
            rows = [row for row in rows if keyword.casefold() in str(row.get(field, "")).casefold()]
        if status:
            rows = [row for row in rows if row.get("status") == status]
        total = len(rows)
        start = (page - 1) * size
        return rows[start:start + size], total

    def get_entry(self, entry_id: int) -> dict[str, Any] | None:
        return store.find(self.MODULE, entry_id)

    def create_entry(self, values: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
        with store.edit(self.MODULE):
            return self._create_entry(values)

    def _create_entry(self, values: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
        missing = [
            field for field in self.REQUIRED_FIELDS
            if not str(values.get(field) or "").strip()
        ]
        if missing:
            return None, missing

        # 跨模块验证
        validation_errors = self._run_cross_validation(values)
        if validation_errors:
            return None, validation_errors

        rows = store.rows(self.MODULE)
        entry = {"id": max((int(row.get("id", 0)) for row in rows), default=0) + 1}
        entry.update({field: values.get(field) for field in self.LIST_FIELDS})
        # 保留工作流扩展字段（如 来源巡护id、签收单号、初查记录），
        # 但受保护的状态字段仍由服务层统一写入。
        for key, value in values.items():
            if key in ("id", "status", "pending", "abnormal"):
                continue
            if key not in entry:
                entry[key] = value
        entry["status"] = self.STATUS_ORDER[0]
        entry["pending"] = True
        entry["abnormal"] = False
        rows.append(entry)
        return entry, []

    def _run_cross_validation(self, values: dict[str, Any]) -> list[str]:
        """校验跨模块数据引用。返回错误列表，空列表表示通过。"""
        errors = []
        for field_name, (source_module, source_field, status_conditions) in self.CROSS_VALIDATE.items():
            value = str(values.get(field_name, "")).strip()
            if not value:
                continue
            source_rows = store.rows(source_module)
            if not source_rows:
                errors.append(f"引用模块{source_module}暂无数据，请先登记相关记录")
                continue
            matched = [r for r in source_rows if str(r.get(source_field, "")) == value]
            if not matched:
                errors.append(f"{field_name}「{value}」在{source_module}中未找到对应记录")
                continue
            if status_conditions:
                valid = [r for r in matched if r.get("status") in status_conditions]
                if not valid:
                    current_status = matched[0].get("status", "未知")
                    allowed = "、".join(status_conditions)
                    errors.append(f"{field_name}「{value}」状态为「{current_status}」，需要状态为「{allowed}」")
        return errors

    def run_action(
        self, entry_id: int, action: str, context: dict[str, Any] | None = None
    ) -> tuple[dict[str, Any] | None, str]:
        entry, message, _meta = self.run_action_ex(entry_id, action, context)
        return entry, message

    def run_action_ex(
        self, entry_id: int, action: str, context: dict[str, Any] | None = None
    ) -> tuple[dict[str, Any] | None, str, dict[str, Any]]:
        """执行动作并附带结构化元信息（如业务错误码 code），供路由层透传。"""
        meta: dict[str, Any] = {"code": None, "data": {}}
        token = action_context.set({"data": context or {}, "meta": meta})
        try:
            with store.edit(self.MODULE):
                entry, message = self._run_action(entry_id, action)
            return entry, message, meta
        finally:
            action_context.reset(token)

    def _run_action(self, entry_id: int, action: str) -> tuple[dict[str, Any] | None, str]:
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        target = self.ACTION_RULES.get(action)
        if target is None:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"
        hold = self.ACTION_HOLD
        if hold and action == hold['action']:
            field = hold['match_field']
            if not entry.get(field):
                return None, f"缺少{field}，无法核验"
            if any(row.get(field) == entry[field] and row['status'] == hold['source_status']
                   for row in store.rows(hold['source'])):
                return None, hold['message']
        entry["status"] = target
        entry["pending"] = target not in ("已确认", self.STATUS_ORDER[-1])
        entry["abnormal"] = action in self.NEGATIVE_ACTIONS
        return entry, f"{self.ENTITY}已{action}"

    def domain_snapshot(self) -> dict[str, Any]:
        rows = store.rows(self.MODULE)
        by_status = {
            status: sum(1 for row in rows if row.get("status") == status)
            for status in self.STATUS_ORDER
        }
        return {
            "module": self.MODULE,
            "entity": self.ENTITY,
            "artifact": f"{self.ENTITY}状态记录",
            "count": len(rows),
            "by_status": by_status,
            "abnormal": sum(1 for row in rows if row.get("abnormal")),
        }

    # ── 跨模块查询辅助 ──
    @staticmethod
    def find_module_entities(module: str, field: str, value: str) -> list[dict]:
        """在指定模块中查找field匹配value的所有记录。"""
        rows = store.rows(module)
        return [r for r in rows if str(r.get(field, "")) == value]

    def cross_references(self, entry_id: int) -> dict:
        """查询本模块记录在其他模块中的引用。"""
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return {"entry_id": entry_id, "references": []}
        refs = []
        for mod_name in store.module_names():
            if mod_name == self.MODULE:
                continue
            rows = store.rows(mod_name)
            for row in rows:
                for val in row.values():
                    if str(val) == str(entry_id) or (isinstance(val, str) and str(entry_id) in val):
                        refs.append({"module": mod_name, "id": row["id"], "status": row.get("status")})
                        break
        return {"entry_id": entry_id, "references": refs[:20]}