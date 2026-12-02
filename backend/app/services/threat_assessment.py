"""威胁评估领域服务：L3链中间节点(巡护→威胁评估→公众宣教)。

评估结论必须基于巡护记录数据。交接签收工作流（app.services.handover）为评估报告
提供“真实交接依据”：
- 开始评估：已接入交接链的报告必须绑定源巡护，源巡护须「已审阅」且已有评估组
  先到签收（谁签到哪一笔巡护依据可查）；
- 登记初查：评估员现场初查，内容绑定报告与源巡护，不随撤回/替代串改；
- 签发报告：已接入交接链的报告，其绑定的甲事件若已被巡护端撤回，即使替换现场
  通知尚未送达评估工作台，也不能以已撤回的甲作为有效来源进入签发；
  此前已实际签发的报告保留原签发事实与初查依据，由交接服务生成负责人核对任务。
未接入交接链的历史/通用报告保持原有按威胁类别匹配已审阅巡护的校验逻辑。
跨模块约束：评估对象→patrol_record(巡护路线关联)或→species_register。
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from app.services.base import BaseModuleService, action_context
from app.store import store


class ThreatAssessmentService(BaseModuleService):
    MODULE = "threat_assessment"
    ENTITY = "评估报告"
    LIST_FIELDS = ["评估对象", "威胁类别", "威胁程度", "影响范围", "缓解建议", "评估人", "评估日期", "备注说明"]
    REQUIRED_FIELDS = ["评估对象", "威胁类别", "威胁程度"]
    STATUS_ORDER = ["待评估", "评估中", "已签发", "需更新"]
    ACTION_RULES = {"开始评估": "评估中", "签发报告": "已签发", "申请更新": "需更新", "继续评估": "评估中"}
    NEGATIVE_ACTIONS = ["申请更新"]

    ACTION_HOLD = {
        "action": "签发报告",
        "source": "patrol_record",
        "match_field": "威胁类型",
        "source_status": "待填写",
        "message": "该威胁类别的巡护日志尚未提交完成，请先获取巡护数据后再签发评估报告",
    }

    # ── 交接链解析 ──────────────────────────────────────────────
    @staticmethod
    def _context_data() -> dict[str, Any]:
        ctx = action_context.get() or {}
        return ctx.get("data") or {}

    @staticmethod
    def _set_code(code: str) -> None:
        ctx = action_context.get() or {}
        meta = ctx.get("meta")
        if isinstance(meta, dict):
            meta["code"] = code

    @classmethod
    def _linked_patrol_id(cls, entry: dict[str, Any], data: dict[str, Any]) -> int | None:
        for key in ("来源巡护id", "source_patrol_id", "源巡护id", "patrol_id"):
            value = data.get(key) if key in data else entry.get(key)
            if value not in (None, ""):
                try:
                    return int(value)
                except (TypeError, ValueError):
                    continue
        source = entry.get("来源巡护")
        if isinstance(source, dict) and source.get("patrol_id") is not None:
            try:
                return int(source["patrol_id"])
            except (TypeError, ValueError):
                return None
        return None

    @staticmethod
    def _actor(entry: dict[str, Any], data: dict[str, Any]) -> str:
        return str(
            data.get("actor") or data.get("操作人") or data.get("评估人")
            or entry.get("评估人") or ""
        ).strip()

    def _run_action(self, entry_id: int, action: str):
        entry = self.get_entry(entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在"
        data = self._context_data()
        actor = self._actor(entry, data)

        if action == "登记初查":
            return self._register_initial(entry, data, actor)

        target = self.ACTION_RULES.get(action)
        if target is None:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"

        target_obj = str(entry.get("评估对象", ""))
        threat_type = str(entry.get("威胁类别", ""))
        severity = str(entry.get("威胁程度", ""))
        pid = self._linked_patrol_id(entry, data)

        if action == "开始评估":
            return self._start_assessment(entry, pid, data, actor, severity)

        if action == "继续评估":
            note = str(data.get("note") or data.get("进展说明") or "").strip()
            record = {
                "时间": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "操作人": actor,
                "进展": note or "回到威胁评估继续处置（来源与初查保持原绑定）",
            }
            history = entry.get("处置记录")
            if not isinstance(history, list):
                history = []
            history.append(record)
            entry["处置记录"] = history
            entry["status"] = "评估中"
            entry["pending"] = True
            entry["abnormal"] = bool(entry.get("abnormal"))
            return entry, f"{self.ENTITY}已继续评估（来源#{pid or '未绑定'}与既有初查保持不变）"

        if action == "签发报告":
            return self._issue_report(entry, pid, data, actor, threat_type, severity)

        if action == "申请更新":
            entry["status"] = target
            entry["pending"] = target not in ("已签发", self.STATUS_ORDER[-1])
            entry["abnormal"] = True
            return entry, f"{self.ENTITY}已申请更新"

        # 兜底：通用状态推进
        entry["status"] = target
        entry["pending"] = target not in ("已签发", self.STATUS_ORDER[-1])
        entry["abnormal"] = action in self.NEGATIVE_ACTIONS
        return entry, f"{self.ENTITY}已{action}"

    # ── 开始评估：源巡护审阅 + 交接签收依据 ─────────────────────
    def _start_assessment(self, entry, pid, data, actor, severity):
        if not entry.get("评估日期"):
            return None, "请先填写评估日期"
        if severity == "未知":
            entry["备注说明"] = str(entry.get("备注说明", "")) + "（需巡护数据支撑以确定威胁程度）"

        # 延迟导入避免模块导入环
        from app.services.handover import handover_service

        if pid is not None:
            patrol = store.find("patrol_record", pid)
            if patrol is None:
                self._set_code("SOURCE_PATROL_NOT_FOUND")
                return None, f"绑定的来源巡护事件#{pid}不存在，不能进入威胁评估开始环节"
            if patrol.get("status") != "已审阅":
                self._set_code("SOURCE_NOT_REVIEWED")
                return None, (
                    f"来源巡护「{patrol.get('巡护路线', pid)}」当前状态为「{patrol.get('status', '未知')}」，"
                    f"尚未通过源巡护审阅；没有源巡护审阅的事项不能进入威胁评估开始环节"
                )
            withdrawal = handover_service.get_latest_withdrawal(pid)
            if withdrawal is not None:
                self._set_code("SOURCE_WITHDRAWN")
                return None, (
                    f"来源巡护事件#{pid}已被巡护负责人撤回（{withdrawal['withdrawal_no']}："
                    f"{withdrawal['reason']}），不能据此开始评估；替代事件#{withdrawal['replacement_patrol_id']}为独立来源"
                )
            signoff = handover_service.get_signoff_for_patrol(pid)
            if signoff is None:
                self._set_code("NO_HANDOVER_BASIS")
                return None, (
                    f"来源巡护事件#{pid}虽已审阅，但尚无评估组签收记录；"
                    f"请先在交接签收台完成整组/单事件签收，评估队须凭真实交接依据领取业务"
                )
            # 把“谁签到甲、哪一笔巡护依据”固化到评估报告上
            entry["来源巡护id"] = pid
            entry["签收单号"] = signoff["signoff_no"]
            entry["签收请求号"] = (signoff.get("request_id") and f"Q-{int(signoff['request_id']):04d}") or entry.get("签收请求号", "")
            entry["承接组"] = signoff.get("group_name", "")
            entry["签收人"] = signoff.get("signer", "")
            entry["交接依据路线"] = (signoff.get("basis") or {}).get("巡护路线", patrol.get("巡护路线", ""))
            start_fact = {
                "开始时间": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "操作人": actor or entry.get("评估人", ""),
                "承接组": signoff.get("group_name", ""),
                "签收单号": signoff["signoff_no"],
                "来源巡护id": pid,
                "巡护依据": entry["交接依据路线"],
            }
            entry["开始事实"] = start_fact
            history = entry.get("处置记录")
            if not isinstance(history, list):
                history = []
            history.append({"时间": start_fact["开始时间"], "操作人": start_fact["操作人"],
                            "进展": f"开始评估：凭{signoff['signoff_no']}由{signoff.get('group_name','')}签收的巡护#{pid}领取"})
            entry["处置记录"] = history
            message = (
                f"评估报告已开始评估；承接组「{signoff.get('group_name','')}」凭签收单{signoff['signoff_no']}"
                f"领取，交接依据为巡护事件#{pid}（{entry['交接依据路线']}）"
            )
        else:
            # 未接入交接链的通用报告：保留历史行为
            message = f"{self.ENTITY}已开始评估"

        entry["status"] = "评估中"
        entry["pending"] = True
        entry["abnormal"] = severity == "高"
        return entry, message

    # ── 登记初查（通用动作入口：把初查事实固化到评估记录上；
    #    台账式初查请走 /api/handover/initial-checks，那里会同时写 ho 台账）──
    def _register_initial(self, entry, data, actor):
        aid = int(entry["id"])
        pid = self._linked_patrol_id(entry, data)
        investigator = str(data.get("investigator") or data.get("初查人") or actor or entry.get("评估人") or "").strip()
        location = str(data.get("location") or data.get("初查地点") or "").strip()
        finding = str(data.get("finding") or data.get("初查情况") or data.get("初查结论") or "").strip()
        checked_at = str(data.get("checked_at") or data.get("初查时间") or "").strip() or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if pid is None:
            self._set_code("SOURCE_PATROL_REQUIRED")
            return None, "初查必须绑定来源巡护事件（请在 data 中提供 patrol_id/来源巡护id，或先在评估上登记来源巡护id）"
        patrol = store.find("patrol_record", pid)
        if patrol is None:
            self._set_code("PATROL_NOT_FOUND")
            return None, f"初查来源巡护事件#{pid}不存在"
        location = location or str(patrol.get("巡护路线", ""))
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        check = {
            "check_no": f"JC-{aid:04d}-{datetime.now().strftime('%H%M%S')}",
            "assessment_id": aid,
            "patrol_id": pid,
            "初查人": investigator,
            "初查地点": location,
            "初查情况": finding,
            "初查时间": checked_at,
            "登记时间": ts,
            "channel": "评估工作台动作",
        }
        entry["来源巡护id"] = pid
        entry["初查"] = check
        entry["初查人"] = investigator
        entry["初查地点"] = location
        entry["初查时间"] = checked_at
        history = entry.get("处置记录")
        if not isinstance(history, list):
            history = []
        history.append({"时间": ts, "操作人": investigator,
                        "进展": f"现场登记初查（来源巡护#{pid}，地点：{location}）"})
        entry["处置记录"] = history
        return entry, f"初查已登记并绑定评估报告#{aid}与来源巡护事件#{pid}（{check['check_no']}）"

    # ── 签发报告：来源有效性闸 ──────────────────────────────────
    def _issue_report(self, entry, pid, data, actor, threat_type, severity):
        if not str(entry.get("缓解建议", "")).strip():
            self._set_code("MISSING_MITIGATION")
            return None, "请先填写缓解建议"

        from app.services.handover import handover_service

        if pid is not None:
            patrol = store.find("patrol_record", pid)
            if patrol is None:
                self._set_code("SOURCE_PATROL_NOT_FOUND")
                return None, f"绑定的来源巡护事件#{pid}不存在，不能签发"
            if patrol.get("status") != "已审阅":
                self._set_code("SOURCE_NOT_REVIEWED")
                return None, (
                    f"来源巡护「{patrol.get('巡护路线', pid)}」状态为「{patrol.get('status', '未知')}」，"
                    f"未经源巡护审阅，不能签发评估报告"
                )
            withdrawal = handover_service.get_latest_withdrawal(pid)
            if withdrawal is not None:
                self._set_code("SOURCE_WITHDRAWN")
                replacement = withdrawal.get("replacement_basis") or {}
                return None, (
                    f"签发被阻止：本报告绑定的甲事件（巡护#{pid}「{patrol.get('巡护路线','')}」）"
                    f"已在巡护端撤回（撤回单号{withdrawal['withdrawal_no']}，负责人{withdrawal.get('leader','')}，"
                    f"理由：{withdrawal['reason']}）。撤回已生效，不以替换现场通知是否送达评估工作台为前提；"
                    f"替代事件#{withdrawal['replacement_patrol_id']}"
                    f"（{replacement.get('巡护路线','')}）是同类但另一区段的独立事件，"
                    f"不能作为本报告（甲）的有效来源或既有证据。请改用替代事件单独签收后另行评估。"
                )
            signoff = handover_service.get_signoff_for_patrol(pid)
            if signoff is None:
                self._set_code("NO_HANDOVER_BASIS")
                return None, f"来源巡护事件#{pid}没有评估组签收依据，不能签发"
            # 来源有效：固化本次签发事实（历史签发保留在 签发记录 中）
            issue_fact = {
                "签发时间": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "签发人": actor or entry.get("评估人", ""),
                "来源巡护id": pid,
                "签收单号": signoff["signoff_no"],
                "承接组": signoff.get("group_name", ""),
                "初查编号": (entry.get("初查") or {}).get("check_no", "") if isinstance(entry.get("初查"), dict) else "",
                "签发依据": self._issue_basis_text(pid, patrol, signoff),
            }
            history = entry.get("签发记录")
            if not isinstance(history, list):
                history = []
            history.append(issue_fact)
            entry["签发记录"] = history
            entry["签发事实"] = issue_fact
            entry["status"] = "已签发"
            entry["pending"] = False
            entry["abnormal"] = severity == "高"
            return entry, f"{self.ENTITY}已签发（来源巡护#{pid}，签收单{signoff['signoff_no']}）"

        # 未接入交接链：沿用原有按威胁类别的已审阅巡护支撑校验
        patrol_rows = store.rows("patrol_record")
        supporting_patrols = [p for p in patrol_rows
                              if threat_type in str(p.get("威胁类型", ""))
                              and p.get("status") == "已审阅"]
        if not supporting_patrols:
            self._set_code("NO_SUPPORTING_PATROL")
            return None, f"威胁类别「{threat_type}」暂无已审阅的巡护记录支撑，请先完成巡护数据审阅"
        if severity == "高" and len(supporting_patrols) < 2:
            self._set_code("INSUFFICIENT_SUPPORT")
            return None, "高威胁评估需要至少2条已审阅巡护记录，当前不满足"

        issue_fact = {
            "签发时间": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "签发人": actor or entry.get("评估人", ""),
            "威胁类别": threat_type,
            "支撑巡护ids": [p.get("id") for p in supporting_patrols],
        }
        history = entry.get("签发记录")
        if not isinstance(history, list):
            history = []
        history.append(issue_fact)
        entry["签发记录"] = history
        entry["签发事实"] = issue_fact
        entry["status"] = "已签发"
        entry["pending"] = False
        entry["abnormal"] = severity == "高"
        return entry, f"{self.ENTITY}已签发"

    @staticmethod
    def _issue_basis_text(pid, patrol, signoff) -> str:
        basis = signoff.get("basis") if isinstance(signoff.get("basis"), dict) else {}
        route = basis.get("巡护路线") or patrol.get("巡护路线", "")
        return f"巡护#{pid} {route}；签收单{signoff['signoff_no']}由{signoff.get('group_name','')}签收"

    def _create_entry(self, values: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
        missing = [f for f in self.REQUIRED_FIELDS if not str(values.get(f, "")).strip()]
        if missing:
            return None, missing
        rows = store.rows(self.MODULE)
        entry = {"id": max((int(row.get("id", 0)) for row in rows), default=0) + 1}
        entry.update({field: values.get(field) for field in self.LIST_FIELDS})
        # 保留交接链扩展字段（来源巡护id、签收单号等）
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
