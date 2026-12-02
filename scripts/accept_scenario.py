#!/usr/bin/env python3
"""交接签收场景端到端验收脚本（仅用 Python 标准库）。

完整演绎题目场景：
  多起事件批次 → 评估来源整组签收/交接清单 → 甲乙两组对甲事件的签收请求冲突
  （请求排队、工作台先到先得受理）→ 甲资格唯一归甲组 → 评估员现场初查 →
  巡护端撤回甲并指定同类另一区段替代事件（通知未送达）→ 未签发的甲报告签发被拒 →
  此前已签发报告保留原签发/初查并生成负责人核对任务 → 通知返网送达、任务核对 →
  替代事件原批单独签收、当前合规评估人另起评估与初查 → 两条轨道来源/初查不串。

用法：
  python3 /workspace/scripts/accept_scenario.py            # 自动拉起临时后端(8011)
  BASE_URL=http://127.0.0.1:8000 python3 accept_scenario.py  # 或对已运行服务执行
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

WORKSPACE = Path("/workspace")
BACKEND = WORKSPACE / "backend"
VENV_PY = BACKEND / ".venv" / "bin" / "python"
PORT = int(os.environ.get("SCENARIO_PORT", "8011"))
BASE = os.environ.get("BASE_URL", f"http://127.0.0.1:{PORT}").rstrip("/")
START_OWN_SERVER = "BASE_URL" not in os.environ

RUN = datetime.now().strftime("%m%d%H%M%S")
LEADER = "巡护负责人·老段"
GROUP_A = "甲组"
GROUP_B = "乙组"
ASSESSOR_A = "甲评估员·周合规"
REVIEWER_B = "乙复核员·阿果"

failures: list[str] = []
checks = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global checks
    checks += 1
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f"  —— {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(f"{name} :: {detail}")


def req(method: str, path: str, body=None):
    # 路径/查询里可能含中文（如 status=待受理），统一做百分号编码
    if "?" in path:
        path_part, query = path.split("?", 1)
        path = urllib.parse.quote(path_part, safe="/") + "?" + urllib.parse.quote(query, safe="=&%")
    else:
        path = urllib.parse.quote(path, safe="/")
    url = BASE + path
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"detail": raw}
        return exc.code, parsed


def wait_health(timeout: int = 40) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status, body = req("GET", "/api/health")
            if status == 200 and body.get("ok"):
                return True
        except Exception:
            pass
        time.sleep(0.7)
    return False


def start_server():
    db = f"/tmp/ho-accept-{RUN}.sqlite3"
    log_path = Path(f"/tmp/ho-accept-server-{RUN}.log")
    env = dict(os.environ, WORKBENCH_DB=db)
    log = open(log_path, "wb")
    proc = subprocess.Popen(
        [str(VENV_PY), "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(PORT)],
        cwd=str(BACKEND), env=env, stdout=log, stderr=subprocess.STDOUT,
    )
    if not wait_health():
        print("后端启动失败，日志：", log_path)
        print(log_path.read_text(errors="replace")[-3000:])
        proc.terminate()
        sys.exit(2)
    print(f"# 临时后端已启动 {BASE}（DB={db}，日志={log_path}）\n")
    return proc, log


def create_patrol(route, person, found, threat, note, date="2026-12-01"):
    values = {
        "巡护路线": route, "巡护人员": person, "发现情况": found,
        "威胁类型": threat, "处置措施": "现场处置+拍照取证+上报工作台",
        "巡护日期": date, "环境条件": "晴", "备注说明": note,
    }
    _, res = req("POST", "/api/patrol_record", {"values": values})
    if not res.get("ok"):
        raise RuntimeError(f"登记巡护失败: {res}")
    pid = res["entry"]["id"]
    _, s1 = req("POST", f"/api/patrol_record/{pid}/actions", {"action": "提交日志"})
    check(f"巡护#{pid} 提交日志", s1.get("ok"), s1.get("message", ""))
    _, s2 = req("POST", f"/api/patrol_record/{pid}/actions", {"action": "审阅通过"})
    check(f"巡护#{pid} 源巡护审阅通过", s2.get("ok") and s2["entry"]["status"] == "已审阅",
          s2.get("message", ""))
    return pid


def create_assessment(obj, threat, severity, scope, mitigation, assessor, date, pid, note=""):
    values = {
        "评估对象": obj, "威胁类别": threat, "威胁程度": severity, "影响范围": scope,
        "缓解建议": mitigation, "评估人": assessor, "评估日期": date,
        "备注说明": f"演练{RUN} {note}", "来源巡护id": pid,
    }
    _, res = req("POST", "/api/threat_assessment", {"values": values})
    if not res.get("ok"):
        raise RuntimeError(f"登记评估失败: {res}")
    return res["entry"]["id"]


def action(module, aid, name, data=None):
    body = {"action": name}
    if data is not None:
        body["data"] = data
    _, res = req("POST", f"/api/{module}/{aid}/actions", body)
    return res


def main() -> int:
    proc = None
    log = None
    if START_OWN_SERVER:
        proc, log = start_server()
    try:
        run_scenario()
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            if log is not None:
                log.close()

    print("\n" + "=" * 72)
    print(f"验收检查 {checks} 项，失败 {len(failures)} 项")
    if failures:
        print("失败项：")
        for f in failures:
            print(" -", f)
        return 1
    print("全部场景断言通过 ✅")
    return 0


def run_scenario() -> None:
    tag = RUN
    print(f"=== 交接签收场景演练（批次标记 {tag}）===\n")

    # ── 1. 巡护端准备本批多起已审阅事件（甲 / 甲组其他 / 乙组两起 / 替代）──
    a_route = f"卧龙保护区巡护线·甲区段(五一棚)"
    x_route = f"卧龙保护区巡护线·另一区段(核桃坪)"
    a2_route = "可可西里巡护一号线·甲区段(卓乃湖西)"
    b1_route = "扎龙湿地边界·乙区段(扎龙湖)"
    b2_route = "三江源索加乡·乙区段(索加)"

    A = create_patrol(a_route, "张文龙/索南", f"甲事件所在地发现盗猎陷阱2处（{tag}）",
                       "非法盗猎", f"演练{tag} 事件甲：五一棚现场")
    X = create_patrol(x_route, "李雪茹/刘洋", f"另一区段发现同类盗猎套索（{tag}）",
                       "非法盗猎", f"演练{tag} 替代事件：核桃坪，同类但另一区段")
    A2 = create_patrol(a2_route, "张凤龙/索南", "甲区段拆除非法铁丝网3处",
                       "人为设施", f"演练{tag} 甲组本批其他事件A2")
    B1 = create_patrol(b1_route, "王国栋/赵强", "乙区段湿地农药污染迹象",
                       "环境污染", f"演练{tag} 乙组本批事件B1")
    B2 = create_patrol(b2_route, "李雪茹/扎西", "乙区段雪豹捕食家畜核实",
                       "人兽冲突", f"演练{tag} 乙组本批事件B2")

    # ── 2. 建立原批并取得真实交接依据清单 ──
    _, batch_res = req("POST", "/api/handover/batches", {
        "patrol_ids": [A, A2, B1, B2],
        "title": f"巡护评估交接原批({tag})", "created_by": LEADER,
    })
    check("建立多起事件交接批次", batch_res.get("ok"), batch_res.get("message", ""))
    HB = batch_res["batch"]["batch_no"]
    checklist = batch_res["checklist"]
    check("评估交接清单含4起事件且每条带真实依据",
          checklist["total"] == 4 and all(ln["巡护路线"] and ln["源巡护状态"] == "已审阅"
                                          for ln in checklist["lines"]),
          json.dumps(checklist, ensure_ascii=False)[:400])

    # ── 3. 两份评估报告：R0=此前已实际签发；R1=甲当前在办报告 ──
    R0 = create_assessment(
        f"甲事件A盗猎威胁既往评估R0({tag})", "非法盗猎", "中", a_route,
        "增设红外监控+联合执法+社区共管", ASSESSOR_A, "2026-12-01", A, "R0此前已签发")
    R1 = create_assessment(
        f"甲事件A盗猎威胁当前评估R1({tag})", "非法盗猎", "中", a_route,
        "夜间巡逻+红外相机取证+联合执法", ASSESSOR_A, "2026-12-02", A, "R1撤回时在办")

    # ── 4. 评估来源整组签收：甲组对 [A,A2] 整组入队（请求待响应）──
    _, gs_a = req("POST", f"/api/handover/batches/{HB}/group-sign", {
        "group": GROUP_A, "signer": "甲工作台·组长", "event_ids": [A, A2], "queue": True,
    })
    check("甲组整组签收请求入队", gs_a.get("ok") and gs_a["queued_count"] == 2, gs_a.get("message", ""))
    q_a_for_a = next(r["request"]["request_no"] for r in gs_a["results"] if r["patrol_id"] == A)
    q_a_for_a2 = next(r["request"]["request_no"] for r in gs_a["results"] if r["patrol_id"] == A2)

    # 乙组对本批各自处理的 B1/B2 当场整组签收（保留给乙组继续）
    _, gs_b = req("POST", f"/api/handover/batches/{HB}/group-sign", {
        "group": GROUP_B, "signer": REVIEWER_B, "event_ids": [B1, B2], "queue": False,
    })
    check("乙组整组签收其本批事件B1/B2",
          gs_b.get("ok") and gs_b["accepted_count"] == 2 and gs_b["conflict_count"] == 0,
          gs_b.get("message", ""))
    so_b1 = next(r["signoff"]["signoff_no"] for r in gs_b["results"] if r["patrol_id"] == B1)
    so_b2 = next(r["signoff"]["signoff_no"] for r in gs_b["results"] if r["patrol_id"] == B2)

    # ── 5. 乙组完成甲所在地现场复核后，就同一事件 A 发出签收请求（尚未响应）──
    _, claim_b = req("POST", "/api/handover/claims", {
        "patrol_id": A, "group": GROUP_B, "requester": REVIEWER_B, "batch_id": HB,
        "client_ref": f"乙工作台-{tag}",
    })
    check("乙组对甲事件A的签收请求已发出待受理", claim_b.get("ok")
          and claim_b["request"]["status"] == "待受理", claim_b.get("message", ""))
    q_b_for_a = claim_b["request"]["request_no"]

    _, pending = req("GET", "/api/handover/claims?status=待受理")
    pending_a = [q for q in pending["items"] if q["patrol_id"] == A]
    check("冲突时刻甲事件A有两笔待响应请求（甲先、乙后）",
          len(pending_a) == 2 and pending_a[0]["group_name"] == GROUP_A
          and pending_a[1]["group_name"] == GROUP_B
          and pending_a[0]["seq"] < pending_a[1]["seq"],
          json.dumps(pending_a, ensure_ascii=False)[:400])

    # ── 6. 评估工作台受理队列：先到先得，甲取得 A 唯一资格，乙冲突驳回 ──
    _, proc = req("POST", "/api/handover/claims/process", {})
    check("工作台受理：2中签(A甲/A2甲)+1冲突(乙A)",
          proc.get("processed") == 3 and len(proc["accepted"]) == 2
          and len(proc["conflicts"]) == 1, proc.get("message", ""))
    conflict = proc["conflicts"][0]
    check("乙组A请求判冲突且胜出方为甲组",
          conflict["outcome"] == "conflict" and conflict["code"] == "EVENT_ALREADY_CLAIMED"
          and conflict["signoff"]["group_name"] == GROUP_A
          and conflict["signoff"]["patrol_id"] == A,
          json.dumps(conflict, ensure_ascii=False)[:500])
    so_a = conflict["signoff"]["signoff_no"]  # 冲突回执里带的是胜出（甲）签收单
    check("甲事件A唯一中标签收单归属甲组且依据为巡护A",
          conflict["signoff"]["signoff_no"] == so_a
          and conflict["signoff"]["basis"]["patrol_id"] == A
          and conflict["signoff"]["basis"]["巡护路线"] == a_route,
          "")

    # 乙组再次直接签收 A 仍被拒（幂等冲突保护）
    _, again = req("POST", "/api/handover/sign",
                   {"patrol_id": A, "group": GROUP_B, "signer": REVIEWER_B})
    check("乙组重复签收A被原子拒绝", (not again.get("ok")) and again.get("code") == "EVENT_ALREADY_CLAIMED"
          and again["signoff"]["group_name"] == GROUP_A, again.get("message", ""))

    # ── 7. R0：登记初查 → 开始评估（可查谁签到甲/哪笔依据）→ 此前已实际签发 ──
    _, ic0 = req("POST", "/api/handover/initial-checks", {
        "assessment_id": R0, "patrol_id": A, "investigator": ASSESSOR_A,
        "location": a_route, "finding": f"R0现场初查({tag})：陷阱点位与巡护A一致，证据链完整",
        "checked_at": "2026-12-01 16:20",
    })
    check("R0初查登记并绑定A", ic0.get("ok") and ic0["initial_check"]["patrol_id"] == A, ic0.get("message", ""))

    r0_start = action("threat_assessment", R0, "开始评估", {"actor": ASSESSOR_A})
    check("R0凭甲签收依据开始评估", r0_start.get("ok") and r0_start["entry"]["status"] == "评估中"
          and r0_start["entry"].get("承接组") == GROUP_A
          and r0_start["entry"].get("签收单号") == so_a
          and r0_start["entry"].get("来源巡护id") == A, r0_start.get("message", ""))

    r0_issue = action("threat_assessment", R0, "签发报告", {"actor": ASSESSOR_A})
    check("R0在此前已实际签发", r0_issue.get("ok") and r0_issue["entry"]["status"] == "已签发"
          and r0_issue["entry"].get("签发事实", {}).get("来源巡护id") == A, r0_issue.get("message", ""))
    r0_issue_time = r0_issue["entry"]["签发事实"]["签发时间"]
    r0_ic_no = r0_issue["entry"]["签发事实"].get("初查编号")
    check("R0签发事实保留初查编号", bool(r0_ic_no), str(r0_issue["entry"].get("签发事实")))

    # ── 8. R1：评估员现场登记初查（撤回通知到达前）→ 重新进入威胁评估开始处置 ──
    _, ic1 = req("POST", "/api/handover/initial-checks", {
        "assessment_id": R1, "patrol_id": A, "investigator": ASSESSOR_A,
        "location": a_route, "finding": f"R1现场初查({tag})：甲点位复核中，登记初查尚未收到替换现场通知",
        "checked_at": "2026-12-02 09:30",
    })
    check("R1初查登记并绑定A（与R0初查是两条记录）",
          ic1.get("ok") and ic1["initial_check"]["check_no"] != r0_ic_no
          and ic1["initial_check"]["patrol_id"] == A, ic1.get("message", ""))

    r1_start = action("threat_assessment", R1, "开始评估", {"actor": ASSESSOR_A})
    check("R1重新进入威胁评估并开始处置，可查签收人与巡护依据",
          r1_start.get("ok") and r1_start["entry"]["status"] == "评估中"
          and r1_start["entry"].get("签收人") == "甲工作台·组长"
          and r1_start["entry"].get("交接依据路线") == a_route, r1_start.get("message", ""))

    # 无源巡护审阅的事项不能开始：构造一条真正未审阅（待填写）的巡护 + 评估
    _, bad_p = req("POST", "/api/patrol_record", {"values": {
        "巡护路线": f"未审阅巡护线({tag}待审点)", "巡护人员": "临时队员",
        "发现情况": "待审阅事件", "威胁类型": "非法穿越", "处置措施": "已处置",
        "巡护日期": "2026-12-02", "环境条件": "晴", "备注说明": f"演练{tag} 未审阅"}})
    P_UNREVIEWED = bad_p["entry"]["id"]
    RB = create_assessment(f"无审阅来源评估({tag})", "非法穿越", "中", "未审阅巡护线",
                           "建议", ASSESSOR_A, "2026-12-02", P_UNREVIEWED, "应被拦截")
    bad_start = action("threat_assessment", RB, "开始评估", {"actor": ASSESSOR_A})
    check("没有源巡护审阅的事项不能进入开始环节",
          (not bad_start.get("ok")) and bad_start.get("code") == "SOURCE_NOT_REVIEWED"
          and "审阅" in bad_start.get("message", ""), bad_start.get("message", ""))

    # 未签收但已审阅的来源也不能开始（交接依据闸）
    P_NOSIGN = A2  # A2 已被甲组签收；改用 X 此时尚未签收？X 马上用于替代；先造一条
    _, ns_p = req("POST", "/api/patrol_record", {"values": {
        "巡护路线": f"已审阅未签收线({tag}区段)", "巡护人员": "陈小东",
        "发现情况": "已审阅但无签收", "威胁类型": "栖息地碎片化", "处置措施": "记录",
        "巡护日期": "2026-12-02", "环境条件": "多云", "备注说明": f"演练{tag} 无签收"}})
    P_NOSIGN_ID = ns_p["entry"]["id"]
    req("POST", f"/api/patrol_record/{P_NOSIGN_ID}/actions", {"action": "提交日志"})
    req("POST", f"/api/patrol_record/{P_NOSIGN_ID}/actions", {"action": "审阅通过"})
    RN = create_assessment(f"无签收依据评估({tag})", "栖息地碎片化", "中",
                           f"已审阅未签收线({tag}区段)", "预留通道", ASSESSOR_A,
                           "2026-12-02", P_NOSIGN_ID, "应被交接依据闸拦截")
    ns_start = action("threat_assessment", RN, "开始评估", {"actor": ASSESSOR_A})
    check("已审阅但无签收依据不能开始评估",
          (not ns_start.get("ok")) and ns_start.get("code") == "NO_HANDOVER_BASIS",
          ns_start.get("message", ""))

    # ── 9. 巡护负责人撤回甲 + 指定真实替代事件 X（撤回端先办成，通知待送达）──
    _, wd = req("POST", "/api/handover/withdrawals", {
        "patrol_id": A,
        "reason": f"现场复核确认甲点位({tag})原盗猎痕迹为历史遗留且点位登记偏差，原事件不再作为评估依据",
        "replacement_patrol_id": X, "leader": LEADER, "batch_id": HB,
    })
    check("巡护端撤回甲并登记理由与实际替代事件", wd.get("ok"), wd.get("message", ""))
    WD = wd["withdrawal"]["withdrawal_no"]
    NT = wd["notice"]["notice_no"]
    check("替代校验：同类威胁且不同区段",
          wd["match_check"]["same_threat_type"] is True
          and wd["match_check"]["different_sector"] is True
          and wd["match_check"]["source_sector"] != wd["match_check"]["replacement_sector"],
          json.dumps(wd["match_check"], ensure_ascii=False))
    check("替换现场通知生成且仍为待送达（返网前未到工作台）",
          wd["notice"]["status"] == "待送达" and wd["notice"]["group_name"] == GROUP_A,
          str(wd.get("notice")))
    impact_r0 = next(i for i in wd["impacts"] if i["assessment_id"] == R0)
    impact_r1 = next(i for i in wd["impacts"] if i["assessment_id"] == R1)
    check("撤回影响面：已签发R0生成负责人核对任务",
          impact_r0["action"] == "recheck_task_created" and impact_r0["recheck_task"]["status"] == "待核对",
          json.dumps(wd["impacts"], ensure_ascii=False)[:500])
    RC = impact_r0["recheck_task"]["task_no"]
    check("撤回影响面：在办R1仅登记撤回记录",
          impact_r1["action"] == "withdrawal_recorded", json.dumps(impact_r1, ensure_ascii=False))

    # 非法撤回校验
    _, wd_bad1 = req("POST", "/api/handover/withdrawals",
                     {"patrol_id": B1, "reason": "", "replacement_patrol_id": X, "leader": LEADER})
    check("撤回必须填写理由", (not wd_bad1.get("ok")), wd_bad1.get("message", ""))
    _, wd_bad2 = req("POST", "/api/handover/withdrawals",
                     {"patrol_id": B1, "reason": "x", "replacement_patrol_id": 999999, "leader": LEADER})
    check("替代事件必须是真实巡护记录", (not wd_bad2.get("ok")) and wd_bad2.get("code") == "REPLACEMENT_NOT_FOUND",
          wd_bad2.get("message", ""))
    _, wd_bad3 = req("POST", "/api/handover/withdrawals",
                     {"patrol_id": P_NOSIGN_ID, "reason": "x", "replacement_patrol_id": X, "leader": LEADER})
    check("未签收事件不能走签收后撤回", (not wd_bad3.get("ok")) and wd_bad3.get("code") == "NOT_SIGNED",
          wd_bad3.get("message", ""))

    # ── 10. 关键时序：通知未送达，R1 提交甲的签发报告 → 必须被拦 ──
    _, inbox = req("GET", "/api/handover/notices?status=待送达")
    check("评估工作台收件箱仍有未送达替换通知",
          any(n["notice_no"] == NT for n in inbox["items"]), "")
    r1_issue = action("threat_assessment", R1, "签发报告", {"actor": ASSESSOR_A})
    check("尚未真正签发的R1不能以已撤回的甲作为有效来源进入签发",
          (not r1_issue.get("ok")) and r1_issue.get("code") == "SOURCE_WITHDRAWN"
          and "撤回" in r1_issue.get("message", "") and "替代事件" in r1_issue.get("message", ""),
          r1_issue.get("message", ""))
    _, r1_after = req("GET", f"/api/threat_assessment/{R1}")
    check("R1仍为评估中且没有产生签发事实",
          r1_after["status"] == "评估中" and not r1_after.get("签发事实")
          and not r1_after.get("签发记录"), r1_after.get("status", ""))
    check("R1仍能找回原签收事实与撤回理由",
          r1_after.get("签收单号") == so_a and r1_after.get("来源巡护id") == A
          and r1_after.get("撤回单号") == WD and r1_after.get("撤回理由"),
          "")
    check("R1初查仍绑定甲A且未被新事件替换",
          r1_after["初查"]["patrol_id"] == A and r1_after["初查"]["check_no"] == ic1["initial_check"]["check_no"],
          "")

    # ── 11. 此前已签发的 R0：原签发与初查保留 ──
    _, r0_after = req("GET", f"/api/threat_assessment/{R0}")
    check("R0保持已签发且原签发事实保留",
          r0_after["status"] == "已签发"
          and r0_after["签发事实"]["签发时间"] == r0_issue_time
          and r0_after["签发事实"]["来源巡护id"] == A
          and len(r0_after.get("签发记录", [])) == 1,
          json.dumps(r0_after.get("签发事实"), ensure_ascii=False))
    check("R0初查依据保留", r0_after["初查"]["patrol_id"] == A and r0_after["初查"]["check_no"] == r0_ic_no, "")
    check("R0被打上负责人核对标记", r0_after.get("复核状态") == "待负责人核对" and r0_after.get("复核任务号") == RC, "")

    # ── 12. 返网：替换现场通知送达评估工作台 ──
    _, dl = req("POST", f"/api/handover/notices/{NT}/deliver", {"delivered_by": "甲工作台·同步员"})
    check("替换现场通知返网送达", dl.get("ok") and dl["notice"]["status"] == "已送达" and dl["notice"]["delivered_at"],
          dl.get("message", ""))

    # 负责人按受影响甲事件重新核对 R0 任务
    _, rc_res = req("POST", f"/api/handover/recheck-tasks/{RC}/resolve", {
        "leader": LEADER,
        "conclusion": "已按受影响甲事件(A)与撤回理由重新核对：R0原签发基于签收事实SO与初查IC，依据真实，予以保留归档；后续风险改由替代事件X轨道评估",
    })
    check("负责人完成受影响甲事件重新核对", rc_res.get("ok") and rc_res["task"]["status"] == "已核对",
          rc_res.get("message", ""))
    _, r0_final = req("GET", f"/api/threat_assessment/{R0}")
    check("核对后R0仍为已签发、原签发/初查未被改写",
          r0_final["status"] == "已签发"
          and r0_final["签发事实"]["签发时间"] == r0_issue_time
          and r0_final["初查"]["check_no"] == r0_ic_no
          and r0_final.get("复核状态") == "负责人已重新核对", "")

    # ── 13. 原批补登替代事件 X，并单独签收（其他已接手事件无需重签）──
    _, add_ev = req("POST", f"/api/handover/batches/{HB}/events", {"patrol_ids": [X]})
    check("替代事件补登到原批清单", add_ev.get("ok") and X in add_ev["batch"]["patrol_ids"], add_ev.get("message", ""))
    _, sign_x = req("POST", "/api/handover/sign", {
        "patrol_id": X, "group": GROUP_A, "signer": ASSESSOR_A, "batch_id": HB,
    })
    check("替代事件在原批单独签收给当前合规评估人所在甲组",
          sign_x.get("ok") and sign_x["outcome"] == "accepted"
          and sign_x["signoff"]["patrol_id"] == X and sign_x["signoff"]["batch_no"] == HB,
          sign_x.get("message", ""))
    so_x = sign_x["signoff"]["signoff_no"]

    # 既有签收事实不受影响（无需重新签收）
    _, tr_a = req("GET", f"/api/handover/events/{A}/trace")
    check("甲A签收单仍是原SO（未因替代重签）", tr_a["signoff"]["signoff_no"] == so_a, "")
    _, tr_b1 = req("GET", f"/api/handover/events/{B1}/trace")
    check("乙组B1既有签收保持不变", tr_b1["signoff"]["signoff_no"] == so_b1
          and tr_b1["signoff"]["group_name"] == GROUP_B, "")
    _, tr_b2 = req("GET", f"/api/handover/events/{B2}/trace")
    check("乙组B2既有签收保持不变", tr_b2["signoff"]["signoff_no"] == so_b2, "")

    # ── 14. 替代事件 X：当前合规评估人另起评估 R2，独立初查并开始/签发 ──
    R2 = create_assessment(
        f"替代事件X核桃坪盗猎评估R2({tag})", "非法盗猎", "中", x_route,
        "核桃坪区段增设红外相机+夜间巡逻", ASSESSOR_A, "2026-12-02", X, "替代轨道独立评估")
    _, ic2 = req("POST", "/api/handover/initial-checks", {
        "assessment_id": R2, "patrol_id": X, "investigator": ASSESSOR_A,
        "location": x_route, "finding": f"R2替代现场初查({tag})：核桃坪区段同类盗猎套索，独立点位",
        "checked_at": "2026-12-02 11:05",
    })
    check("R2初查绑定替代事件X", ic2.get("ok") and ic2["initial_check"]["patrol_id"] == X
          and ic2["initial_check"]["check_no"] != ic1["initial_check"]["check_no"], ic2.get("message", ""))
    r2_start = action("threat_assessment", R2, "开始评估", {"actor": ASSESSOR_A})
    check("R2凭X的单独签收开始评估", r2_start.get("ok") and r2_start["entry"]["承接组"] == GROUP_A
          and r2_start["entry"]["签收单号"] == so_x and r2_start["entry"]["来源巡护id"] == X,
          r2_start.get("message", ""))
    r2_issue = action("threat_assessment", R2, "签发报告", {"actor": ASSESSOR_A})
    check("R2以有效替代来源X正常签发", r2_issue.get("ok") and r2_issue["entry"]["status"] == "已签发"
          and r2_issue["entry"]["签发事实"]["来源巡护id"] == X, r2_issue.get("message", ""))

    # ── 15. 回到威胁评估继续原评估 R1（记录继续处置，来源/初查仍为A）──
    r1_cont = action("threat_assessment", R1, "继续评估", {
        "actor": ASSESSOR_A,
        "note": "替换通知已返网送达并知悉撤回；原评估轨道保留甲A签收事实与R1初查，按撤回结论转入更新/复核，不引用替代X",
    })
    check("原评估R1可继续处置且来源仍为A",
          r1_cont.get("ok") and r1_cont["entry"]["status"] == "评估中"
          and r1_cont["entry"]["来源巡护id"] == A
          and r1_cont["entry"]["初查"]["patrol_id"] == A, r1_cont.get("message", ""))

    # ── 16. 来源证明：两条轨道严格隔离 ──
    _, prov_r1 = req("GET", f"/api/handover/assessments/{R1}/provenance")
    check("R1来源证明：源=A、签收=甲、初查=A",
          prov_r1["source_patrol_id"] == A
          and prov_r1["signoff_fact"]["signoff_no"] == so_a
          and all(c.get("patrol_id") == A for c in prov_r1["initial_checks"]),
          "")
    check("R1撤回档案含理由且仅以替代指针引用X（X不是R1来源）",
          len(prov_r1["withdrawals"]) == 1
          and prov_r1["withdrawals"][0]["withdrawal_no"] == WD
          and prov_r1["withdrawals"][0]["replacement_patrol_id"] == X
          and prov_r1["replacement_tracks"][0]["replacement_patrol_id"] == X
          and prov_r1["replacement_tracks"][0]["replacement_assessments"][0]["assessment_id"] == R2,
          "")
    r1_blob = json.dumps(prov_r1["assessment"], ensure_ascii=False)
    check("R1评估记录的来源/初查字段中没有把X当作证据",
          prov_r1["assessment"].get("来源巡护id") == A
          and prov_r1["assessment"]["初查"]["patrol_id"] == A
          and f'"来源巡护id": {X}' not in r1_blob, "")

    _, prov_r2 = req("GET", f"/api/handover/assessments/{R2}/provenance")
    check("R2来源证明：源=X、签收=SO-X、初查=X、无撤回",
          prov_r2["source_patrol_id"] == X
          and prov_r2["signoff_fact"]["signoff_no"] == so_x
          and all(c.get("patrol_id") == X for c in prov_r2["initial_checks"])
          and prov_r2["withdrawals"] == [] and prov_r2["replacement_tracks"] == [], "")
    check("两次初查没有串到一起（编号/来源/地点均不同）",
          prov_r1["assessment"]["初查"]["check_no"] != prov_r2["assessment"]["初查"]["check_no"]
          and prov_r1["assessment"]["初查"]["初查地点"] == a_route
          and prov_r2["assessment"]["初查"]["初查地点"] == x_route, "")

    # ── 17. 回看两组交接：甲为什么归现在的人员 + 各自可继续记录 ──
    _, trace_a = req("GET", f"/api/handover/events/{A}/trace")
    check("A时间线裁决说明甲归属原因（先到先得+乙冲突）",
          trace_a["resolution"]["归属组"] == GROUP_A
          and trace_a["resolution"]["中标签收单"] == so_a
          and any(c["request_no"] == q_b_for_a and c["group"] == GROUP_B
                  and c["status"] == "冲突未受理" for c in trace_a["resolution"]["冲突请求"])
          and all(c["group"] == GROUP_B and c["status"] == "冲突未受理"
                  for c in trace_a["resolution"]["冲突请求"]),
          json.dumps(trace_a.get("resolution"), ensure_ascii=False)[:600])
    check("A时间线包含请求/签收/撤回/通知/初查/评估",
          {e["type"] for e in trace_a["timeline"]} >= {"签收请求", "签收事实", "撤回", "替换通知", "初查登记", "评估报告"},
          str([e["type"] for e in trace_a["timeline"]]))

    _, ho_a = req("GET", f"/api/handover/groups/{GROUP_A}/handovers")
    won_a_ids = {s["patrol_id"] for s in ho_a["won_events"]}
    check("甲组可继续记录包含A、A2与替代X",
          {A, A2, X} <= won_a_ids and ho_a["summary"]["won_count"] >= 3,
          json.dumps([(s["patrol_id"], s["signoff_no"]) for s in ho_a["won_events"]], ensure_ascii=False))
    _, ho_b = req("GET", f"/api/handover/groups/{GROUP_B}/handovers")
    won_b_ids = {s["patrol_id"] for s in ho_b["won_events"]}
    check("乙组保留本批各自处理的B1/B2，且A冲突在档可查",
          {B1, B2} <= won_b_ids and A not in won_b_ids
          and any(c["patrol_id"] == A and c["status"] == "冲突未受理" for c in ho_b["conflicted_claims"]),
          json.dumps(ho_b["summary"], ensure_ascii=False))
    check("同类但不同地点的X与甲A是两条独立签收事实（没有按威胁类型合并）",
          any(s["patrol_id"] == X and s["signoff_no"] == so_x for s in ho_a["won_events"])
          and so_x != so_a and X != A, "")

    # ── 18. 清单与通用接口投影 ──
    _, cl = req("GET", f"/api/handover/batches/{HB}/checklist")
    line_a = next(ln for ln in cl["lines"] if ln["patrol_id"] == A)
    line_x = next(ln for ln in cl["lines"] if ln["patrol_id"] == X)
    line_b1 = next(ln for ln in cl["lines"] if ln["patrol_id"] == B1)
    check("交接清单A行：甲签收+已撤回+替代指针X",
          line_a["签收组"] == GROUP_A and line_a["签收单号"] == so_a
          and line_a["撤回单号"] == WD and line_a["替代巡护id"] == X, "")
    check("交接清单X行：单独签收给甲组", line_x["签收组"] == GROUP_A and line_x["签收单号"] == so_x, "")
    check("交接清单B1行：乙组签收", line_b1["签收组"] == GROUP_B and line_b1["签收单号"] == so_b1, "")

    _, pa = req("GET", f"/api/patrol_record/{A}")
    check("通用巡护详情投影：甲归甲组、撤回状态与替代id",
          pa["签收组"] == GROUP_A and pa["签收单号"] == so_a
          and pa["撤回状态"] == "已撤回" and pa["替代巡护id"] == X
          and pa["来源有效性"] == "已撤回", "")

    _, ov = req("GET", "/api/handover/overview")
    check("工作台总览计数自洽（签收≥5：A,A2,B1,B2,X）",
          ov["overview"]["signoffs"] >= 5 and ov["overview"]["withdrawals"] >= 1
          and ov["overview"]["recheck_tasks_done"] >= 1
          and ov["overview"]["notices_delivered"] >= 1,
          json.dumps(ov, ensure_ascii=False))

    _, audit = req("GET", "/api/handover/audit?limit=200")
    actions_seen = {e["action"] for e in audit["items"]}
    check("审计日志覆盖关键动作",
          {"建立交接批次", "评估来源整组签收", "签收受理中签", "签收冲突驳回",
           "登记撤回并指定替代事件", "替换现场通知送达（返网同步）",
           "登记现场初查", "完成受影响事件重新核对"} <= actions_seen,
          str(sorted(actions_seen)))

    print(f"\n场景数据标记 {tag}：A=巡护#{A} X=#{X} 批次={HB} "
          f"R0=评估#{R0} R1=#{R1} R2=#{R2} 撤回={WD} 通知={NT} 核对={RC}")


if __name__ == "__main__":
    sys.exit(main())
