"""交接签收工作流接口：批次整组签收、请求队列冲突裁决、撤回替代、通知送达、
初查登记、来源证明与负责人核对。

所有动作型接口统一返回 {ok, message, ...}（业务冲突用 ok=false + code，HTTP 200），
查询型接口返回领域台账数据；错误的资源引用返回 404/422。
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.services.handover import HandoverError, handover_service

router = APIRouter(prefix="/api/handover", tags=["巡护-评估交接签收"])


# ── 请求体模型 ────────────────────────────────────────────────
class BatchCreatePayload(BaseModel):
    patrol_ids: list[Any] = Field(default_factory=list)
    title: str = ""
    created_by: str = ""


class BatchEventsPayload(BaseModel):
    patrol_ids: list[Any] = Field(default_factory=list)


class GroupSignPayload(BaseModel):
    group: str
    signer: str = ""
    actor: str = ""
    event_ids: list[Any] | None = None
    queue: bool = False


class ClaimPayload(BaseModel):
    patrol_id: Any
    group: str
    signer: str = ""
    requester: str = ""
    actor: str = ""
    batch_id: Any = None
    client_ref: str = ""


class ProcessPayload(BaseModel):
    limit: int | None = None


class WithdrawPayload(BaseModel):
    patrol_id: Any
    reason: str
    replacement_patrol_id: Any
    leader: str = ""
    batch_id: Any = None


class DeliverPayload(BaseModel):
    delivered_by: str = "评估工作台"
    group: str = ""


class InitialCheckPayload(BaseModel):
    assessment_id: Any
    patrol_id: Any = None
    investigator: str = ""
    location: str = ""
    finding: str = ""
    checked_at: str = ""


class ResolveTaskPayload(BaseModel):
    leader: str = ""
    conclusion: str = ""


def _run(func, *args, **kwargs) -> dict[str, Any]:
    """统一把 HandoverError 转成 {ok:False,code,message} 业务回执（HTTP 200），
    与通用动作接口 ActionResult 的契约保持一致，便于场景脚本/工作台判断。"""
    try:
        result = func(*args, **kwargs)
        return result if isinstance(result, dict) else {"ok": True, "data": result}
    except HandoverError as exc:
        return {"ok": False, "code": exc.code, "message": exc.message}


# ── 总览 / 审计 ──────────────────────────────────────────────
@router.get("/overview")
def overview() -> dict[str, Any]:
    return handover_service.overview()


@router.post("/demo-scenario")
def demo_scenario() -> dict[str, Any]:
    """一键预置完整叙事演练数据（甲/乙冲突、撤回替代、签发闸、核对、双轨道）。"""
    return _run(handover_service.provision_demo)


@router.get("/audit")
def audit(limit: int = 100) -> dict[str, Any]:
    return {"items": handover_service.list_audit(limit), "total": len(handover_service.list_audit(limit))}


# ── 交接批次与评估交接清单 ───────────────────────────────────
@router.post("/batches")
def create_batch(payload: BatchCreatePayload) -> dict[str, Any]:
    return _run(
        handover_service.create_batch,
        payload.patrol_ids,
        title=payload.title,
        created_by=payload.created_by,
    )


@router.get("/batches")
def list_batches() -> dict[str, Any]:
    items = handover_service.list_batches()
    return {"items": items, "total": len(items)}


@router.get("/batches/{batch_ref}")
def get_batch(batch_ref: str) -> dict[str, Any]:
    batch = handover_service.get_batch(batch_ref)
    if batch is None:
        raise HTTPException(status_code=404, detail=f"交接批次 {batch_ref} 不存在")
    return {"batch": batch, "checklist": handover_service.build_checklist(batch_ref)}


@router.get("/batches/{batch_ref}/checklist")
def batch_checklist(batch_ref: str) -> dict[str, Any]:
    return _run(handover_service.build_checklist, batch_ref)


@router.post("/batches/{batch_ref}/events")
def add_batch_events(batch_ref: str, payload: BatchEventsPayload) -> dict[str, Any]:
    return _run(handover_service.add_batch_events, batch_ref, payload.patrol_ids)


@router.post("/batches/{batch_ref}/group-sign")
def group_sign(batch_ref: str, payload: GroupSignPayload) -> dict[str, Any]:
    return _run(
        handover_service.group_sign,
        batch_id=batch_ref,
        group=payload.group,
        signer=payload.signer,
        actor=payload.actor,
        event_ids=payload.event_ids,
        queue=payload.queue,
    )


@router.get("/sheets")
def list_sheets() -> dict[str, Any]:
    items = handover_service.list_sheets()
    return {"items": items, "total": len(items)}


# ── 签收请求队列（冲突与先到先得）────────────────────────────
@router.post("/claims")
def enqueue_claim(payload: ClaimPayload) -> dict[str, Any]:
    return _run(
        handover_service.enqueue_claim,
        patrol_id=payload.patrol_id,
        group=payload.group,
        requester=payload.requester,
        actor=payload.actor,
        batch_id=payload.batch_id,
        client_ref=payload.client_ref,
    )


@router.get("/claims")
def list_claims(status: str = "", group: str = "", patrol_id: str = "") -> dict[str, Any]:
    items = handover_service.list_requests(status=status, group=group, patrol_id=patrol_id or None)
    return {"items": items, "total": len(items)}


@router.post("/claims/process")
def process_claims(payload: ProcessPayload) -> dict[str, Any]:
    return handover_service.process_pending(limit=payload.limit)


@router.post("/claims/{request_id}/accept")
def accept_claim(request_id: str) -> dict[str, Any]:
    return _run(handover_service.accept_request, request_id)


@router.post("/sign")
def sign_now(payload: ClaimPayload) -> dict[str, Any]:
    """单事件即时签收（原子先到先得）；中签 ok=true，冲突 ok=false 并带 winner。"""
    return _run(
        handover_service.claim_now,
        patrol_id=payload.patrol_id,
        group=payload.group,
        signer=payload.signer or payload.requester,
        requester=payload.requester,
        actor=payload.actor,
        batch_id=payload.batch_id,
    )


# ── 撤回 + 替代事件 ─────────────────────────────────────────
@router.post("/withdrawals")
def create_withdrawal(payload: WithdrawPayload) -> dict[str, Any]:
    return _run(
        handover_service.withdraw,
        patrol_id=payload.patrol_id,
        reason=payload.reason,
        replacement_patrol_id=payload.replacement_patrol_id,
        leader=payload.leader,
        batch_id=payload.batch_id,
    )


@router.get("/withdrawals")
def list_withdrawals() -> dict[str, Any]:
    items = handover_service.list_withdrawals()
    return {"items": items, "total": len(items)}


# ── 替换现场通知（离线/返网送达）─────────────────────────────
@router.get("/notices")
def list_notices(status: str = "", group: str = "") -> dict[str, Any]:
    items = handover_service.list_notices(status=status, group=group)
    return {"items": items, "total": len(items)}


@router.post("/notices/deliver-all")
def deliver_all_notices(payload: DeliverPayload) -> dict[str, Any]:
    return handover_service.deliver_all_notices(group=payload.group, delivered_by=payload.delivered_by)


@router.post("/notices/{notice_ref}/deliver")
def deliver_notice(notice_ref: str, payload: DeliverPayload) -> dict[str, Any]:
    return _run(handover_service.deliver_notice, notice_ref, delivered_by=payload.delivered_by)


# ── 初查登记 ────────────────────────────────────────────────
@router.post("/initial-checks")
def create_initial_check(payload: InitialCheckPayload) -> dict[str, Any]:
    return _run(
        handover_service.register_initial_check,
        assessment_id=payload.assessment_id,
        patrol_id=payload.patrol_id,
        investigator=payload.investigator,
        location=payload.location,
        finding=payload.finding,
        checked_at=payload.checked_at,
    )


@router.get("/initial-checks")
def list_initial_checks(assessment_id: str = "", patrol_id: str = "") -> dict[str, Any]:
    items = handover_service.list_initial_checks(
        assessment_id=assessment_id or None, patrol_id=patrol_id or None
    )
    return {"items": items, "total": len(items)}


# ── 负责人重新核对任务 ─────────────────────────────────────
@router.get("/recheck-tasks")
def list_recheck_tasks(status: str = "") -> dict[str, Any]:
    items = handover_service.list_recheck_tasks(status=status)
    return {"items": items, "total": len(items)}


@router.post("/recheck-tasks/{task_ref}/resolve")
def resolve_recheck_task(task_ref: str, payload: ResolveTaskPayload) -> dict[str, Any]:
    return _run(
        handover_service.resolve_recheck_task,
        task_ref,
        leader=payload.leader,
        conclusion=payload.conclusion,
    )


# ── 追溯与两组交接回看 ───────────────────────────────────────
@router.get("/events/{patrol_id}/trace")
def event_trace(patrol_id: str) -> dict[str, Any]:
    return _run(handover_service.event_trace, patrol_id)


@router.get("/assessments/{assessment_id}/provenance")
def assessment_provenance(assessment_id: str) -> dict[str, Any]:
    return _run(handover_service.assessment_provenance, assessment_id)


@router.get("/groups")
def list_groups() -> dict[str, Any]:
    return {"items": handover_service.list_groups(), "total": len(handover_service.list_groups())}


@router.get("/groups/{group}/handovers")
def group_handovers(group: str) -> dict[str, Any]:
    return _run(handover_service.group_handovers, group)
