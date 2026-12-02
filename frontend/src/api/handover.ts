/** 交接签收工作流接口封装：批次整组签收、请求队列、撤回替代、通知、初查、追溯。 */
import { request } from './client'

async function hoRequest<T = any>(path: string, init?: RequestInit): Promise<T> {
  const response = await request(path, init)
  const raw = await response.text()
  const data = raw ? (JSON.parse(raw) as T) : ({} as T)
  if (!response.ok) {
    const detail = (data as { detail?: string }).detail
    throw new Error(detail || `交接接口返回 ${response.status}`)
  }
  return data
}

export const hoGet = <T = any>(path: string): Promise<T> => hoRequest<T>(path)

export const hoPost = <T = any>(path: string, body: unknown): Promise<T> =>
  hoRequest<T>(path, { method: 'POST', body: JSON.stringify(body ?? {}) })

export type HoResult = { ok: boolean; message?: string; code?: string; [key: string]: any }

export const ho = {
  overview: () => hoGet<{ ok: boolean; overview: Record<string, number> }>('/api/handover/overview'),
  audit: (limit = 100) => hoGet<{ items: any[]; total: number }>(`/api/handover/audit?limit=${limit}`),
  demoScenario: () => hoPost<HoResult>('/api/handover/demo-scenario', {}),

  createBatch: (patrolIds: number[], title: string, createdBy: string) =>
    hoPost<HoResult>('/api/handover/batches', { patrol_ids: patrolIds, title, created_by: createdBy }),
  listBatches: () => hoGet<{ items: any[]; total: number }>('/api/handover/batches'),
  checklist: (batchRef: string) => hoGet<any>(`/api/handover/batches/${encodeURIComponent(batchRef)}/checklist`),
  addBatchEvents: (batchRef: string, patrolIds: number[]) =>
    hoPost<HoResult>(`/api/handover/batches/${encodeURIComponent(batchRef)}/events`, { patrol_ids: patrolIds }),
  groupSign: (payload: {
    batch_id: string
    group: string
    signer?: string
    event_ids?: number[]
    queue?: boolean
  }) => hoPost<HoResult>(`/api/handover/batches/${encodeURIComponent(payload.batch_id)}/group-sign`, {
    group: payload.group,
    signer: payload.signer ?? '',
    event_ids: payload.event_ids ?? null,
    queue: !!payload.queue,
  }),
  listSheets: () => hoGet<{ items: any[]; total: number }>('/api/handover/sheets'),

  enqueueClaim: (payload: { patrol_id: number; group: string; requester?: string; batch_id?: string }) =>
    hoPost<HoResult>('/api/handover/claims', payload),
  listClaims: (params: { status?: string; group?: string; patrol_id?: string } = {}) => {
    const q = new URLSearchParams({
      status: params.status ?? '',
      group: params.group ?? '',
      patrol_id: params.patrol_id ?? '',
    })
    return hoGet<{ items: any[]; total: number }>(`/api/handover/claims?${q.toString()}`)
  },
  processClaims: (limit?: number) =>
    hoPost<HoResult>('/api/handover/claims/process', { limit: limit ?? null }),
  acceptClaim: (id: number | string) => hoPost<HoResult>(`/api/handover/claims/${id}/accept`, {}),
  signNow: (payload: { patrol_id: number; group: string; signer?: string; batch_id?: string }) =>
    hoPost<HoResult>('/api/handover/sign', payload),

  withdraw: (payload: {
    patrol_id: number
    reason: string
    replacement_patrol_id: number
    leader?: string
    batch_id?: string
  }) => hoPost<HoResult>('/api/handover/withdrawals', payload),
  listWithdrawals: () => hoGet<{ items: any[]; total: number }>('/api/handover/withdrawals'),

  listNotices: (status = '') =>
    hoGet<{ items: any[]; total: number }>(`/api/handover/notices?status=${encodeURIComponent(status)}`),
  deliverNotice: (ref: string, deliveredBy = '评估工作台') =>
    hoPost<HoResult>(`/api/handover/notices/${encodeURIComponent(ref)}/deliver`, { delivered_by: deliveredBy }),
  deliverAllNotices: (group = '') =>
    hoPost<HoResult>('/api/handover/notices/deliver-all', { group }),

  registerInitialCheck: (payload: {
    assessment_id: number
    patrol_id?: number
    investigator?: string
    location?: string
    finding?: string
    checked_at?: string
  }) => hoPost<HoResult>('/api/handover/initial-checks', payload),

  listRecheckTasks: (status = '') =>
    hoGet<{ items: any[]; total: number }>(`/api/handover/recheck-tasks?status=${encodeURIComponent(status)}`),
  resolveRecheckTask: (ref: string, leader: string, conclusion: string) =>
    hoPost<HoResult>(`/api/handover/recheck-tasks/${encodeURIComponent(ref)}/resolve`, { leader, conclusion }),

  eventTrace: (patrolId: number | string) =>
    hoGet<HoResult>(`/api/handover/events/${encodeURIComponent(String(patrolId))}/trace`),
  provenance: (assessmentId: number | string) =>
    hoGet<HoResult>(`/api/handover/assessments/${encodeURIComponent(String(assessmentId))}/provenance`),
  listGroups: () => hoGet<{ items: any[]; total: number }>('/api/handover/groups'),
  groupHandovers: (group: string) =>
    hoGet<HoResult>(`/api/handover/groups/${encodeURIComponent(group)}/handovers`),
}
