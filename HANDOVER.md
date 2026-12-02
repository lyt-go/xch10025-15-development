# 巡护—评估 交接签收工作流（HANDOVER）

本目录在原有 18 个共享工作台模块之上，新增了题目场景要求的
**多起事件批量签收 / 评估来源整组签收 / 同事件两组冲突先到先得 / 现场初查绑定 /
巡护撤回与同类另一区段替代 / 替换通知延迟送达 / 报告签发来源闸 / 已签发报告保留依据并重新核对**
完整闭环。

- 后端领域逻辑：`backend/app/services/handover.py`（台账 + 裁决 + 追溯）
- 威胁评估闸口增强：`backend/app/services/threat_assessment.py`
- REST 接口：`backend/app/routers/handover.py`，前缀 `/api/handover`（OpenAPI：`/docs`）
- 前端控制台：`frontend/src/views/HandoverView.vue`，导航「交接签收台」，路由 `/handover`
- 端到端验收脚本：`scripts/accept_scenario.py`（72 项断言，`python3 -I scripts/accept_scenario.py`）

## 核心不变量

1. **事件身份按巡护记录（id + 路线/区段）区分**，不按威胁类型合并；同类但不同区段是两条独立事件。
2. **同一巡护事件只有一笔中标签收**（`ho_signoffs.patrol_id UNIQUE` + `BEGIN IMMEDIATE` 裁决）；
   签收请求按到达顺序（自增 seq）先到先得，后到请求落 `冲突未受理` 并记录胜出方。
3. **没有源巡护「已审阅」不能开始威胁评估**；接入交接链的报告还必须有该事件的有效签收依据。
4. 签收事实与巡护依据快照**不可变**；撤回只新增撤回/通知/核对记录，不删改原签收与初查。
5. 撤回在巡护端事务提交即生效，是**权威来源状态**；替换现场通知的 `待送达/已送达`
   只表示评估工作台是否收到，不影响签发闸裁决。
6. 已撤回的甲事件不能作为**新报告签发**的有效来源（错误码 `SOURCE_WITHDRAWN`）；
   替代事件 X 是独立轨道，其签收、初查、评估与甲严格隔离。
7. 撤回时对**此前已实际签发**的报告保留原 `签发事实/签发记录` 与初查，并生成
   `ho_recheck_tasks` 负责人核对任务；核对完成不改写原签发。
8. 原批可对替代事件**单独签收**（`batch_id` 仍指向原批次）；批次内其他已签收事件无需重签。

## 接口一览（动作型接口统一返回 `{ ok, message, code?, ... }`，业务失败 HTTP 200 + `ok:false`）

### 批次与清单
| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/handover/batches` | 建批 `{patrol_ids:[...], title, created_by}`，返回 `batch` 与 `checklist`（评估交接清单，逐事件真实依据+签收/撤回状态） |
| GET | `/api/handover/batches` | 批次列表 |
| GET | `/api/handover/batches/{HB-0001}` | 批次+清单 |
| GET | `/api/handover/batches/{ref}/checklist` | 评估交接清单 |
| POST | `/api/handover/batches/{ref}/events` | 向原批补登事件（替代事件入原批）`{patrol_ids:[X]}` |
| POST | `/api/handover/batches/{ref}/group-sign` | 评估来源**整组签收** `{group, signer, event_ids?(默认整批), queue?}`；`queue:true` 只入请求队列 |
| GET | `/api/handover/sheets` | 整组签收单 |

### 签收请求队列与冲突
| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/handover/claims` | 发出签收请求（落 `待受理`，返回带 `request_no=Q-0001`、`seq`） |
| GET | `/api/handover/claims?status=&group=&patrol_id=` | 请求台账 |
| POST | `/api/handover/claims/process` | 工作台按 seq 受理全部待处理请求，返回 `accepted/conflicts`（先到先得裁决） |
| POST | `/api/handover/claims/{id}/accept` | 受理单笔 |
| POST | `/api/handover/sign` | 单事件即时原子签收 `{patrol_id, group, signer, batch_id?}`；中签 `ok:true`，冲突 `ok:false,code:EVENT_ALREADY_CLAIMED` 且带胜出 `signoff` |

### 撤回与替代 / 通知 / 初查 / 核对
| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/handover/withdrawals` | 巡护负责人撤回 `{patrol_id:A, reason, replacement_patrol_id:X, leader, batch_id?}`；校验签收存在、理由非空、替代为真实不同事件；返回撤回单 `WD-`、替换通知 `NT-`、对各关联评估的影响（已签发→`RC-` 核对任务，在办→撤回记录）与同类/异区段匹配检查 |
| GET | `/api/handover/withdrawals` | 撤回记录 |
| GET | `/api/handover/notices?status=&group=` | 替换现场通知收件箱 |
| POST | `/api/handover/notices/{NT-ref}/deliver` | 单条返网送达 |
| POST | `/api/handover/notices/deliver-all` | 全部待送达同步 |
| POST | `/api/handover/initial-checks` | 登记现场初查 `{assessment_id, patrol_id, investigator, location, finding, checked_at}`，写台账 `IC-` 并投影到评估记录 `初查` |
| GET | `/api/handover/initial-checks` | 初查台账 |
| GET | `/api/handover/recheck-tasks?status=` | 负责人核对任务 |
| POST | `/api/handover/recheck-tasks/{RC-ref}/resolve` | 提交核对结论（原签发/初查保留） |

### 追溯与回看
| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/handover/events/{patrol_id}/trace` | 单事件全时间线：批次、全部请求与裁决、中标签收+依据快照、撤回、通知、初查、关联评估；`resolution` 说明甲为何归当前组及全部冲突请求 |
| GET | `/api/handover/assessments/{id}/provenance` | 评估来源证明：源巡护、签收事实、初查、撤回理由、历次签发、核对任务、`replacement_tracks`（替代轨道独立列示） |
| GET | `/api/handover/groups` | 各组签收/请求计数 |
| GET | `/api/handover/groups/{group}/handovers` | 某组中签事件（含关联评估/初查）、请求、冲突在档、`continuable_events` |
| GET | `/api/handover/audit?limit=` | 审计日志 |
| GET | `/api/handover/overview` | 台账计数 |

### 通用资源动作的增强（`/api/{module}/{id}/actions`，请求体可带 `data`）
- `POST /api/threat_assessment/{id}/actions` `{"action":"开始评估","data":{"actor":"..."}}`
  - 绑定 `来源巡护id` 的报告：源须存在且 `status=已审阅`（否则 `code=SOURCE_NOT_REVIEWED`）、无撤回（`SOURCE_WITHDRAWN`）、有签收（`NO_HANDOVER_BASIS`）；通过后把 `签收单号/承接组/开始事实` 写入报告。
- `{"action":"登记初查","data":{...}}`：通用动作入口，初查固化到评估记录（台账式请用 `/initial-checks`）。
- `{"action":"签发报告","data":{"actor":"..."}}`：交接链报告执行来源有效性闸；甲已撤回时返回 `code=SOURCE_WITHDRAWN` 且不改状态、不写签发事实；通过则追加 `签发记录` 并写 `签发事实`。
- `{"action":"继续评估","data":{"note":"..."}}`：在不改变来源/初查绑定的前提下追加处置进展。
- 巡护/评估的既有动作（提交日志、审阅通过、申请更新等）行为保持不变。

## 场景与验收脚本的对应

`scripts/accept_scenario.py` 自动用独立临时 SQLite 库在 8011 端口拉起后端，
按题目顺序构造：5 起巡护（甲 A、同类另一区段替代 X、甲组 A2、乙组 B1/B2）→
建批取清单 → 甲组整组入队 [A,A2]、乙组即时签收 [B1,B2]、乙组就 A 发请求 →
待受理时刻 A 有两笔请求 → `process` 先到先得（甲中签 SO、乙 Q 冲突）→
R0 初查/开始/签发（此前已签发）、R1 初查/开始 → 撤回 A+替代 X（通知待送达，
R0 生成 RC、R1 登记撤回）→ R1 签发被 `SOURCE_WITHDRAWN` 拦截且状态不变 →
R0 原签发/初查保留 → 通知送达 → RC 核对 → X 补登原批并单独签收 →
R2（X）初查/开始/签发 → R1 继续处置 → provenance/trace/group 断言两条轨道隔离。
共 72 项断言，当前全部通过。也可对已运行服务执行：
`BASE_URL=http://127.0.0.1:8000 python3 -I scripts/accept_scenario.py`。
