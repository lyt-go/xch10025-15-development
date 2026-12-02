<template>
  <section class="page handover-page" data-testid="handover-view">
    <header class="page-head">
      <div>
        <h2>巡护—评估 交接签收台</h2>
        <p class="page-desc">
          多起巡护事件整批交接、评估组整组签收与请求先到先得冲突裁决、现场初查绑定、
          撤回与同类另一区段替代、替换通知返网送达、报告签发来源闸与负责人重新核对。
        </p>
      </div>
      <div class="page-actions">
        <button class="btn" data-testid="ho-demo" type="button" :disabled="busy" @click="loadDemo">一键载入完整演练场景</button>
        <button class="btn primary" data-testid="ho-refresh" type="button" @click="reloadAll">刷新台账</button>
      </div>
    </header>

    <p v-if="banner.text" class="ho-banner" :class="banner.ok ? 'ok' : 'err'" data-testid="ho-banner">
      {{ banner.text }}
    </p>

    <div class="stat-row">
      <article v-for="card in statCards" :key="card.label" class="stat-card">
        <span class="stat-label">{{ card.label }}</span>
        <strong class="stat-value">{{ card.value }}</strong>
      </article>
    </div>

    <div class="ho-grid">
      <!-- ① 批次与交接清单 -->
      <article class="ho-card" data-testid="ho-batch-card">
        <h3>① 交接批次与评估交接清单</h3>
        <div class="ho-form">
          <label><span>批次标题</span><input v-model="batchForm.title" data-testid="ho-batch-title" placeholder="例：12月上旬巡护交接原批" /></label>
          <label><span>巡护事件ID（逗号分隔）</span><input v-model="batchForm.patrolIds" data-testid="ho-batch-ids" placeholder="如 8,10,11,12" /></label>
          <label><span>建批人（巡护负责人）</span><input v-model="batchForm.createdBy" data-testid="ho-batch-by" placeholder="巡护负责人·老段" /></label>
          <button class="btn primary" data-testid="ho-create-batch" type="button" :disabled="busy" @click="createBatch">建立批次并生成清单</button>
        </div>

        <div class="ho-sub">
          <span>已有批次（点击查看清单）</span>
        </div>
        <table class="data-table ho-table">
          <thead><tr><th>批次号</th><th>标题</th><th>事件数</th><th>建立人</th><th></th></tr></thead>
          <tbody>
            <tr v-for="b in batches" :key="b.batch_no" :data-testid="`ho-batch-row-${b.batch_no}`">
              <td>{{ b.batch_no }}</td>
              <td>{{ b.title }}</td>
              <td>{{ b.patrol_ids.length }}</td>
              <td>{{ b.created_by || '—' }}</td>
              <td><button class="link" type="button" :data-testid="`ho-checklist-${b.batch_no}`" @click="loadChecklist(b.batch_no)">查看交接清单</button></td>
            </tr>
            <tr v-if="!batches.length"><td colspan="5" class="empty-state">暂无批次</td></tr>
          </tbody>
        </table>

        <div v-if="checklist" class="ho-checklist" data-testid="ho-checklist-panel">
          <h4>评估交接清单 {{ checklist.batch_no }}（已签收 {{ checklist.signed_count }} / 共 {{ checklist.total }}）</h4>
          <table class="data-table ho-table">
            <thead>
              <tr><th>巡护ID</th><th>路线/区段（真实依据）</th><th>威胁类型</th><th>源状态</th><th>签收组/单号</th><th>撤回/替代</th></tr>
            </thead>
            <tbody>
              <tr v-for="ln in checklist.lines" :key="ln.patrol_id" :data-testid="`ho-checkline-${ln.patrol_id}`">
                <td>#{{ ln.patrol_id }}</td>
                <td>{{ ln.巡护路线 }}<br /><small class="muted">区段：{{ ln.区段 }}</small></td>
                <td>{{ ln.威胁类型 || '—' }}</td>
                <td><span class="status-badge" :class="ln.源巡护已审阅 ? 'status-已审阅' : 'status-待填写'">{{ ln.源巡护状态 }}</span></td>
                <td>
                  <span v-if="ln.签收单号">{{ ln.签收组 }}<br /><small>{{ ln.签收单号 }}（{{ ln.签收人 }}）</small></span>
                  <span v-else class="muted">待签收</span>
                </td>
                <td>
                  <span v-if="ln.撤回单号" class="ho-warn">{{ ln.撤回单号 }}<br />替代→#{{ ln.替代巡护id }}</span>
                  <span v-else>—</span>
                </td>
              </tr>
            </tbody>
          </table>

          <div class="ho-form ho-inline">
            <label><span>向原批补登事件ID</span><input v-model="appendForm.patrolIds" data-testid="ho-append-ids" placeholder="替代事件ID，如 9" /></label>
            <button class="btn" data-testid="ho-append-events" type="button" @click="appendEvents">补登到 {{ checklist.batch_no }}</button>
          </div>

          <div class="ho-form ho-inline">
            <label><span>整组签收组</span><input v-model="groupSignForm.group" data-testid="ho-groupsign-group" placeholder="甲组" /></label>
            <label><span>签收人</span><input v-model="groupSignForm.signer" data-testid="ho-groupsign-signer" placeholder="甲工作台·组长" /></label>
            <label><span>事件ID（空=整批）</span><input v-model="groupSignForm.eventIds" data-testid="ho-groupsign-ids" placeholder="如 8,10" /></label>
            <label class="ho-check"><input type="checkbox" v-model="groupSignForm.queue" data-testid="ho-groupsign-queue" /> 先入请求队列（不立即受理）</label>
            <button class="btn primary" data-testid="ho-group-sign" type="button" @click="groupSign">对 {{ checklist.batch_no }} 整组签收</button>
          </div>
        </div>
      </article>

      <!-- ② 签收请求队列与冲突 -->
      <article class="ho-card" data-testid="ho-claims-card">
        <h3>② 签收请求队列与先到先得冲突</h3>
        <div class="ho-form ho-inline">
          <label><span>事件ID</span><input v-model="claimForm.patrolId" data-testid="ho-claim-pid" placeholder="8" /></label>
          <label><span>接领组</span><input v-model="claimForm.group" data-testid="ho-claim-group" placeholder="乙组" /></label>
          <label><span>请求人</span><input v-model="claimForm.requester" data-testid="ho-claim-who" placeholder="乙复核员·阿果" /></label>
          <label><span>批次号(可选)</span><input v-model="claimForm.batchId" data-testid="ho-claim-batch" placeholder="HB-0001" /></label>
          <button class="btn" data-testid="ho-enqueue-claim" type="button" @click="enqueueClaim">发出签收请求</button>
          <button class="btn primary" data-testid="ho-process-claims" type="button" @click="processClaims">工作台受理先到请求</button>
        </div>
        <div class="ho-form ho-inline">
          <label><span>单事件即时签收</span></label>
          <label><span>事件ID</span><input v-model="signForm.patrolId" data-testid="ho-sign-pid" placeholder="9" /></label>
          <label><span>组</span><input v-model="signForm.group" data-testid="ho-sign-group" placeholder="甲组" /></label>
          <label><span>签收人</span><input v-model="signForm.signer" data-testid="ho-sign-who" placeholder="甲评估员·周合规" /></label>
          <label><span>批次号</span><input v-model="signForm.batchId" data-testid="ho-sign-batch" placeholder="HB-0001" /></label>
          <button class="btn" data-testid="ho-sign-now" type="button" @click="signNow">即时签收（原子裁决）</button>
        </div>

        <div class="ho-sub">
          <span>请求台账</span>
          <select v-model="claimFilter" data-testid="ho-claim-filter" @change="loadClaims">
            <option value="">全部状态</option>
            <option value="待受理">待受理</option>
            <option value="已受理">已受理（中签）</option>
            <option value="冲突未受理">冲突未受理</option>
          </select>
        </div>
        <table class="data-table ho-table">
          <thead><tr><th>请求号</th><th>顺序</th><th>事件</th><th>组/请求人</th><th>状态</th><th>裁决</th></tr></thead>
          <tbody>
            <tr v-for="q in claims" :key="q.id" :data-testid="`ho-claim-row-${q.id}`">
              <td>{{ q.request_no }}</td>
              <td>{{ q.seq }}</td>
              <td>#{{ q.patrol_id }}</td>
              <td>{{ q.group_name }}<br /><small class="muted">{{ q.requester || '—' }}</small></td>
              <td><span class="status-badge" :class="claimStatusClass(q.status)">{{ q.status }}</span></td>
              <td class="ho-decision">{{ q.decision?.message || '—' }}</td>
            </tr>
            <tr v-if="!claims.length"><td colspan="6" class="empty-state">暂无签收请求</td></tr>
          </tbody>
        </table>
      </article>

      <!-- ③ 撤回与替代 -->
      <article class="ho-card" data-testid="ho-withdraw-card">
        <h3>③ 巡护负责人撤回原事件 + 实际替代事件</h3>
        <div class="ho-form">
          <label><span>原事件（甲）巡护ID</span><input v-model="withdrawForm.patrolId" data-testid="ho-wd-pid" placeholder="8" /></label>
          <label><span>撤回理由（必填）</span><textarea v-model="withdrawForm.reason" rows="2" data-testid="ho-wd-reason" placeholder="例：点位登记偏差，痕迹系历史遗留"></textarea></label>
          <label><span>实际替代事件巡护ID（真实记录，同类另一区段）</span><input v-model="withdrawForm.replaceId" data-testid="ho-wd-replace" placeholder="9" /></label>
          <label><span>巡护负责人</span><input v-model="withdrawForm.leader" data-testid="ho-wd-leader" placeholder="巡护负责人·老段" /></label>
          <label><span>原批次号(可选)</span><input v-model="withdrawForm.batchId" data-testid="ho-wd-batch" placeholder="HB-0001" /></label>
          <button class="btn primary" data-testid="ho-withdraw" type="button" @click="withdraw">登记撤回并指定替代</button>
        </div>
        <table class="data-table ho-table">
          <thead><tr><th>撤回单</th><th>原事件</th><th>理由</th><th>替代</th><th>负责人</th><th>时间</th></tr></thead>
          <tbody>
            <tr v-for="w in withdrawals" :key="w.id" :data-testid="`ho-wd-row-${w.id}`">
              <td>{{ w.withdrawal_no }}</td>
              <td>#{{ w.patrol_id }}</td>
              <td class="ho-decision">{{ w.reason }}</td>
              <td>#{{ w.replacement_patrol_id }}<br /><small class="muted" v-if="w.match_check">
                同类={{ w.match_check.same_threat_type ? '是' : '否' }}，异区段={{ w.match_check.different_sector ? '是' : '否' }}
              </small></td>
              <td>{{ w.leader }}</td>
              <td>{{ w.created_at }}</td>
            </tr>
            <tr v-if="!withdrawals.length"><td colspan="6" class="empty-state">暂无撤回记录</td></tr>
          </tbody>
        </table>
      </article>

      <!-- ④ 替换通知送达 -->
      <article class="ho-card" data-testid="ho-notice-card">
        <h3>④ 替换现场通知（离线/返网送达）</h3>
        <div class="ho-form ho-inline">
          <button class="btn primary" data-testid="ho-deliver-all" type="button" @click="deliverAll">返网同步：全部待送达</button>
          <span class="muted">撤回在巡护端办成即作为权威来源状态；通知是否送达不影响签发闸裁决。</span>
        </div>
        <table class="data-table ho-table">
          <thead><tr><th>通知号</th><th>接收组</th><th>内容</th><th>状态</th><th></th></tr></thead>
          <tbody>
            <tr v-for="n in notices" :key="n.id" :data-testid="`ho-notice-row-${n.id}`">
              <td>{{ n.notice_no }}</td>
              <td>{{ n.group_name || '—' }}</td>
              <td class="ho-decision">{{ n.title }}</td>
              <td><span class="status-badge" :class="n.status === '已送达' ? 'status-已审阅' : 'status-待填写'">{{ n.status }}</span>
                <small v-if="n.delivered_at" class="muted block">{{ n.delivered_at }}</small>
              </td>
              <td>
                <button v-if="n.status !== '已送达'" class="link" :data-testid="`ho-deliver-${n.notice_no}`" type="button" @click="deliverOne(n.notice_no)">送达</button>
                <span v-else class="muted">已送达</span>
              </td>
            </tr>
            <tr v-if="!notices.length"><td colspan="5" class="empty-state">暂无通知</td></tr>
          </tbody>
        </table>
      </article>

      <!-- ⑤ 初查登记 + 来源证明 -->
      <article class="ho-card" data-testid="ho-check-card">
        <h3>⑤ 现场初查登记与评估来源证明</h3>
        <div class="ho-form">
          <div class="ho-form ho-inline">
            <label><span>评估报告ID</span><input v-model="checkForm.assessmentId" data-testid="ho-ic-aid" placeholder="8" /></label>
            <label><span>来源巡护ID</span><input v-model="checkForm.patrolId" data-testid="ho-ic-pid" placeholder="8" /></label>
          </div>
          <div class="ho-form ho-inline">
            <label><span>初查人</span><input v-model="checkForm.investigator" data-testid="ho-ic-who" placeholder="甲评估员·周合规" /></label>
            <label><span>初查地点</span><input v-model="checkForm.location" data-testid="ho-ic-loc" placeholder="甲事件所在地" /></label>
            <label><span>初查时间</span><input v-model="checkForm.checkedAt" data-testid="ho-ic-time" placeholder="2026-12-02 09:30" /></label>
          </div>
          <label><span>初查情况</span><textarea v-model="checkForm.finding" rows="2" data-testid="ho-ic-finding" placeholder="现场登记的初查结论"></textarea></label>
          <button class="btn primary" data-testid="ho-register-check" type="button" @click="registerCheck">登记初查（绑定报告与来源）</button>
        </div>
        <div class="ho-form ho-inline">
          <label><span>评估报告ID → 来源证明</span><input v-model="provId" data-testid="ho-prov-id" placeholder="9" /></label>
          <button class="btn" data-testid="ho-prov-query" type="button" @click="loadProvenance">查询来源/初查/撤回/签发</button>
        </div>
        <div v-if="prov" class="ho-panel" data-testid="ho-prov-panel">
          <p><b>报告#{{ prov.assessment_id }}：</b>{{ prov.assessment_brief?.评估对象 }}｜状态 {{ prov.assessment_brief?.状态 }}</p>
          <p>来源巡护：<b>#{{ prov.source_patrol_id }}</b>；中标签收：<b>{{ prov.signoff_fact?.signoff_no }}</b>（{{ prov.signoff_fact?.group_name }} / {{ prov.signoff_fact?.signer }}）</p>
          <p>初查 {{ prov.initial_checks?.length || 0 }} 条；撤回 {{ prov.withdrawals?.length || 0 }} 条；签发事实 {{ prov.issuance_facts?.length || 0 }} 条；核对任务 {{ prov.recheck_tasks?.length || 0 }} 条</p>
          <p v-for="t in prov.replacement_tracks" :key="t.withdrawal_no" class="ho-warn">
            替代轨道：{{ t.withdrawal_no }} → 巡护#{{ t.replacement_patrol_id }}，独立签收 {{ t.replacement_signoff?.signoff_no || '未签收' }}，
            关联评估 {{ (t.replacement_assessments || []).map((a: any) => '#' + a.assessment_id).join('、') || '无' }}（与本报告隔离）
          </p>
          <pre class="ho-json">{{ JSON.stringify(prov, null, 2) }}</pre>
        </div>
      </article>

      <!-- ⑥ 负责人核对任务 -->
      <article class="ho-card" data-testid="ho-task-card">
        <h3>⑥ 受影响报告负责人重新核对</h3>
        <table class="data-table ho-table">
          <thead><tr><th>任务号</th><th>甲事件</th><th>报告</th><th>负责人</th><th>状态</th><th>处理</th></tr></thead>
          <tbody>
            <tr v-for="t in tasks" :key="t.id" :data-testid="`ho-task-row-${t.id}`">
              <td>{{ t.task_no }}</td>
              <td>#{{ t.patrol_id }}</td>
              <td>#{{ t.assessment_id }}</td>
              <td>{{ t.leader }}</td>
              <td><span class="status-badge" :class="t.status === '已核对' ? 'status-已审阅' : 'status-需更新'">{{ t.status }}</span></td>
              <td>
                <template v-if="t.status !== '已核对'">
                  <input v-model="resolveDraft[t.task_no]" class="ho-resolve-input" :data-testid="`ho-resolve-input-${t.task_no}`" placeholder="核对结论" />
                  <button class="link" :data-testid="`ho-resolve-${t.task_no}`" type="button" @click="resolveTask(t)">提交核对</button>
                </template>
                <span v-else class="muted">{{ t.resolution || '已核对' }}</span>
              </td>
            </tr>
            <tr v-if="!tasks.length"><td colspan="6" class="empty-state">暂无核对任务（仅此前已实际签发且受撤回影响的报告生成）</td></tr>
          </tbody>
        </table>
      </article>

      <!-- ⑦ 事件时间线追溯 -->
      <article class="ho-card" data-testid="ho-trace-card">
        <h3>⑦ 事件追溯：甲为什么归现在的人员</h3>
        <div class="ho-form ho-inline">
          <label><span>巡护事件ID</span><input v-model="traceId" data-testid="ho-trace-id" placeholder="8" /></label>
          <button class="btn primary" data-testid="ho-trace-query" type="button" @click="loadTrace">查询两组交接与时间线</button>
        </div>
        <div v-if="trace" class="ho-panel" data-testid="ho-trace-panel">
          <template v-if="trace.resolution">
            <p class="ho-resolution">
              裁决：事件#{{ trace.patrol?.id }} 归 <b>{{ trace.resolution.归属组 }}</b>（{{ trace.resolution.归属人 }}），
              中签单 {{ trace.resolution.中标签收单 }}（请求 {{ trace.resolution.中签请求 }}，{{ trace.resolution.受理时间 }}）。
              {{ trace.resolution.裁决规则 }}
            </p>
            <ul class="ho-conflicts">
              <li v-for="c in trace.resolution.冲突请求" :key="c.request_no">
                冲突请求 {{ c.request_no }}（{{ c.group }} / {{ c.requester }}，到达序 {{ c.arrival_seq }}）：{{ c.status }} —— {{ c.reason }}
              </li>
            </ul>
          </template>
          <ol class="ho-timeline">
            <li v-for="(e, i) in trace.timeline" :key="i">
              <span class="ho-tl-time">{{ e.time || '—' }}</span>
              <span class="ho-tl-type">{{ e.type }}</span>
              <span>{{ e.text }}</span>
            </li>
          </ol>
        </div>
      </article>

      <!-- ⑧ 两组交接回看 -->
      <article class="ho-card" data-testid="ho-group-card">
        <h3>⑧ 两组交接回看：各自能够继续的记录</h3>
        <div class="ho-form ho-inline">
          <label><span>评估组名称</span><input v-model="groupName" data-testid="ho-group-name" placeholder="甲组 / 乙组" /></label>
          <button class="btn primary" data-testid="ho-group-query" type="button" @click="loadGroup">查询组交接</button>
        </div>
        <div v-if="groupHo" class="ho-panel" data-testid="ho-group-panel">
          <p>{{ groupHo.summary?.message }}</p>
          <table class="data-table ho-table">
            <thead><tr><th>签收单</th><th>事件</th><th>路线/类型</th><th>关联评估</th></tr></thead>
            <tbody>
              <tr v-for="s in groupHo.won_events" :key="s.signoff_no" :data-testid="`ho-group-won-${s.patrol_id}`">
                <td>{{ s.signoff_no }}</td>
                <td>#{{ s.patrol_id }}</td>
                <td>{{ s.basis?.巡护路线 }}<br /><small class="muted">{{ s.basis?.威胁类型 }}</small></td>
                <td>{{ (s.assessments || []).map((a: any) => `#${a.assessment_id}(${a.状态})`).join('、') || '暂无' }}</td>
              </tr>
            </tbody>
          </table>
          <ul class="ho-conflicts">
            <li v-for="c in groupHo.conflicted_claims" :key="c.request_no">
              冲突在档：{{ c.request_no }} 对事件#{{ c.patrol_id }} —— {{ c.status }}；{{ c.decision?.message || '' }}
            </li>
          </ul>
        </div>
      </article>

      <!-- ⑨ 审计 -->
      <article class="ho-card ho-card-wide" data-testid="ho-audit-card">
        <h3>⑨ 交接审计日志</h3>
        <table class="data-table ho-table">
          <thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>对象</th><th>详情</th></tr></thead>
          <tbody>
            <tr v-for="a in auditItems" :key="a.id">
              <td>{{ a.ts }}</td><td>{{ a.actor || '—' }}</td><td>{{ a.action }}</td>
              <td>{{ a.entity_type }} {{ a.entity_id }}</td>
              <td class="ho-decision">{{ a.detail }}</td>
            </tr>
            <tr v-if="!auditItems.length"><td colspan="5" class="empty-state">暂无审计</td></tr>
          </tbody>
        </table>
      </article>
    </div>

    <footer class="page-foot">
      <span>交接签收工作流 · 数据持久化于后端 SQLite</span>
      <span v-if="lastResult && lastResult.message" class="muted">{{ lastResult.message }}</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ho } from '@/api/handover'

const busy = ref(false)
const banner = reactive<{ ok: boolean; text: string }>({ ok: true, text: '' })
const lastResult = ref<any>(null)

const overview = ref<Record<string, number>>({})
const batches = ref<any[]>([])
const claims = ref<any[]>([])
const claimFilter = ref('')
const notices = ref<any[]>([])
const withdrawals = ref<any[]>([])
const tasks = ref<any[]>([])
const auditItems = ref<any[]>([])
const checklist = ref<any>(null)
const trace = ref<any>(null)
const prov = ref<any>(null)
const groupHo = ref<any>(null)

const batchForm = reactive({ title: '', patrolIds: '', createdBy: '' })
const appendForm = reactive({ patrolIds: '' })
const groupSignForm = reactive({ group: '甲组', signer: '', eventIds: '', queue: false })
const claimForm = reactive({ patrolId: '', group: '乙组', requester: '', batchId: '' })
const signForm = reactive({ patrolId: '', group: '甲组', signer: '', batchId: '' })
const withdrawForm = reactive({ patrolId: '', reason: '', replaceId: '', leader: '', batchId: '' })
const checkForm = reactive({ assessmentId: '', patrolId: '', investigator: '', location: '', finding: '', checkedAt: '' })
const provId = ref('')
const traceId = ref('')
const groupName = ref('甲组')
const resolveDraft = reactive<Record<string, string>>({})

const statCards = computed(() => [
  { label: '交接批次', value: overview.value.batches ?? 0 },
  { label: '中标签收', value: overview.value.signoffs ?? 0 },
  { label: '待受理请求', value: overview.value.requests_pending ?? 0 },
  { label: '冲突驳回', value: overview.value.requests_conflict ?? 0 },
  { label: '撤回', value: overview.value.withdrawals ?? 0 },
  { label: '待送达通知', value: overview.value.notices_pending ?? 0 },
  { label: '待核对任务', value: overview.value.recheck_tasks_pending ?? 0 },
  { label: '初查登记', value: overview.value.initial_checks ?? 0 },
])

function ids(text: string): number[] {
  return String(text || '')
    .split(/[,，\s;；]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Number(s))
    .filter((n) => Number.isInteger(n) && n > 0)
}

function showBanner(ok: boolean, text: string) {
  banner.ok = ok
  banner.text = text
}

async function runAction(label: string, fn: () => Promise<any>, after?: () => void | Promise<void>) {
  busy.value = true
  try {
    const result = await fn()
    lastResult.value = result
    if (result && typeof result === 'object' && 'ok' in result) {
      showBanner(!!result.ok, result.message || (result.ok ? `${label}完成` : `${label}失败`))
    } else {
      showBanner(true, `${label}完成`)
    }
    await reloadLists()
    if (after) await after()
    return result
  } catch (error) {
    const text = error instanceof Error ? error.message : String(error)
    showBanner(false, `${label}失败：${text}`)
    return null
  } finally {
    busy.value = false
  }
}

async function reloadLists() {
  const [ov, bs, cl, ns, wd, tk, au] = await Promise.all([
    ho.overview().catch(() => null),
    ho.listBatches().catch(() => ({ items: [] })),
    ho.listClaims({ status: claimFilter.value }).catch(() => ({ items: [] })),
    ho.listNotices('').catch(() => ({ items: [] })),
    ho.listWithdrawals().catch(() => ({ items: [] })),
    ho.listRecheckTasks('').catch(() => ({ items: [] })),
    ho.audit(120).catch(() => ({ items: [] })),
  ])
  overview.value = ov?.overview ?? {}
  batches.value = bs.items
  claims.value = cl.items
  notices.value = ns.items
  withdrawals.value = wd.items
  tasks.value = tk.items
  auditItems.value = au.items
}

async function reloadAll() {
  await reloadLists()
  if (checklist.value) await loadChecklist(checklist.value.batch_no, true)
}

async function loadDemo() {
  const res = await runAction('一键演练', () => ho.demoScenario())
  if (res?.ok && res.ids) {
    traceId.value = String(res.ids.A)
    groupName.value = '甲组'
    await Promise.all([
      loadChecklist(res.ids.batch, true),
      loadTraceSilent(res.ids.A),
      loadGroupSilent('甲组'),
    ])
  }
}

async function loadTraceSilent(pid: number | string) {
  const res = await ho.eventTrace(pid).catch(() => null)
  if (res) trace.value = res
}

async function loadGroupSilent(group: string) {
  const res = await ho.groupHandovers(group).catch(() => null)
  if (res) groupHo.value = res
}

async function createBatch() {
  const patrolIds = ids(batchForm.patrolIds)
  if (!patrolIds.length) return showBanner(false, '请填写至少一个巡护事件ID')
  const res = await runAction('建立批次', () =>
    ho.createBatch(patrolIds, batchForm.title || `交接批次 ${patrolIds.join('/')}`, batchForm.createdBy))
  if (res?.ok) {
    checklist.value = res.checklist
    batchForm.patrolIds = ''
  }
}

async function loadChecklist(batchNo: string, silent = false) {
  const res = await ho.checklist(batchNo).catch((e) => {
    if (!silent) showBanner(false, e.message)
    return null
  })
  if (res) {
    checklist.value = res
    if (!silent) showBanner(true, `已加载清单 ${batchNo}：${res.total} 起事件`)
  }
}

async function appendEvents() {
  if (!checklist.value) return
  const patrolIds = ids(appendForm.patrolIds)
  if (!patrolIds.length) return showBanner(false, '请填写要补登的事件ID')
  const res = await runAction('补登事件', () =>
    ho.addBatchEvents(checklist.value.batch_no, patrolIds))
  if (res?.ok) {
    checklist.value = res.checklist
    appendForm.patrolIds = ''
  }
}

async function groupSign() {
  if (!checklist.value) return showBanner(false, '请先打开一个批次的交接清单')
  if (!groupSignForm.group.trim()) return showBanner(false, '请填写签收组名称')
  const eventIds = ids(groupSignForm.eventIds)
  const res = await runAction('整组签收', () =>
    ho.groupSign({
      batch_id: checklist.value.batch_no,
      group: groupSignForm.group.trim(),
      signer: groupSignForm.signer.trim(),
      event_ids: eventIds.length ? eventIds : undefined,
      queue: groupSignForm.queue,
    }))
  if (res?.ok && !groupSignForm.queue) checklist.value = res.checklist
  if (res?.ok && groupSignForm.queue) await loadChecklist(checklist.value.batch_no, true)
}

async function enqueueClaim() {
  const pid = Number(claimForm.patrolId)
  if (!pid) return showBanner(false, '请填写事件ID')
  if (!claimForm.group.trim()) return showBanner(false, '请填写接领组')
  await runAction('发出签收请求', () => ho.enqueueClaim({
    patrol_id: pid, group: claimForm.group.trim(),
    requester: claimForm.requester.trim(), batch_id: claimForm.batchId.trim() || undefined,
  }))
}

async function processClaims() {
  await runAction('工作台受理', () => ho.processClaims())
}

async function signNow() {
  const pid = Number(signForm.patrolId)
  if (!pid) return showBanner(false, '请填写事件ID')
  if (!signForm.group.trim()) return showBanner(false, '请填写签收组')
  await runAction('即时签收', () => ho.signNow({
    patrol_id: pid, group: signForm.group.trim(),
    signer: signForm.signer.trim(), batch_id: signForm.batchId.trim() || undefined,
  }))
}

async function loadClaims() {
  const res = await ho.listClaims({ status: claimFilter.value }).catch(() => ({ items: [] }))
  claims.value = res.items
}

async function withdraw() {
  const pid = Number(withdrawForm.patrolId)
  const xid = Number(withdrawForm.replaceId)
  if (!pid || !xid) return showBanner(false, '请填写原事件与替代事件ID')
  if (!withdrawForm.reason.trim()) return showBanner(false, '必须填写撤回理由')
  const res = await runAction('登记撤回', () => ho.withdraw({
    patrol_id: pid, reason: withdrawForm.reason.trim(), replacement_patrol_id: xid,
    leader: withdrawForm.leader.trim(), batch_id: withdrawForm.batchId.trim() || undefined,
  }))
  if (res?.ok) {
    withdrawForm.reason = ''
    await reloadLists()
  }
}

async function deliverOne(no: string) {
  await runAction(`送达通知 ${no}`, () => ho.deliverNotice(no))
}

async function deliverAll() {
  await runAction('返网同步', () => ho.deliverAllNotices(''))
}

async function registerCheck() {
  const aid = Number(checkForm.assessmentId)
  if (!aid) return showBanner(false, '请填写评估报告ID')
  await runAction('登记初查', () => ho.registerInitialCheck({
    assessment_id: aid,
    patrol_id: checkForm.patrolId ? Number(checkForm.patrolId) : undefined,
    investigator: checkForm.investigator.trim(),
    location: checkForm.location.trim(),
    finding: checkForm.finding.trim(),
    checked_at: checkForm.checkedAt.trim(),
  }))
}

async function loadProvenance() {
  const aid = Number(provId.value)
  if (!aid) return showBanner(false, '请填写评估报告ID')
  const res = await ho.provenance(aid).catch((e) => {
    showBanner(false, e.message)
    return null
  })
  if (res) {
    prov.value = res
    showBanner(res.ok !== false, res.message || `已加载评估#${aid}来源证明`)
  }
}

async function resolveTask(t: any) {
  const conclusion = resolveDraft[t.task_no] || '负责人已按受影响甲事件重新核对，原签发与初查依据保留'
  await runAction(`核对任务 ${t.task_no}`, () =>
    ho.resolveRecheckTask(t.task_no, t.leader || '', conclusion))
  delete resolveDraft[t.task_no]
}

async function loadTrace() {
  const pid = traceId.value.trim()
  if (!pid) return showBanner(false, '请填写巡护事件ID')
  const res = await ho.eventTrace(pid).catch((e) => {
    showBanner(false, e.message)
    return null
  })
  if (res) {
    trace.value = res
    showBanner(res.ok !== false, res.message || `已加载事件#${pid}追溯`)
  }
}

async function loadGroup() {
  const g = groupName.value.trim()
  if (!g) return showBanner(false, '请填写评估组名称')
  const res = await ho.groupHandovers(g).catch((e) => {
    showBanner(false, e.message)
    return null
  })
  if (res) {
    groupHo.value = res
    showBanner(true, res.summary?.message || `已加载「${g}」交接记录`)
  }
}

function claimStatusClass(status: string): string {
  if (status === '已受理') return 'status-已审阅'
  if (status === '冲突未受理') return 'status-需更新'
  return 'status-待填写'
}

onMounted(reloadLists)
</script>

<style scoped>
.ho-banner {
  padding: 8px 12px;
  border-radius: 6px;
  font-size: 13px;
  margin: 8px 0 12px;
}
.ho-banner.ok { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
.ho-banner.err { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
.ho-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
  align-items: start;
}
.ho-card {
  background: #fff;
  border: 1px solid var(--border, #d8dee6);
  border-radius: 10px;
  padding: 14px 16px;
  box-shadow: 0 1px 2px rgb(15 23 42 / 4%);
}
.ho-card-wide { grid-column: 1 / -1; }
.ho-card h3 { margin: 0 0 10px; font-size: 15px; color: #175849; }
.ho-card h4 { margin: 12px 0 8px; font-size: 14px; }
.ho-form { display: flex; flex-direction: column; gap: 8px; margin-bottom: 10px; }
.ho-form.ho-inline { flex-direction: row; flex-wrap: wrap; align-items: flex-end; gap: 8px; }
.ho-form label { display: flex; flex-direction: column; gap: 3px; font-size: 12px; color: #50665e; flex: 1 1 150px; }
.ho-form.ho-inline label { flex: 0 1 150px; }
.ho-form input, .ho-form textarea, .ho-form select, .ho-resolve-input {
  border: 1px solid #9eafa4;
  border-radius: 6px;
  padding: 6px 8px;
  font-size: 13px;
  font-family: inherit;
  background: #fff;
  color: #1f2937;
}
.ho-check { flex-direction: row !important; align-items: center; white-space: nowrap; }
.ho-check input { width: auto; }
.ho-sub { display: flex; justify-content: space-between; align-items: center; margin: 10px 0 6px; font-size: 13px; color: #50665e; }
.ho-table { font-size: 12px; }
.ho-table th, .ho-table td { padding: 6px 8px; vertical-align: top; }
.ho-decision { color: #475569; max-width: 320px; }
.ho-checklist { margin-top: 12px; border-top: 1px dashed #cbd5e1; padding-top: 8px; }
.ho-panel { margin-top: 10px; padding: 10px 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; font-size: 13px; }
.ho-json {
  max-height: 320px; overflow: auto; background: #0f172a; color: #d1e7dd;
  padding: 10px; border-radius: 6px; font-size: 11px; margin: 8px 0 0;
  white-space: pre-wrap; word-break: break-all;
}
.ho-resolution { background: #e6ede7; border-left: 4px solid #175849; padding: 8px 10px; border-radius: 4px; }
.ho-conflicts { margin: 8px 0; padding-left: 18px; color: #991b1b; font-size: 12px; display: flex; flex-direction: column; gap: 4px; }
.ho-timeline { list-style: none; margin: 8px 0 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.ho-timeline li { display: grid; grid-template-columns: 140px 86px 1fr; gap: 8px; font-size: 12px; border-bottom: 1px dotted #e2e8f0; padding-bottom: 4px; }
.ho-tl-time { color: #64748b; }
.ho-tl-type { font-weight: 600; color: #175849; }
.ho-warn { color: #b42318; }
.muted { color: #94a3b8; }
.block { display: block; }
.ho-resolve-input { width: 160px; margin-right: 6px; }
.link { background: none; border: none; color: #1f6feb; cursor: pointer; font-size: 12px; padding: 0; text-decoration: underline; }
.empty-state { text-align: center; color: #94a3b8; padding: 14px; }
@media (max-width: 1100px) { .ho-grid { grid-template-columns: 1fr; } }
</style>
