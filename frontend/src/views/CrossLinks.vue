<template>
  <section class="page">
    <header class="page-head">
      <div>
        <h2>数据链路总览</h2>
        <p class="page-desc">展示18个业务模块之间的8条跨模块数据链路，每条链路关联多个模块</p>
      </div>
    </header>

    <div v-if="loading" class="loading">正在加载数据链路…</div>
    <div v-else-if="errorMsg" class="error-text">{{ errorMsg }}</div>
    <div v-else>
      <div class="dag-grid">
        <article v-for="link in links" :key="link.id" class="dag-card"
                 :class="{ 'dag-card-wide': link.nodes.length > 3 }">
          <h3 class="dag-card-title">
            {{ link.id }}: {{ link.name }}
            <span class="dag-length">{{ link.length }}个模块</span>
          </h3>
          <p class="dag-desc">{{ link.desc }}</p>
          <div class="dag-nodes">
            <span v-for="(node, i) in link.nodes" :key="node" class="dag-node-badge">
              {{ i > 0 ? '→' : '' }}
              <a :href="`#/${node}`" class="dag-node-link">{{ nodeLabels[node] || node }}</a>
            </span>
          </div>
          <div class="dag-health">
            <span class="health-dot" :class="getHealth(link)"></span>
            {{ getHealthText(link) }}
          </div>
        </article>
      </div>

      <h3 class="section-title">模块上下游关系</h3>
      <div class="module-matrix">
        <table class="data-table">
          <thead>
            <tr><th>模块</th><th>上游模块</th><th>下游模块</th><th>跨模块引用数</th></tr>
          </thead>
          <tbody>
            <tr v-for="snap in snapshots" :key="snap.module">
              <td><strong>{{ snap.module }}</strong></td>
              <td>{{ snap.upstream.join('、') || '—' }}</td>
              <td>{{ snap.downstream.join('、') || '—' }}</td>
              <td>{{ snap.upstream.length + snap.downstream.length }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { request } from '@/api/client'

interface Link {
  id: string
  name: string
  length: number
  nodes: string[]
  desc: string
}

interface Snap {
  module: string
  upstream: string[]
  downstream: string[]
}

const links = ref<Link[]>([])
const snapshots = ref<Snap[]>([])
const loading = ref(true)
const errorMsg = ref('')

const nodeLabels: Record<string, string> = {
  species_register: '物种登记', tracking_device: '追踪设备',
  location_record: '位置记录', migration_track: '迁徙路线',
  rescue_record: '救护记录', genetic_sample: '遗传样本',
  population_census: '种群普查', patrol_record: '巡护记录',
  threat_assessment: '威胁评估', public_education: '公众宣教',
  equipment_mgmt: '装备管理', behavior_observe: '行为观测',
  habitat_survey: '栖息地调查', photo_archive: '影像档案',
  research_output: '研究成果', cooperation_project: '合作项目',
  data_analysis: '数据分析', annual_summary: '年度总结',
}

function getHealth(link: Link): string {
  return link.nodes.length >= 4 ? 'health-good' : link.nodes.length >= 2 ? 'health-ok' : 'health-warn'
}

function getHealthText(link: Link): string {
  const n = link.nodes.length
  return n >= 4 ? `完整链路(${n}节点)` : n >= 2 ? `部分链路(${n}节点)` : `数据不足`
}

async function loadData() {
  loading.value = true
  errorMsg.value = ''
  try {
    const resp = await request('/api/cross/data-links')
    if (!resp.ok) throw new Error('链路数据加载失败')
    const data = await resp.json()
    links.value = data.links

    // 构建上下游关系
    const mods = new Set<string>()
    for (const l of data.links) {
      for (const node of (l.nodes as string[])) mods.add(node)
    }
    const snapList: Snap[] = []
    for (const mod of mods) {
      const up: string[] = []
      const down: string[] = []
      for (const l of data.links) {
        const idx = l.nodes.indexOf(mod)
        if (idx > 0) up.push(nodeLabels[l.nodes[idx - 1]] || l.nodes[idx - 1])
        if (idx >= 0 && idx < l.nodes.length - 1) down.push(nodeLabels[l.nodes[idx + 1]] || l.nodes[idx + 1])
      }
      snapList.push({ module: nodeLabels[mod] || mod, upstream: [...new Set(up)], downstream: [...new Set(down)] })
    }
    snapshots.value = snapList
  } catch (e) {
    errorMsg.value = e instanceof Error ? e.message : '加载失败'
  } finally {
    loading.value = false
  }
}

onMounted(loadData)
</script>

<style scoped>
.dag-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
  gap: 16px;
  margin: 16px 0;
}
.dag-card {
  background: #fff;
  border: 1px solid #d8dee6;
  border-radius: 10px;
  padding: 16px;
}
.dag-card-wide { grid-column: span 2; }
.dag-card-title {
  margin: 0 0 8px;
  font-size: 16px;
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.dag-length {
  font-size: 11px;
  color: #94a3b8;
  font-weight: normal;
}
.dag-desc { font-size: 13px; color: #50665e; margin: 0 0 12px; }
.dag-nodes {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  align-items: center;
  margin-bottom: 12px;
}
.dag-node-badge {
  font-size: 12px;
  color: #94a3b8;
}
.dag-node-link {
  color: #175849;
  text-decoration: none;
  border-bottom: 1px dashed #175849;
  padding: 1px 0;
}
.dag-node-link:hover { color: #1f6feb; }
.dag-health { font-size: 12px; color: #50665e; }
.health-dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  margin-right: 4px;
}
.health-good { background: #22c55e; }
.health-ok { background: #f59e0b; }
.health-warn { background: #ef4444; }
.loading { padding: 40px; text-align: center; color: #94a3b8; }
.section-title { margin: 28px 0 12px; }
.module-matrix { overflow-x: auto; }
</style>