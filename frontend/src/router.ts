import { createRouter, createWebHistory } from 'vue-router'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'dashboard', component: () => import('./views/DashboardView.vue'), meta: { title: '总览仪表盘' } },
    { path: '/proxy', name: 'proxy', component: () => import('./views/ProxyView.vue'), meta: { title: 'OpenClash 透视' } },
    { path: '/diagnostics', name: 'diagnostics', component: () => import('./views/DiagnosticsView.vue'), meta: { title: '自动诊断中心' } },
    { path: '/diagnostics/:id', name: 'diagnostic-detail', component: () => import('./views/DiagnosticDetailView.vue'), meta: { title: '诊断报告详情' } },
    { path: '/network', name: 'network', component: () => import('./views/NetworkView.vue'), meta: { title: '网络环境' } },
    { path: '/settings', name: 'settings', component: () => import('./views/SettingsView.vue'), meta: { title: '系统设置' } },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
  scrollBehavior: () => ({ top: 0 }),
})

router.afterEach((to) => {
  const title = (to.meta.title as string | undefined) ?? ''
  document.title = title ? `${title} · NetPulse` : 'NetPulse'
})

export default router
