import { ref, watch } from 'vue'

type Theme = 'dark' | 'light'

const stored = typeof localStorage !== 'undefined' ? localStorage.getItem('netpulse-theme') : null
export const theme = ref<Theme>(stored === 'light' ? 'light' : 'dark')

function apply(v: Theme): void {
  if (typeof document === 'undefined') return
  document.documentElement.classList.toggle('dark', v === 'dark')
  document.documentElement.style.colorScheme = v
}

apply(theme.value)

watch(theme, (v) => {
  try {
    localStorage.setItem('netpulse-theme', v)
  } catch {
    /* ignore */
  }
  apply(v)
})

export function toggleTheme(): void {
  theme.value = theme.value === 'dark' ? 'light' : 'dark'
}

export function isDark(): boolean {
  return theme.value === 'dark'
}
