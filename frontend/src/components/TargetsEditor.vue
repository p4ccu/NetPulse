<script setup lang="ts">
import type { Target } from '../api'

const props = defineProps<{ modelValue: Target[] }>()
const emit = defineEmits<{ (e: 'update:modelValue', value: Target[]): void }>()

function update(index: number, patch: Partial<Target>): void {
  const next = props.modelValue.map((t, i) => (i === index ? { ...t, ...patch } : t))
  emit('update:modelValue', next)
}

function add(): void {
  emit('update:modelValue', [
    ...props.modelValue,
    { id: '', name: '', url: '', region: 'domestic', enabled: true, intervalSec: 60, timeoutMs: 8000, warnMs: 1000 },
  ])
}

function remove(index: number): void {
  emit('update:modelValue', props.modelValue.filter((_, i) => i !== index))
}
</script>

<template>
  <div class="space-y-2">
    <div class="overflow-x-auto">
      <table class="table-base">
        <thead>
          <tr>
            <th>启用</th>
            <th>ID</th>
            <th>名称</th>
            <th>URL</th>
            <th>区域</th>
            <th class="text-right">间隔(s)</th>
            <th class="text-right">超时(ms)</th>
            <th class="text-right">告警阈值(ms)</th>
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="(t, i) in modelValue" :key="i">
            <td><input type="checkbox" :checked="t.enabled" @change="update(i, { enabled: ($event.target as HTMLInputElement).checked })" /></td>
            <td><input :value="t.id" class="input !w-24 !py-1 !text-xs font-mono" placeholder="自动生成" @input="update(i, { id: ($event.target as HTMLInputElement).value })" /></td>
            <td><input :value="t.name" class="input !w-28 !py-1 !text-xs" @input="update(i, { name: ($event.target as HTMLInputElement).value })" /></td>
            <td><input :value="t.url" class="input !min-w-[220px] !py-1 !text-xs font-mono" @input="update(i, { url: ($event.target as HTMLInputElement).value })" /></td>
            <td>
              <select :value="t.region" class="input !w-20 !py-1 !text-xs" @change="update(i, { region: ($event.target as HTMLSelectElement).value })">
                <option value="domestic">国内</option>
                <option value="overseas">海外</option>
              </select>
            </td>
            <td><input type="number" :value="t.intervalSec" class="input !w-16 !py-1 !text-xs" @input="update(i, { intervalSec: Number(($event.target as HTMLInputElement).value) })" /></td>
            <td><input type="number" :value="t.timeoutMs" class="input !w-20 !py-1 !text-xs" @input="update(i, { timeoutMs: Number(($event.target as HTMLInputElement).value) })" /></td>
            <td><input type="number" :value="t.warnMs" class="input !w-20 !py-1 !text-xs" @input="update(i, { warnMs: Number(($event.target as HTMLInputElement).value) })" /></td>
            <td><button class="btn btn-danger !px-2 !py-0.5 !text-xs" title="删除" @click="remove(i)">删</button></td>
          </tr>
        </tbody>
      </table>
    </div>
    <button class="btn btn-ghost !text-xs" @click="add">+ 添加拨测目标</button>
  </div>
</template>
