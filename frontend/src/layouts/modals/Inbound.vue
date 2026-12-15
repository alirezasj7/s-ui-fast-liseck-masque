<template>
  <v-dialog transition="dialog-bottom-transition" width="720" @after-enter="load">
    <v-card class="rounded-lg" :loading="loading">
      <v-card-title>
        {{ $t(id > 0 ? 'actions.edit' : 'actions.add') }} MASQUE
      </v-card-title>
      <v-divider />
      <v-card-text v-if="!loading">
        <v-row>
          <v-col cols="12" sm="6">
            <v-text-field v-model.trim="inbound.tag" :label="$t('objects.tag')" />
          </v-col>
          <v-col cols="12" sm="6">
            <v-select
              :model-value="inbound.http_version || 3"
              :items="transports"
              :label="$t('masque.transport')"
              @update:model-value="setTransport"
            />
          </v-col>
        </v-row>
        <Listen :data="inbound" :in-tags="inTags" />
        <v-row>
          <v-col cols="12" sm="6">
            <v-text-field
              v-model.trim="inbound.public_host"
              :label="$t('fastLiseck.publicHost')"
              :placeholder="publicHost"
            />
          </v-col>
          <v-col cols="12" sm="6">
            <v-text-field
              :model-value="inbound.public_port"
              type="number" min="1" max="65535"
              :label="$t('masque.publicPort')"
              :hint="$t('masque.publicPortHint')"
              @update:model-value="inbound.public_port = $event === '' ? undefined : Number($event)"
            />
          </v-col>
          <v-col cols="12" sm="6">
            <v-text-field
              v-model.trim="inbound.server_name"
              :label="$t('masque.serverName')"
              :hint="$t('masque.serverNameHint')"
            />
          </v-col>
          <v-col v-if="inbound.http_version !== 2" cols="12" sm="6">
            <v-switch
              v-model="inbound.udp_padding_1510"
              :label="$t('masque.padding')"
              :hint="$t('masque.paddingHint')"
              persistent-hint
            />
          </v-col>
        </v-row>
        <InTls :inbound="inbound" :tls-configs="tlsConfigs" :tls_id="inbound.tls_id" />
        <Users v-if="id === 0" :clients="clients" :data="initUsers" />
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="outlined" @click="emit('close')">{{ $t('actions.close') }}</v-btn>
        <v-btn color="primary" variant="tonal" :disabled="!valid" :loading="loading" @click="save">
          {{ $t('actions.save') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import Listen from '@/components/Listen.vue'
import Users from '@/components/Users.vue'
import InTls from '@/components/tls/InTLS.vue'
import { createInbound, type Masque } from '@/types/inbounds'
import type { tls } from '@/types/tls'
import Data from '@/store/modules/data'

const props = withDefaults(defineProps<{
  visible: boolean
  id: number
  inTags?: string[]
  tlsConfigs?: tls[]
}>(), { inTags: () => [], tlsConfigs: () => [] })
const emit = defineEmits<{ close: [] }>()
const transports = [
  { title: 'HTTP/2 (TCP)', value: 2 },
  { title: 'HTTP/3 (UDP)', value: 3 },
]
const publicHost = location.hostname
const newInbound = () => createInbound('masque', { id: 0, tag: 'masque-h2', listen: '0.0.0.0', listen_port: 443 })
const inbound = ref<Masque>(newInbound())
const initUsers = ref({ model: 'none', values: [] as (number | string)[] })
const loading = ref(false)
const clients = computed(() => Data().clients ?? [])
const validPort = (value?: number) => value !== undefined && Number.isInteger(value) && value >= 1 && value <= 65535
const valid = computed(() => inbound.value.tag.length > 0 && (inbound.value.tls_id ?? 0) > 0
  && validPort(inbound.value.listen_port)
  && (inbound.value.public_port === undefined || validPort(inbound.value.public_port)))

async function load() {
  inbound.value = newInbound()
  initUsers.value = { model: 'none', values: [] }
  if (props.id === 0) return
  loading.value = true
  try {
    const [record] = await Data().loadInbounds([props.id])
    if (record?.type === 'masque') inbound.value = record
    else emit('close')
  } finally {
    loading.value = false
  }
}

function setTransport(version: 2 | 3) {
  inbound.value.http_version = version
  if (version === 2) delete inbound.value.udp_padding_1510
  else if (props.id === 0) inbound.value.udp_padding_1510 = true
  if (props.id === 0 && /^masque-h[23]$/.test(inbound.value.tag)) inbound.value.tag = 'masque-h' + version
}

async function save() {
  const row = inbound.value
  if (!props.visible || !valid.value || Data().checkTag('inbound', row.id, row.tag)) return
  const { model, values } = initUsers.value
  let clientIds: number[] = []
  if (props.id === 0) {
    if (model === 'all') clientIds = clients.value.flatMap(client => client.id ? [client.id] : [])
    if (model === 'group') clientIds = clients.value.flatMap(client => client.id && values.includes(client.group) ? [client.id] : [])
    if (model === 'client') clientIds = values.filter((id): id is number => typeof id === 'number')
  }
  loading.value = true
  try {
    if (await Data().save('inbounds', props.id === 0 ? 'new' : 'edit', row, clientIds)) emit('close')
  } finally {
    loading.value = false
  }
}
</script>
