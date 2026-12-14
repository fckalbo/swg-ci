import 'reactflow/dist/style.css'
import { useMemo } from 'react'
import { useTheme } from 'next-themes'
import ReactFlow, { Background, MarkerType } from 'reactflow'
import { useHealth } from '../api/useHealth.js'

const GREEN = '#22c55e'
const GREEN_BORDER = '#16a34a'
const ORANGE = '#f97316'
const ORANGE_BORDER = '#ea580c'
const RED = '#ef4444'
const RED_BORDER = '#dc2626'
const GREY = '#6b7280'
const GREY_BORDER = '#4b5563'

const markerEnd = {
  type: MarkerType.ArrowClosed,
  width: 18,
  height: 18,
  color: '#475569',
}

const edgeBase = {
  type: 'smoothstep',
  style: { stroke: '#475569', strokeWidth: 1.25 },
  markerEnd,
}

/** Map React Flow node id → key returned by `/api/dashboard/health-details`. */
const NODE_HEALTH_KEYS = {
  users: null,
  haproxy: 'haproxy',
  'envoy-a': 'envoy-a',
  'envoy-b': 'envoy-b',
  'sidecar-a': 'sidecar-a',
  'sidecar-b': 'sidecar-b',
  'sidecar-c': 'sidecar-c',
  'sidecar-d': 'sidecar-d',
  triton: 'triton',
  redis: 'redis',
  milvus: 'milvus',
  mongo: 'mongo',
  keycloak: 'keycloak',
}

/**
 * Resolve node fill/border colors from health probe data.
 * @param {string} nodeId
 * @param {Record<string, { healthy?: boolean }> | undefined} health
 * @param {boolean} isPending
 */
function nodeColors(nodeId, health, isPending) {
  if (isPending) {
    return { background: GREY, color: '#fff', border: `1px solid ${GREY_BORDER}` }
  }
  if (nodeId === 'users') {
    return { background: GREEN, color: '#fff', border: `1px solid ${GREEN_BORDER}` }
  }
  const key = NODE_HEALTH_KEYS[nodeId]
  if (!key) {
    return { background: ORANGE, color: '#fff', border: `1px solid ${ORANGE_BORDER}` }
  }
  const row = health?.[key]
  if (row == null) {
    return { background: ORANGE, color: '#fff', border: `1px solid ${ORANGE_BORDER}` }
  }
  if (row.healthy === false) {
    return { background: RED, color: '#fff', border: `1px solid ${RED_BORDER}` }
  }
  if (row.healthy === true) {
    return { background: GREEN, color: '#fff', border: `1px solid ${GREEN_BORDER}` }
  }
  return { background: ORANGE, color: '#fff', border: `1px solid ${ORANGE_BORDER}` }
}

const POSITIONS = [
  ['users', { x: 0, y: 40 }, 'Users'],
  ['haproxy', { x: 200, y: 40 }, 'HAProxy'],
  ['envoy-a', { x: 120, y: 150 }, 'Envoy-A'],
  ['envoy-b', { x: 340, y: 150 }, 'Envoy-B'],
  ['sidecar-a', { x: 20, y: 280 }, 'Sidecar-A'],
  ['sidecar-b', { x: 160, y: 280 }, 'Sidecar-B'],
  ['sidecar-c', { x: 300, y: 280 }, 'Sidecar-C'],
  ['sidecar-d', { x: 440, y: 280 }, 'Sidecar-D'],
  ['triton', { x: 40, y: 420 }, 'Triton'],
  ['redis', { x: 200, y: 420 }, 'Redis'],
  ['milvus', { x: 360, y: 420 }, 'Milvus'],
  ['mongo', { x: 120, y: 540 }, 'MongoDB'],
  ['keycloak', { x: 320, y: 540 }, 'Keycloak'],
]

/** Read-only React Flow diagram of the HA proxy / sidecar / data plane with live health coloring. */
export default function TopologyFlow() {
  const { resolvedTheme } = useTheme()
  const isDark = resolvedTheme === 'dark'
  const { data: health, isPending, isError } = useHealth()

  const nodes = useMemo(() => {
    return POSITIONS.map(([id, pos, label]) => ({
      id,
      position: pos,
      data: { label },
      style: {
        ...nodeColors(id, health, isPending || isError),
        fontWeight: 700,
        fontSize: 13,
        padding: '10px 14px',
        borderRadius: 8,
        boxShadow: '0 1px 2px rgb(0 0 0 / 0.08)',
      },
      draggable: false,
      selectable: false,
    }))
  }, [health, isPending, isError])

  const edges = useMemo(
    () => [
      { id: 'e-u-h', source: 'users', target: 'haproxy', ...edgeBase },
      { id: 'e-h-ea', source: 'haproxy', target: 'envoy-a', ...edgeBase },
      { id: 'e-h-eb', source: 'haproxy', target: 'envoy-b', ...edgeBase },
      { id: 'e-ea-sa', source: 'envoy-a', target: 'sidecar-a', ...edgeBase },
      { id: 'e-eb-sb', source: 'envoy-b', target: 'sidecar-b', ...edgeBase },
      { id: 'e-sa-tr', source: 'sidecar-a', target: 'triton', ...edgeBase },
      { id: 'e-sa-rd', source: 'sidecar-a', target: 'redis', ...edgeBase },
      { id: 'e-sa-mv', source: 'sidecar-a', target: 'milvus', ...edgeBase },
      { id: 'e-sb-tr', source: 'sidecar-b', target: 'triton', ...edgeBase },
      { id: 'e-sb-rd', source: 'sidecar-b', target: 'redis', ...edgeBase },
      { id: 'e-sb-mv', source: 'sidecar-b', target: 'milvus', ...edgeBase },
    ],
    [],
  )

  return (
    <div
      className={`relative h-[560px] w-full rounded-lg border ${isDark ? 'border-border bg-muted/30' : 'border-slate-200'}`}
      style={isDark ? undefined : { background: '#f8fafc' }}
    >
      {(isPending || isError) && (
        <div
          className={`absolute right-3 top-3 z-10 rounded px-2 py-1 text-xs font-medium shadow ring-1 ${
            isDark
              ? 'bg-background/90 text-muted-foreground ring-border'
              : 'bg-card/90 text-slate-600 ring-slate-200'
          }`}
        >
          {isPending ? 'Loading health…' : 'Health probe failed — nodes shown in grey'}
        </div>
      )}
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        panOnDrag={false}
        zoomOnScroll={false}
        zoomOnPinch={false}
        zoomOnDoubleClick={false}
        preventScrolling
        fitView
        fitViewOptions={{ padding: 0.2 }}
        proOptions={{ hideAttribution: true }}
        defaultEdgeOptions={{
          type: 'smoothstep',
          style: { stroke: '#475569', strokeWidth: 1.25 },
          markerEnd,
        }}
      >
        <Background color={isDark ? '#475569' : '#cbd5e1'} gap={16} size={1} />
      </ReactFlow>
    </div>
  )
}
