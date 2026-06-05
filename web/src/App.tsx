/**
 * @file App.tsx
 * @description Main frontend component for the Continuum Digital Survivability platform.
 * Provides vault lifecycle management, interactive node-dependency SVG graph,
 * cascading failure compromise simulation, and security playbooks.
 */

import { useState, useEffect, useRef } from 'react'

import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import './App.css'

// TYPES 

interface UINode {
  index: number
  id: string
  name: string
  node_type: 'IdentityAnchor' | 'AuthProvider' | 'TargetService' | 'PhysicalDevice'
  base_vulnerability: number
}

interface UIEdge {
  source: number
  target: number
  edge_type: 'RecoveryAuthority' | 'SsoTrust' | 'AuthenticationDependency' | 'FallbackOwnership'
  propagation_weight: number
}

interface UIGraph {
  nodes: UINode[]
  edges: UIEdge[]
}

interface SimulationReport {
  blast_radius: number
  compromised_nodes: number[]
  risks: Record<number, number>
  cycles: number[][]
  centralization_index: number
  critical_nodes: number[]
}

// Helper mapping node types to human-readable names & icon characters
const TYPE_DETAILS = {
  IdentityAnchor: { label: 'Identity Anchor', color: '#38bdf8', icon: '⚓' },
  AuthProvider: { label: 'Auth Provider / SSO', color: '#a855f7', icon: '🔑' },
  PhysicalDevice: { label: 'Physical Device', color: '#10b981', icon: '📱' },
  TargetService: { label: 'Target Service', color: '#f59e0b', icon: '💼' },
}

export default function App() {
  // Vault State
  const [isUnlocked, setIsUnlocked] = useState(false)
  const [passphrase, setPassphrase] = useState('')
  const [showPassphrase, setShowPassphrase] = useState(false)
  const [errorMsg, setErrorMsg] = useState('')
  const [successMsg, setSuccessMsg] = useState('')
  const [isLoading, setIsLoading] = useState(false)

  // Graph Data
  const [graph, setGraph] = useState<UIGraph>({ nodes: [], edges: [] })
  const [selectedNodeIndex, setSelectedNodeIndex] = useState<number | null>(null)
  const [graphViewport, setGraphViewport] = useState({ x: 0, y: 0, scale: 1 })
  const graphPaneRef = useRef<HTMLDivElement | null>(null)
  const panRef = useRef({
    active: false,
    startClientX: 0,
    startClientY: 0,
    startX: 0,
    startY: 0,
    moved: false,
  })

  // Simulation State
  const [simReport, setSimReport] = useState<SimulationReport | null>(null)
  const [simulatingNodeIndex, setSimulatingNodeIndex] = useState<number | null>(null)

  // Node Creator Fields
  const [newNodeId, setNewNodeId] = useState('')
  const [newNodeName, setNewNodeName] = useState('')
  const [newNodeType, setNewNodeType] = useState<keyof typeof TYPE_DETAILS>('TargetService')
  const [newNodeVuln, setNewNodeVuln] = useState(0.1)

  // Edge Creator Fields
  const [newEdgeSource, setNewEdgeSource] = useState<number>(-1)
  const [newEdgeTarget, setNewEdgeTarget] = useState<number>(-1)
  const [newEdgeType, setNewEdgeType] = useState<UIEdge['edge_type']>('AuthenticationDependency')
  const [newEdgeWeight, setNewEdgeWeight] = useState(0.5)

  //  COMMAND WRAPPERS 

  useEffect(() => {
    const unlisten = listen('graph-updated', () => {
      if (isUnlocked) {
        fetchGraph()
      }
    })
    return () => {
      unlisten.then(f => f())
    }
  }, [isUnlocked])

  const fetchGraph = async () => {
    try {
      const g = await invoke<UIGraph>('get_graph')
      setGraph(g)
      setErrorMsg('')
    } catch (err) {
      setErrorMsg(String(err))
    }
  }

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!passphrase.trim()) return

    setIsLoading(true)
    setErrorMsg('')
    setSuccessMsg('')

    try {
      const res = await invoke<string>('unlock_db', { passphrase })
      setSuccessMsg(res)
      setIsUnlocked(true)
      setPassphrase('')
      await fetchGraph()
    } catch (err) {
      setErrorMsg(String(err))
    } finally {
      setIsLoading(false)
    }
  }


  const handleLock = async () => {
    try {
      await invoke('lock_db')
      setIsUnlocked(false)
      setGraph({ nodes: [], edges: [] })
      setSimReport(null)
      setSimulatingNodeIndex(null)
      setSelectedNodeIndex(null)
      setSuccessMsg('Vault locked successfully.')
      setErrorMsg('')
    } catch (err) {
      setErrorMsg(String(err))
    }
  }

  const handleReset = async () => {
    if (!confirm('Are you sure you want to reset the ecosystem to the default demo map? All custom nodes/edges will be lost.')) return
    try {
      const g = await invoke<UIGraph>('reset_graph')
      setGraph(g)
      setSimReport(null)
      setSimulatingNodeIndex(null)
      setSelectedNodeIndex(null)
      setSuccessMsg('Ecosystem reset to defaults.')
      setErrorMsg('')
    } catch (err) {
      setErrorMsg(String(err))
    }
  }

  const handleClearGraph = async () => {
    if (!confirm('Clear all sample data? The extension will repopulate the graph with your real account data next time you visit a supported page.')) return
    try {
      const g = await invoke<UIGraph>('clear_graph')
      setGraph(g)
      setSimReport(null)
      setSimulatingNodeIndex(null)
      setSelectedNodeIndex(null)
      setSuccessMsg('Sample data cleared. Reload your Google Security page to ingest live data.')
      setErrorMsg('')
    } catch (err) {
      setErrorMsg(String(err))
    }
  }

  const handleAddNode = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newNodeId.trim() || !newNodeName.trim()) {
      setErrorMsg('Please specify both Unique ID and Display Name.')
      return
    }

    try {
      const updatedGraph = await invoke<UIGraph>('add_node', {
        id: newNodeId.trim(),
        name: newNodeName.trim(),
        nodeType: newNodeType,
        baseVulnerability: Number(newNodeVuln),
      })
      setGraph(updatedGraph)
      setNewNodeId('')
      setNewNodeName('')
      setNewNodeVuln(0.1)
      setSuccessMsg(`Added account node "${newNodeName}"`)
      setErrorMsg('')
    } catch (err) {
      setErrorMsg(String(err))
    }
  }

  const handleAddEdge = async (e: React.FormEvent) => {
    e.preventDefault()
    if (newEdgeSource === -1 || newEdgeTarget === -1) {
      setErrorMsg('Please choose both a source and target node.')
      return
    }
    if (newEdgeSource === newEdgeTarget) {
      setErrorMsg('Source and target cannot be the same node.')
      return
    }

    try {
      const updatedGraph = await invoke<UIGraph>('add_edge', {
        source: Number(newEdgeSource),
        target: Number(newEdgeTarget),
        edgeType: newEdgeType,
        propagationWeight: Number(newEdgeWeight),
      })
      setGraph(updatedGraph)
      setNewEdgeSource(-1)
      setNewEdgeTarget(-1)
      setNewEdgeWeight(0.5)
      setSuccessMsg('Successfully established trust dependency.')
      setErrorMsg('')
    } catch (err) {
      setErrorMsg(String(err))
    }
  }

  const handleRunSimulation = async (idx: number) => {
    setIsLoading(true)
    try {
      const report = await invoke<SimulationReport>('run_simulation', { startIndex: idx })
      setSimReport(report)
      setSimulatingNodeIndex(idx)
      setSuccessMsg(`Simulation complete for root anchor: ${graph.nodes[idx].name}`)
      setErrorMsg('')
    } catch (err) {
      setErrorMsg(String(err))
    } finally {
      setIsLoading(false)
    }
  }

  const handleClearSimulation = () => {
    setSimReport(null)
    setSimulatingNodeIndex(null)
    setSuccessMsg('Cleared simulation. Displaying baseline vulnerability.')
  }

  const clampGraphScale = (scale: number) => Math.min(2.5, Math.max(0.35, scale))

  const handleGraphWheel = (e: React.WheelEvent<HTMLDivElement>) => {
    e.preventDefault()
    const pane = graphPaneRef.current
    if (!pane) return

    const rect = pane.getBoundingClientRect()
    const pointerX = e.clientX - rect.left
    const pointerY = e.clientY - rect.top

    setGraphViewport((current) => {
      const nextScale = clampGraphScale(current.scale * (e.deltaY > 0 ? 0.9 : 1.1))
      const graphX = (pointerX - current.x) / current.scale
      const graphY = (pointerY - current.y) / current.scale

      return {
        scale: nextScale,
        x: pointerX - graphX * nextScale,
        y: pointerY - graphY * nextScale,
      }
    })
  }

  const handleGraphPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return

    panRef.current = {
      active: true,
      startClientX: e.clientX,
      startClientY: e.clientY,
      startX: graphViewport.x,
      startY: graphViewport.y,
      moved: false,
    }
  }

  const handleGraphPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!panRef.current.active) return

    const dx = e.clientX - panRef.current.startClientX
    const dy = e.clientY - panRef.current.startClientY
    if (Math.abs(dx) + Math.abs(dy) > 4) {
      if (!panRef.current.moved) {
        panRef.current.moved = true
        e.currentTarget.setPointerCapture(e.pointerId)
      }
    }

    if (panRef.current.moved) {
      setGraphViewport((current) => ({
        ...current,
        x: panRef.current.startX + dx,
        y: panRef.current.startY + dy,
      }))
    }
  }

  const handleGraphPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    panRef.current.active = false
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId)
    }
  }

  const handleGraphDoubleClick = () => {
    setGraphViewport({ x: 0, y: 0, scale: 1 })
  }

  //  GRAPH VISUALIZATION LAYOUT ─

  // Group nodes by type into 4 vertical layers (columns)
  const columns: Record<number, number[]> = { 0: [], 1: [], 2: [], 3: [] }

  const getColIndex = (type: UINode['node_type']) => {
    switch (type) {
      case 'IdentityAnchor': return 0
      case 'PhysicalDevice': return 1
      case 'AuthProvider': return 2
      default: return 3
    }
  }

  graph.nodes.forEach((node) => {
    const col = getColIndex(node.node_type)
    columns[col].push(node.index)
  })

  // Pre-calculate positions
  const nodePositions: Record<number, { x: number; y: number }> = {}
  const width = 850
  const height = 480

  Object.entries(columns).forEach(([colKey, nodeIndices]) => {
    const colIdx = parseInt(colKey)
    const count = nodeIndices.length
    const x = 90 + colIdx * 220 // Distribute columns horizontally

    nodeIndices.forEach((nodeIdx, i) => {
      // Distribute vertical positions evenly
      const y = count === 1 ? height / 2 : 70 + (i / (count - 1)) * (height - 140)
      nodePositions[nodeIdx] = { x, y }
    })
  })

  //  ANALYSIS & HEURISTICS 

  // Recovery Diversity metric calculation
  const calculateRecoveryDiversity = (): number => {
    if (graph.nodes.length === 0) return 0
    let nodesWithRedundancy = 0
    graph.nodes.forEach((n) => {
      const incomingEdges = graph.edges.filter((e) => e.target === n.index)
      // Node has redundant inputs if it has more than 1 inbound recovery/trust link
      // or if it's protected directly by hardware device fallbacks.
      const hasHardwareMfa = graph.edges.some(
        (e) => e.target === n.index && graph.nodes[e.source]?.node_type === 'PhysicalDevice'
      )
      if (incomingEdges.length > 1 || hasHardwareMfa) {
        nodesWithRedundancy++
      }
    })
    return Math.round((nodesWithRedundancy / graph.nodes.length) * 100)
  }

  // Generate dynamic remediation steps based on simulation details
  const getRemediationSteps = () => {
    const steps = []

    if (simReport) {
      // 1. High risk anchors
      graph.nodes.forEach((node) => {
        const risk = simReport.risks[node.index] || 0
        if (risk >= 0.7 && node.node_type === 'IdentityAnchor') {
          steps.push({
            id: `sec-${node.id}`,
            priority: 'CRITICAL',
            node: node.name,
            issue: `Identity anchor "${node.name}" exhibits a critical compromise vulnerability (${Math.round(risk * 100)}%).`,
            action: `Immediately protect this root identity with a hardware FIDO2 key (e.g., YubiKey) and remove SMS recovery backdoors.`,
          })
        }
      })

      // 2. SSO centralizations
      simReport.critical_nodes.slice(0, 2).forEach((idx) => {
        const node = graph.nodes[idx]
        if (node) {
          steps.push({
            id: `cent-${node.id}`,
            priority: 'HIGH',
            node: node.name,
            issue: `"${node.name}" acts as a single point of failure. Compromise propagates to downstream services.`,
            action: `Establish standalone encrypted passwords for downstream services instead of relying entirely on "${node.name}" SSO.`,
          })
        }
      })

      // 3. Circular Deadlocks
      simReport.cycles.forEach((cycle, index) => {
        const names = cycle.map((idx) => graph.nodes[idx]?.name || 'Unknown').join(' ⇄ ')
        steps.push({
          id: `cycle-${index}`,
          priority: 'CRITICAL',
          node: 'Ecosystem',
          issue: `Circular recovery deadlock identified: ${names}.`,
          action: `Break the dependency loop. Ensure that recovery for at least one account in this circle relies on an offline physical cold-backup seed rather than another online email.`,
        })
      })
    } else {
      // Baseline alerts
      const deadlocks = graph.edges.some((e1) =>
        graph.edges.some((e2) => e1.source === e2.target && e1.target === e2.source)
      )
      if (deadlocks) {
        steps.push({
          id: `base-cycle`,
          priority: 'CRITICAL',
          node: 'Ecosystem',
          issue: `Recovery cycle detected in baseline mapping.`,
          action: `Launch a simulation on the anchors to pinpoint which primary accounts will trigger circular recovery lockouts.`,
        })
      }

      steps.push({
        id: `base-info`,
        priority: 'INFO',
        node: 'Simulation',
        issue: `No active attack simulation is running.`,
        action: `Select any node on the graph and click "Simulate Root Compromise" to evaluate cascading failure blast radius.`,
      })
    }

    return steps
  }

  //  RENDER FUNCTIONS ─

  if (!isUnlocked) {
    return (
      <div className="continuum-gate">
        <div className="continuum-gate__card">
          <header className="continuum-gate__header">
            <div className="continuum-gate__shield">🛡️</div>
            <h1>Continuum</h1>
            <p>Digital Survivability Engineering Platform</p>
          </header>

          <form className="continuum-gate__form" onSubmit={handleUnlock}>
            <div className="form-group">
              <label htmlFor="passphrase">Local Vault Key</label>
              <div className="passphrase-container">
                <input
                  id="passphrase"
                  type={showPassphrase ? 'text' : 'password'}
                  placeholder="Enter vault passphrase…"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  disabled={isLoading}
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  className="btn-toggle-pass"
                  onClick={() => setShowPassphrase(!showPassphrase)}
                >
                  {showPassphrase ? '👁️' : '🔒'}
                </button>
              </div>
              <p className="field-hint">
                Argon2id key derivation & XChaCha20-Poly1305 database blob encryption occur entirely client-side.
              </p>
            </div>

            {errorMsg && <div className="gate-alert gate-alert--error">{errorMsg}</div>}
            {successMsg && <div className="gate-alert gate-alert--success">{successMsg}</div>}

            <button type="submit" className="btn btn--primary btn--block" disabled={isLoading}>
              {isLoading ? 'Decrypting Vault...' : 'Unlock Vault'}
            </button>
          </form>

          <footer className="continuum-gate__footer">
            Local-First • Zero-Knowledge • Deterministic Simulations
          </footer>
        </div>
      </div>
    )
  }

  const selectedNode = selectedNodeIndex !== null ? graph.nodes[selectedNodeIndex] : null
  const remediationSteps = getRemediationSteps()

  return (
    <div className="continuum-dashboard">
      {/*  TOP HEADER  */}
      <header className="continuum-dashboard__header">
        <div className="brand">
          <span className="brand-logo">🛡️</span>
          <div>
            <h1>Continuum</h1>
            <p className="brand-tagline">Digital Identity Resilience Console</p>
          </div>
        </div>

        <div className="actions">
          <button className="btn btn--secondary btn--sm" onClick={handleReset} title="Restore built-in sample topology">
            🔄 Reset Map
          </button>
          <button className="btn btn--warning btn--sm" onClick={handleClearGraph} title="Wipe sample data — extension will repopulate with your real accounts">
            🧹 Clear Sample Data
          </button>
          <button className="btn btn--danger btn--sm" onClick={handleLock}>
            🔒 Lock Vault
          </button>
        </div>
      </header>

      {/*  ALERTS AND NOTIFICATIONS  */}
      {errorMsg && (
        <div className="dashboard-alert dashboard-alert--error" onClick={() => setErrorMsg('')}>
          <span>⚠️ {errorMsg}</span>
          <button className="alert-close">&times;</button>
        </div>
      )}
      {successMsg && (
        <div className="dashboard-alert dashboard-alert--success" onClick={() => setSuccessMsg('')}>
          <span>✅ {successMsg}</span>
          <button className="alert-close">&times;</button>
        </div>
      )}

      {/*  METRICS GRID  */}
      <section className="metrics-grid">
        <div className="metric-card">
          <div className="metric-card__label">Cascading Blast Radius</div>
          <div className="metric-card__value" style={{ color: simReport ? (simReport.blast_radius > 0.5 ? '#f43f5e' : '#f59e0b') : '#e2e8f0' }}>
            {simReport ? `${Math.round(simReport.blast_radius * 100)}%` : '—'}
          </div>
          <div className="metric-card__footer">
            {simReport
              ? `${simReport.compromised_nodes.length} of ${graph.nodes.length} accounts collapsed`
              : 'Launch simulation to evaluate'}
          </div>
          <div className="metric-card__bar-bg">
            <div
              className="metric-card__bar-fill"
              style={{
                width: simReport ? `${simReport.blast_radius * 100}%` : '0%',
                backgroundColor: simReport && simReport.blast_radius > 0.5 ? '#f43f5e' : '#38bdf8',
              }}
            />
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-card__label">Circular Deadlocks</div>
          <div
            className="metric-card__value"
            style={{ color: (simReport?.cycles.length || 0) > 0 ? '#ef4444' : '#10b981' }}
          >
            {simReport ? simReport.cycles.length : graph.edges.some(e1 => graph.edges.some(e2 => e1.source === e2.target && e1.target === e2.source)) ? 'Loop Detected' : '0'}
          </div>
          <div className="metric-card__footer">
            {(simReport?.cycles.length || 0) > 0
              ? 'Circular lockouts will lock you out permanently'
              : 'No recursive dependencies found'}
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-card__label">Identity Centralization</div>
          <div className="metric-card__value">
            {simReport ? `${Math.round(simReport.centralization_index * 100)}%` : '—'}
          </div>
          <div className="metric-card__footer">
            Overdependence on a single root anchor
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-card__label">Recovery Redundancy</div>
          <div className="metric-card__value" style={{ color: '#10b981' }}>
            {calculateRecoveryDiversity()}%
          </div>
          <div className="metric-card__footer">
            Accounts with multi-channel backups
          </div>
        </div>
      </section>

      {/*  MAIN CONTENT WORKSPACE  */}
      <div className="workspace-layout">

        {/*  INTERACTIVE GRAPH SVG VIEW  */}
        <section className="graph-panel">
          <div className="panel-header">
            <h2>Identity Ecosystem Topology</h2>
            <div className="legend">
              <span style={{ color: '#38bdf8' }}>⚓ Anchor</span>
              <span style={{ color: '#10b981' }}>📱 Device</span>
              <span style={{ color: '#a855f7' }}>🔑 Provider</span>
              <span style={{ color: '#f59e0b' }}>💼 Service</span>
            </div>
            {simulatingNodeIndex !== null && (
              <button className="btn btn--sm btn--secondary" onClick={handleClearSimulation}>
                Reset Simulation
              </button>
            )}
          </div>

          <div
            ref={graphPaneRef}
            className="graph-canvas-container"
            onWheel={handleGraphWheel}
            onPointerDown={handleGraphPointerDown}
            onPointerMove={handleGraphPointerMove}
            onPointerUp={handleGraphPointerUp}
            onPointerCancel={handleGraphPointerUp}
            onDoubleClick={handleGraphDoubleClick}
          >
            {graph.nodes.length === 0 ? (
              <div className="empty-state">No nodes loaded. Reset the graph or create custom nodes.</div>
            ) : (
              <div
                className="graph-viewport"
                style={{
                  transform: `translate(${graphViewport.x}px, ${graphViewport.y}px) scale(${graphViewport.scale})`,
                }}
              >
                <svg className="graph-svg" width={width} height={height} viewBox={`0 0 ${width} ${height}`}>
                  <defs>
                    {/* Arrowhead markers */}
                    <marker
                      id="arrow"
                      viewBox="0 0 10 10"
                      refX="23"
                      refY="5"
                      markerWidth="6"
                      markerHeight="6"
                      orient="auto-start-reverse"
                    >
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
                    </marker>
                    <marker
                      id="arrow-compromised"
                      viewBox="0 0 10 10"
                      refX="23"
                      refY="5"
                      markerWidth="6"
                      markerHeight="6"
                      orient="auto-start-reverse"
                    >
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
                    </marker>
                  </defs>

                  {/* Vertical columns guidelines */}
                  {[0, 1, 2, 3].map((colIdx) => (
                    <line
                      key={`guide-${colIdx}`}
                      x1={90 + colIdx * 220}
                      y1={30}
                      x2={90 + colIdx * 220}
                      y2={height - 30}
                      stroke="#1e293b"
                      strokeWidth={1}
                      strokeDasharray="4,6"
                    />
                  ))}

                  {/* Render Edges */}
                  {graph.edges.map((edge, i) => {
                    const srcPos = nodePositions[edge.source]
                    const tgtPos = nodePositions[edge.target]
                    if (!srcPos || !tgtPos) return null

                    // Determine if this connection is compromised in the active simulation
                    const isCompromised =
                      simReport &&
                      (simReport.risks[edge.source] || 0) >= 0.4 &&
                      (simReport.risks[edge.target] || 0) >= 0.4

                    return (
                      <g key={`edge-${i}`}>
                        <path
                          d={`M ${srcPos.x} ${srcPos.y} L ${tgtPos.x} ${tgtPos.y}`}
                          stroke={isCompromised ? '#f43f5e' : '#334155'}
                          strokeWidth={isCompromised ? 2.5 : 1.5}
                          fill="none"
                          markerEnd={`url(#${isCompromised ? 'arrow-compromised' : 'arrow'})`}
                          className={isCompromised ? 'edge-compromised' : ''}
                        />
                        {/* Optional: Edge label on hover */}
                        <text
                          x={(srcPos.x + tgtPos.x) / 2}
                          y={(srcPos.y + tgtPos.y) / 2 - 6}
                          fill={isCompromised ? '#fda4af' : '#64748b'}
                          fontSize="9"
                          textAnchor="middle"
                          className="edge-label"
                        >
                          {Math.round(edge.propagation_weight * 100)}%
                        </text>
                      </g>
                    )
                  })}

                  {/* Render Nodes */}
                  {graph.nodes.map((node) => {
                    const pos = nodePositions[node.index]
                    if (!pos) return null

                    const typeColor = TYPE_DETAILS[node.node_type]?.color || '#cbd5e1'
                    const isSelected = selectedNodeIndex === node.index

                    // Risk indicators
                    const riskProb = simReport ? simReport.risks[node.index] || 0 : 0
                    const isCompromised = simReport && riskProb >= 0.4
                    const isRootSource = simulatingNodeIndex === node.index

                    let nodeGlowColor = 'rgba(148, 163, 184, 0.15)'
                    if (isSelected) {
                      nodeGlowColor = 'rgba(56, 189, 248, 0.4)'
                    }
                    if (simReport) {
                      if (isRootSource) {
                        nodeGlowColor = 'rgba(239, 68, 68, 0.8)'
                      } else if (isCompromised) {
                        nodeGlowColor = `rgba(244, 63, 94, ${0.4 + riskProb * 0.4})`
                      }
                    }

                    return (
                      <g
                        key={`node-${node.index}`}
                        className={`graph-node ${isSelected ? 'selected' : ''}`}
                        transform={`translate(${pos.x}, ${pos.y})`}
                        onClick={(e) => {
                          e.stopPropagation()
                          if (panRef.current.moved) return
                          setSelectedNodeIndex(node.index)
                        }}
                      >
                        {/* Glow circle */}
                        <circle r="28" fill={nodeGlowColor} className="glow-circle" />

                        {/* Main node boundary */}
                        <circle
                          r="20"
                          fill="#0b1329"
                          stroke={isRootSource ? '#ef4444' : isCompromised ? '#f43f5e' : isSelected ? '#38bdf8' : typeColor}
                          strokeWidth={isRootSource ? 3 : isSelected || isCompromised ? 2.5 : 1.5}
                        />

                        {/* Icon */}
                        <text y="5" textAnchor="middle" fontSize="16" fill="#e2e8f0" style={{ pointerEvents: 'none' }}>
                          {TYPE_DETAILS[node.node_type]?.icon}
                        </text>

                        {/* Name label */}
                        <text y="36" textAnchor="middle" fontSize="11" fontWeight="500" fill="#e2e8f0" className="node-text">
                          {node.name}
                        </text>

                        {/* Risk score pill */}
                        <g transform="translate(0, -25)">
                          <rect
                            x="-22"
                            y="-7"
                            width="44"
                            height="13"
                            rx="4"
                            fill={isRootSource ? '#ef4444' : isCompromised ? '#f43f5e' : '#1e293b'}
                            stroke={isRootSource || isCompromised ? 'none' : '#334155'}
                            strokeWidth="0.5"
                          />
                          <text textAnchor="middle" y="2.5" fontSize="8" fontWeight="700" fill="#ffffff">
                            {simReport
                              ? `${Math.round(riskProb * 100)}%`
                              : `${Math.round(node.base_vulnerability * 100)}%`}
                          </text>
                        </g>
                      </g>
                    )
                  })}
                </svg>
              </div>
            )}
          </div>
        </section>

        {/*  CONTROL PANEL & REMEDIATION PLAYBOOK  */}
        <section className="control-panel">

          {/*  SELECTED NODE CONTROL  */}
          <div className="control-card">
            <h3>Account Inspector</h3>
            {selectedNode ? (
              <div className="inspector-details">
                <div className="inspector-meta">
                  <span className="type-badge" style={{ backgroundColor: `${TYPE_DETAILS[selectedNode.node_type].color}22`, color: TYPE_DETAILS[selectedNode.node_type].color }}>
                    {TYPE_DETAILS[selectedNode.node_type].label}
                  </span>
                  <h4>{selectedNode.name}</h4>
                  <p className="node-id">System ID: <code>{selectedNode.id}</code></p>
                </div>

                <div className="inspector-stats">
                  <div className="inspector-stat">
                    <span>Base Vulnerability:</span>
                    <strong>{Math.round(selectedNode.base_vulnerability * 100)}%</strong>
                  </div>
                  {simReport && (
                    <div className="inspector-stat">
                      <span>Simulated Compromise:</span>
                      <strong style={{ color: (simReport.risks[selectedNode.index] || 0) >= 0.4 ? '#f43f5e' : '#10b981' }}>
                        {Math.round((simReport.risks[selectedNode.index] || 0) * 100)}%
                      </strong>
                    </div>
                  )}
                </div>

                <div className="inspector-actions">
                  <button
                    className="btn btn--danger btn--block"
                    onClick={() => handleRunSimulation(selectedNode.index)}
                    disabled={isLoading}
                  >
                    💥 Simulate Root Compromise
                  </button>
                </div>
              </div>
            ) : (
              <p className="empty-selection">Select an account node on the ecosystem map to inspect or simulate compromise.</p>
            )}
          </div>

          {/*  SECURITY REMEDIATION PLAN  */}
          <div className="control-card playbook-card">
            <h3>Survivability Remediation Playbook</h3>
            <div className="playbook-steps">
              {remediationSteps.map((step) => (
                <div key={step.id} className={`playbook-step playbook-step--${step.priority.toLowerCase()}`}>
                  <div className="playbook-step__header">
                    <span className="priority-tag">{step.priority}</span>
                    <span className="node-tag">{step.node}</span>
                  </div>
                  <p className="playbook-step__issue">{step.issue}</p>
                  <p className="playbook-step__action"><strong>Mitigation:</strong> {step.action}</p>
                </div>
              ))}
            </div>
          </div>

        </section>
      </div>

      {/*  CREATOR MODALS / CONTROLS (BOTTOM BAR)  */}
      <section className="creator-bar">

        {/* Node Creator */}
        <div className="creator-card">
          <h3>Create Account / Device</h3>
          <form className="creator-form" onSubmit={handleAddNode}>
            <div className="form-grid">
              <div className="form-group">
                <input
                  type="text"
                  placeholder="Unique ID (e.g. personal-gmail)"
                  value={newNodeId}
                  onChange={(e) => setNewNodeId(e.target.value)}
                />
              </div>
              <div className="form-group">
                <input
                  type="text"
                  placeholder="Display Name (e.g. Gmail)"
                  value={newNodeName}
                  onChange={(e) => setNewNodeName(e.target.value)}
                />
              </div>
              <div className="form-group">
                <select
                  value={newNodeType}
                  onChange={(e) => setNewNodeType(e.target.value as keyof typeof TYPE_DETAILS)}
                >
                  <option value="IdentityAnchor">Identity Anchor</option>
                  <option value="PhysicalDevice">Physical Device</option>
                  <option value="AuthProvider">Auth Provider / SSO</option>
                  <option value="TargetService">Target Service</option>
                </select>
              </div>
              <div className="form-group val-slider">
                <label>Base Vuln: {Math.round(newNodeVuln * 100)}%</label>
                <input
                  type="range"
                  min="0.0"
                  max="1.0"
                  step="0.05"
                  value={newNodeVuln}
                  onChange={(e) => setNewNodeVuln(Number(e.target.value))}
                />
              </div>
            </div>
            <button type="submit" className="btn btn--primary">Add Node</button>
          </form>
        </div>

        {/* Edge Creator */}
        <div className="creator-card">
          <h3>Establish Trust Link</h3>
          <form className="creator-form" onSubmit={handleAddEdge}>
            <div className="form-grid">
              <div className="form-group">
                <select
                  value={newEdgeSource}
                  onChange={(e) => setNewEdgeSource(Number(e.target.value))}
                >
                  <option value="-1">-- Select Source --</option>
                  {graph.nodes.map((n) => (
                    <option key={n.index} value={n.index}>
                      {n.name} ({TYPE_DETAILS[n.node_type].icon})
                    </option>
                  ))}
                </select>
              </div>

              <div className="form-group arrow-indicator">➡️</div>

              <div className="form-group">
                <select
                  value={newEdgeTarget}
                  onChange={(e) => setNewEdgeTarget(Number(e.target.value))}
                >
                  <option value="-1">-- Select Target --</option>
                  {graph.nodes.map((n) => (
                    <option key={n.index} value={n.index}>
                      {n.name} ({TYPE_DETAILS[n.node_type].icon})
                    </option>
                  ))}
                </select>
              </div>

              <div className="form-group">
                <select
                  value={newEdgeType}
                  onChange={(e) => setNewEdgeType(e.target.value as UIEdge['edge_type'])}
                >
                  <option value="RecoveryAuthority">Recovery Authority</option>
                  <option value="SsoTrust">SSO Trust</option>
                  <option value="AuthenticationDependency">Auth Dependency</option>
                  <option value="FallbackOwnership">Fallback Ownership</option>
                </select>
              </div>

              <div className="form-group val-slider">
                <label>Weight: {Math.round(newEdgeWeight * 100)}%</label>
                <input
                  type="range"
                  min="0.0"
                  max="1.0"
                  step="0.05"
                  value={newEdgeWeight}
                  onChange={(e) => setNewEdgeWeight(Number(e.target.value))}
                />
              </div>
            </div>
            <button type="submit" className="btn btn--primary">Add Connection</button>
          </form>
        </div>

      </section>
    </div>
  )
}
