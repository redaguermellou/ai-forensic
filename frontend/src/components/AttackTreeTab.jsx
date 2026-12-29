import React, { useMemo, useState } from 'react';

const SEV_COLOR = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  BENIGN: '#10b981',
};

export default function AttackTreeTab({ graph }) {
  const [zoom, setZoom] = useState(1.0);
  const [selectedNode, setSelectedNode] = useState(null);

  const layout = useMemo(() => {
    const nodes = graph?.nodes || [];
    const edges = graph?.edges || [];
    if (!nodes.length) return { nodes: [], edges: [], pos: new Map(), width: 900, height: 420 };

    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    const inDegree = new Map(nodes.map((n) => [n.id, 0]));
    const children = new Map(nodes.map((n) => [n.id, []]));

    edges.forEach((e) => {
      if (nodeMap.has(e.source) && nodeMap.has(e.target)) {
        children.get(e.source).push(e.target);
        inDegree.set(e.target, (inDegree.get(e.target) || 0) + 1);
      }
    });

    const levels = [];
    const visited = new Set();
    let queue = nodes.filter((n) => inDegree.get(n.id) === 0).map((n) => n.id);
    if (!queue.length) queue = [nodes[0].id];

    while (queue.length) {
      levels.push(queue);
      queue.forEach((id) => visited.add(id));
      const next = [];
      queue.forEach((id) => {
        (children.get(id) || []).forEach((cid) => {
          if (!visited.has(cid) && !next.includes(cid)) next.push(cid);
        });
      });
      queue = next;
    }

    const leftovers = nodes.filter((n) => !visited.has(n.id)).map((n) => n.id);
    if (leftovers.length) levels.push(leftovers);

    const colW = 225;
    const rowH = 72;
    const width = Math.max(920, levels.length * colW + 80);
    const maxRows = Math.max(...levels.map((l) => l.length), 1);
    const height = Math.max(440, maxRows * rowH + 60);

    const pos = new Map();
    levels.forEach((lvl, li) => {
      lvl.forEach((id, ri) => {
        pos.set(id, { x: 40 + li * colW, y: 36 + ri * rowH });
      });
    });

    return { nodes, edges, pos, width, height };
  }, [graph]);

  return (
    <div className="card">
      <div className="card-header">
        <h2>Process Execution Graph</h2>
        <div className="graph-toolbar">
          <div className="legend">
            <span><span className="dot critical" /> Critical</span>
            <span><span className="dot high" /> High</span>
            <span><span className="dot medium" /> Medium</span>
            <span><span className="dot benign" /> Normal</span>
          </div>
          <div className="zoom-controls">
            <button className="btn btn-ghost btn-sm" onClick={() => setZoom((z) => Math.max(0.55, z - 0.15))}>-</button>
            <button className="btn btn-ghost btn-sm" onClick={() => setZoom(1.0)}>{Math.round(zoom * 100)}%</button>
            <button className="btn btn-ghost btn-sm" onClick={() => setZoom((z) => Math.min(1.6, z + 0.15))}>+</button>
          </div>
        </div>
      </div>

      <div className="graph-wrap">
        <svg
          width={layout.width}
          height={layout.height}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          style={{ transform: `scale(${zoom})`, transformOrigin: 'top left' }}
        >
          {layout.nodes.length === 0 ? (
            <text x="20" y="36" fill="#8b949e" fontSize="13">No process graph data available.</text>
          ) : (
            <>
              {layout.edges.map((e, idx) => {
                const p1 = layout.pos.get(e.source);
                const p2 = layout.pos.get(e.target);
                if (!p1 || !p2) return null;
                const x1 = p1.x + 156;
                const y1 = p1.y + 21;
                const x2 = p2.x;
                const y2 = p2.y + 21;
                const mx = (x1 + x2) / 2;
                const isInj = e.edge_type === 'inject';
                return (
                  <path
                    key={`${e.source}-${e.target}-${idx}`}
                    d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    stroke={isInj ? '#ef4444' : '#334155'}
                    strokeWidth={isInj ? 2 : 1.5}
                    strokeDasharray={isInj ? '4 3' : undefined}
                  />
                );
              })}

              {layout.nodes.map((n) => {
                const p = layout.pos.get(n.id);
                if (!p) return null;
                const color = SEV_COLOR[n.severity] || '#10b981';
                return (
                  <g key={n.id} style={{ cursor: 'pointer' }} onClick={() => setSelectedNode(n)}>
                    <rect
                      x={p.x}
                      y={p.y}
                      width={156}
                      height={42}
                      rx={5}
                      fill="#101620"
                      stroke={color}
                      strokeWidth={1.6}
                    />
                    <text x={p.x + 10} y={p.y + 18} fill="#f0f6fc" fontSize="12" fontWeight="600">
                      {n.label.slice(0, 19)}
                    </text>
                    <text x={p.x + 10} y={p.y + 33} fill="#8b949e" fontSize="10.5" fontFamily="JetBrains Mono, monospace">
                      PID {n.pid} · {Math.round(n.risk_score * 100)}%
                    </text>
                  </g>
                );
              })}
            </>
          )}
        </svg>
      </div>

      <div className="graph-detail">
        {!selectedNode ? (
          <span className="muted">Click any node in the graph to inspect its process details.</span>
        ) : (
          <>
            <span className={`pill ${selectedNode.severity}`}>{selectedNode.severity}</span>
            <strong style={{ marginLeft: 8 }}>{selectedNode.label}</strong>
            <span className="mono-sm" style={{ marginLeft: 8 }}>
              PID {selectedNode.pid} | PPID {selectedNode.ppid} | Risk {Math.round(selectedNode.risk_score * 100)}%
            </span>
            <div className="mono-sm" style={{ marginTop: 6 }}>
              {selectedNode.command_line || 'No command line'}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
