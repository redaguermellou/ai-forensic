import React, { useEffect, useMemo, useState } from 'react';

const SEV_COLOR = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  BENIGN: '#10b981',
};

export default function OverviewTab({ appState }) {
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [sevFilter, setSevFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [xaiData, setXaiData] = useState(null);
  const [xaiLoading, setXaiLoading] = useState(false);

  const events = appState?.events || [];

  useEffect(() => {
    setSelectedIdx(0);
  }, [appState?.case_id, events.length]);

  useEffect(() => {
    if (!events.length || selectedIdx < 0 || selectedIdx >= events.length) {
      setXaiData(null);
      return;
    }
    let cancelled = false;
    setXaiLoading(true);
    fetch('/api/xai/explain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event_index: selectedIdx }),
    })
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((data) => {
        if (!cancelled) setXaiData(data);
      })
      .catch(() => {
        if (!cancelled) setXaiData(null);
      })
      .finally(() => {
        if (!cancelled) setXaiLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [appState, selectedIdx, events.length]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events
      .map((ev, origIdx) => ({ ev, origIdx }))
      .filter(({ ev }) => {
        if (sevFilter !== 'ALL' && ev.severity !== sevFilter) return false;
        if (q) {
          const hay = `${ev.image_name} ${ev.pid} ${ev.command_line}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
  }, [events, sevFilter, search]);

  if (!appState) return null;

  let bannerCls = 'clean';
  let bannerTag = 'CLEAR';
  let bannerMsg = `${appState.total_events} events scanned with no high-severity threats detected.`;
  if (appState.critical_alerts > 0) {
    bannerCls = 'critical';
    bannerTag = 'CRITICAL';
    bannerMsg = `${appState.critical_alerts} critical and ${appState.high_alerts} high-risk process anomalies detected across ${appState.total_events} events. Immediate containment recommended.`;
  } else if (appState.high_alerts > 0) {
    bannerCls = 'high';
    bannerTag = 'HIGH';
    bannerMsg = `${appState.high_alerts} suspicious processes flagged across ${appState.total_events} events.`;
  } else if (appState.medium_alerts > 0) {
    bannerCls = 'medium';
    bannerTag = 'MEDIUM';
    bannerMsg = `${appState.medium_alerts} unusual events observed; no critical threats.`;
  }

  const selectedEvent = events[selectedIdx];
  const attrs = xaiData?.attributions || [];
  const maxAbs = Math.max(...attrs.map((a) => Math.abs(a.shapley_value || 0)), 0.01);

  return (
    <section>
      <div className={`verdict-banner ${bannerCls}`}>
        <span className={`pill ${bannerTag}`}>{bannerTag}</span>
        <span>{bannerMsg}</span>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Events Scanned</div>
          <div className="kpi-value">{appState.total_events}</div>
        </div>
        <div className="kpi-card kpi-critical">
          <div className="kpi-label">Critical Alerts</div>
          <div className="kpi-value text-critical">{appState.critical_alerts}</div>
        </div>
        <div className="kpi-card kpi-high">
          <div className="kpi-label">High-Risk Alerts</div>
          <div className="kpi-value text-high">{appState.high_alerts}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Memory Injections</div>
          <div className="kpi-value">{appState.memory_injections}</div>
        </div>
      </div>

      {appState.mitre_tactics?.length > 0 && (
        <div className="tactics-bar">
          <span className="tactics-label">MITRE ATT&amp;CK</span>
          <div className="tactics-pills">
            {appState.mitre_tactics.map((t) => (
              <span key={t} className="tactic-tag">{t}</span>
            ))}
          </div>
        </div>
      )}

      <div className="split-layout">
        <div className="card">
          <div className="card-header">
            <h2>Flagged Processes</h2>
            <div className="table-controls">
              <div className="filter-group">
                {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'BENIGN'].map((sev) => (
                  <button
                    key={sev}
                    className={`filter-btn ${sevFilter === sev ? 'active' : ''}`}
                    onClick={() => setSevFilter(sev)}
                  >
                    {sev === 'ALL' ? 'All' : sev === 'BENIGN' ? 'Normal' : sev.charAt(0) + sev.slice(1).toLowerCase()}
                  </button>
                ))}
              </div>
              <input
                type="text"
                className="search-input"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter process, PID, cmd..."
              />
            </div>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>Process</th>
                  <th>PID</th>
                  <th>Command Line</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="muted">No matching processes.</td>
                  </tr>
                ) : (
                  filtered.slice(0, 60).map(({ ev, origIdx }) => {
                    const riskPct = Math.round((ev.risk_score || 0) * 100);
                    return (
                      <tr
                        key={`${ev.pid}-${ev.event_record_id}-${origIdx}`}
                        className={origIdx === selectedIdx ? 'selected' : ''}
                        onClick={() => setSelectedIdx(origIdx)}
                      >
                        <td><span className={`pill ${ev.severity}`}>{ev.severity}</span></td>
                        <td>
                          <div className="risk-bar-wrap">
                            <div className="risk-track">
                              <div className="risk-fill" style={{ width: `${riskPct}%`, background: SEV_COLOR[ev.severity] || '#10b981' }} />
                            </div>
                            <span className="mono-sm">{riskPct}%</span>
                          </div>
                        </td>
                        <td><strong>{ev.image_name}</strong></td>
                        <td className="mono-sm">{ev.pid}</td>
                        <td className="cmd-cell" title={ev.command_line}>{ev.command_line}</td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2>Process Inspector</h2>
            <span className="mono-sm">
              {selectedEvent ? `PID ${selectedEvent.pid} · EventRecordID ${selectedEvent.event_record_id ?? 'N/A'}` : 'Select a process'}
            </span>
          </div>
          <div className="inspector-body">
            {!selectedEvent ? (
              <p className="muted">Select a process from the table to inspect its command line and SHAP attribution.</p>
            ) : (
              <>
                <div>
                  <span className={`pill ${selectedEvent.severity}`}>{selectedEvent.severity}</span>
                  <span className="mono-sm" style={{ marginLeft: 8 }}>
                    Risk: {Math.round((selectedEvent.risk_score || 0) * 100)}%
                  </span>
                </div>
                <pre>{selectedEvent.command_line}</pre>
                <div className="mono-sm" style={{ marginBottom: 12 }}>
                  User: {selectedEvent.user} | Parent: {selectedEvent.parent_image_name || 'N/A'} (PPID {selectedEvent.ppid})
                </div>

                {xaiLoading ? (
                  <span className="muted">Computing SHAP feature attribution...</span>
                ) : attrs.length > 0 ? (
                  <div>
                    <div style={{ fontWeight: 600, marginBottom: 6, fontSize: '12.5px' }}>
                      Why Flagged (SHAP Attribution)
                    </div>
                    {attrs.map((a, i) => {
                      const sv = Number(a.shapley_value || 0);
                      const pos = sv > 0;
                      const pct = Math.min(100, Math.round((Math.abs(sv) / maxAbs) * 100));
                      return (
                        <div className="shap-item" key={`${a.feature}-${i}`}>
                          <div className="shap-top">
                            <span>{a.evidence_description || a.feature}</span>
                            <span className={`attr-score ${pos ? 'attr-pos' : 'attr-neg'}`}>
                              {pos ? '+' : ''}{sv.toFixed(3)}
                            </span>
                          </div>
                          <div className="shap-track">
                            <div className={pos ? 'shap-fill-pos' : 'shap-fill-neg'} style={{ width: `${pct}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <span className="muted">SHAP attribution unavailable for this event.</span>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
