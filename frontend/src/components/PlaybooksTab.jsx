import React from 'react';

const PHASES = [
  ['1_preparation', '1. Preparation & Preservation'],
  ['2_identification', '2. Identification & Scoping'],
  ['3_containment', '3. Containment'],
  ['4_eradication', '4. Eradication'],
  ['5_recovery', '5. Recovery & Hardening'],
];

export default function PlaybooksTab({ playbooks }) {
  const list = playbooks || [];

  return (
    <div>
      <div className="card mb-16">
        <div className="card-header">
          <h2>Export Investigation Reports</h2>
          <span className="hint">Generate audit-ready deliverables for responders &amp; leadership</span>
        </div>
        <div className="btn-row">
          <a className="btn btn-primary" href="/api/report/html" target="_blank" rel="noreferrer">
            Executive Report (HTML / Print PDF)
          </a>
          <a className="btn btn-secondary" href="/api/report/md">Forensic Report (.md)</a>
          <a className="btn btn-secondary" href="/api/report/playbooks_md">Playbook Runbook (.md)</a>
          <a className="btn btn-secondary" href="/api/report/json">SIEM / SOAR Bundle (.json)</a>
        </div>
      </div>

      <div className="stack">
        {list.length === 0 ? (
          <div className="card muted">No incident response playbooks triggered.</div>
        ) : (
          list.map((pb) => (
            <div className="card" key={pb.playbook_id}>
              <div className="card-header">
                <h2>[{pb.playbook_id}] {pb.title}</h2>
                <span className="mono-sm">
                  {pb.priority} · {(pb.mitre_ids || []).join(', ')}
                </span>
              </div>
              <div className="muted" style={{ fontSize: '12.5px', marginBottom: 8 }}>
                Trigger: {pb.trigger_summary}
              </div>
              {PHASES.map(([key, label]) => {
                const steps = pb.phases?.[key] || [];
                if (!steps.length) return null;
                return (
                  <div className="pb-phase" key={key}>
                    <h4>{label}</h4>
                    {steps.map((s, idx) => (
                      <label className="pb-step" key={`${key}-${idx}`}>
                        <input type="checkbox" />
                        <span>{s}</span>
                      </label>
                    ))}
                  </div>
                );
              })}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
