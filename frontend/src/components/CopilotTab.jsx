import React, { useState } from 'react';

const QUICK_PROMPTS = [
  { label: 'Top threats', q: 'What are the top threats in this case?' },
  { label: 'Log tampering?', q: 'Was wevtutil or event log clearing detected?' },
  { label: 'Memory injections & C2?', q: 'Were any volatile memory RWX injections or network C2 sockets found?' },
  { label: 'Amcache & Prefetch', q: 'Show suspicious Amcache and Prefetch findings' },
];

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatSimpleMarkdown(text) {
  return escapeHtml(text)
    .replace(/^### (.+)$/gm, "<h4 style='margin:10px 0 4px;color:#38bdf8;'>$1</h4>")
    .replace(/^## (.+)$/gm, "<h3 style='margin:12px 0 6px;color:#f0f6fc;'>$1</h3>")
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\n/g, '<br>');
}

export default function CopilotTab() {
  const [query, setQuery] = useState('');
  const [answer, setAnswer] = useState('');
  const [asking, setAsking] = useState(false);

  async function askCopilot(qText) {
    const trimmed = qText.trim();
    if (!trimmed) return;
    setAsking(true);
    try {
      const res = await fetch('/api/copilot/ask', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: trimmed }),
      });
      const data = await res.json();
      setAnswer(data.answer || 'No response.');
    } catch (err) {
      setAnswer(`Error: ${err.message}`);
    } finally {
      setAsking(false);
    }
  }

  return (
    <div className="card">
      <div className="card-header">
        <h2>Ask the Forensic Investigator</h2>
        <span className="hint">Backed by 351 MITRE ATT&amp;CK RAG techniques + active case telemetry</span>
      </div>

      <div className="quick-prompts">
        {QUICK_PROMPTS.map((item) => (
          <button
            key={item.label}
            className="chip"
            onClick={() => {
              setQuery(item.q);
              askCopilot(item.q);
            }}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div className="copilot-input-row">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && askCopilot(query)}
          placeholder="Ask a question about this case (e.g. Explain PID 4112)..."
        />
        <button className="btn btn-primary" onClick={() => askCopilot(query)} disabled={asking}>
          {asking ? 'Asking...' : 'Ask'}
        </button>
      </div>

      <div className="copilot-answer">
        {asking ? (
          <span className="muted">Querying forensic RAG &amp; telemetry...</span>
        ) : answer ? (
          <div dangerouslySetInnerHTML={{ __html: formatSimpleMarkdown(answer) }} />
        ) : (
          <p className="muted" style={{ margin: 0 }}>
            Select a quick question above or type your own question.
          </p>
        )}
      </div>
    </div>
  );
}
