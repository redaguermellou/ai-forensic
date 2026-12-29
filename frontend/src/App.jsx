import React, { useEffect, useState } from 'react';
import OverviewTab from './components/OverviewTab.jsx';
import AttackTreeTab from './components/AttackTreeTab.jsx';
import PlaybooksTab from './components/PlaybooksTab.jsx';
import CustodyTab from './components/CustodyTab.jsx';
import MalwareLabTab from './components/MalwareLabTab.jsx';
import CopilotTab from './components/CopilotTab.jsx';

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'tree', label: 'Attack Tree' },
  { id: 'playbooks', label: 'Playbooks & Reports' },
  { id: 'custody', label: 'Evidence & Custody' },
  { id: 'malware', label: 'Malware Lab' },
  { id: 'copilot', label: 'Ask AI' },
];

export default function App() {
  const [appState, setAppState] = useState(null);
  const [activeTab, setActiveTab] = useState('overview');
  const [loadingMsg, setLoadingMsg] = useState('Loading forensic workspace...');
  const [showFolderBar, setShowFolderBar] = useState(false);
  const [folderPath, setFolderPath] = useState('G:\\Output');

  async function runScan(url, options, msg) {
    setLoadingMsg(msg);
    try {
      const res = await fetch(url, options);
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Scan failed');
      setAppState(data);
    } catch (err) {
      alert(`Error: ${err.message}`);
    } finally {
      setLoadingMsg('');
    }
  }

  useEffect(() => {
    runScan('/api/state', { method: 'GET' }, 'Loading forensic workspace...');
  }, []);

  async function handleUploadLogs(e) {
    const files = e.target.files;
    if (!files || !files.length) return;
    const fd = new FormData();
    for (const f of files) fd.append('files', f);
    await runScan('/api/scan/upload', { method: 'POST', body: fd }, `Uploading & scanning ${files.length} log file(s)...`);
    e.target.value = '';
  }

  function handleFolderScan() {
    if (!folderPath.trim()) return;
    setShowFolderBar(false);
    runScan(
      '/api/scan/folder',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ folder_path: folderPath.trim() }),
      },
      `Scanning local folder: ${folderPath.trim()}...`
    );
  }

  const caseMeta = appState
    ? `${appState.case_id}  |  ${appState.is_demo ? 'Demo Sample' : 'Custom Evidence'}  |  ${appState.analysis_latency_ms} ms`
    : 'Loading case...';

  return (
    <>
      <header className="topbar">
        <div className="topbar-left">
          <div className="brand">
            <span className="brand-mark" />
            <span className="brand-name">AEGIS-DFIR</span>
            <span className="brand-badge">AIR-GAPPED</span>
          </div>
          <div className="case-meta">{caseMeta}</div>
        </div>

        <div className="topbar-actions">
          <button
            className="btn btn-secondary"
            onClick={() => runScan('/api/scan/demo', { method: 'POST' }, 'Scanning built-in demo attack case...')}
          >
            Demo Case
          </button>
          <button className="btn btn-secondary" onClick={() => setShowFolderBar((v) => !v)}>
            Scan Folder
          </button>
          <label className="btn btn-primary" htmlFor="evtx-upload-input">
            Upload Logs
          </label>
          <input id="evtx-upload-input" type="file" accept=".evtx,.json" multiple hidden onChange={handleUploadLogs} />
        </div>
      </header>

      {showFolderBar && (
        <div className="folder-bar">
          <input
            type="text"
            value={folderPath}
            onChange={(e) => setFolderPath(e.target.value)}
            placeholder="Enter local evidence folder path (e.g. G:\Output)"
          />
          <button className="btn btn-primary" onClick={handleFolderScan}>
            Run Scan
          </button>
          <button className="btn btn-ghost" onClick={() => setShowFolderBar(false)}>
            Cancel
          </button>
        </div>
      )}

      {loadingMsg && (
        <div className="loading-bar">
          <span className="spinner" />
          <span>{loadingMsg}</span>
        </div>
      )}

      <main className="container">
        <nav className="tabs">
          {TABS.map((t) => (
            <button
              key={t.id}
              className={`tab ${activeTab === t.id ? 'active' : ''}`}
              onClick={() => setActiveTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </nav>

        {activeTab === 'overview' && <OverviewTab appState={appState} />}
        {activeTab === 'tree' && <AttackTreeTab graph={appState?.graph} />}
        {activeTab === 'playbooks' && <PlaybooksTab playbooks={appState?.playbooks} />}
        {activeTab === 'custody' && (
          <CustodyTab
            custody={appState?.custody}
            onUpdateCustody={(nextCustody) => setAppState((prev) => (prev ? { ...prev, custody: nextCustody } : prev))}
          />
        )}
        {activeTab === 'malware' && <MalwareLabTab setLoadingMsg={setLoadingMsg} />}
        {activeTab === 'copilot' && <CopilotTab />}
      </main>
    </>
  );
}
