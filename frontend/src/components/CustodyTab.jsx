import React, { useState } from 'react';

export default function CustodyTab({ custody, onUpdateCustody }) {
  const [verifying, setVerifying] = useState(false);
  const c = custody || { all_verified: false, items: [] };

  async function handleVerify() {
    setVerifying(true);
    try {
      const res = await fetch('/api/custody/verify');
      const data = await res.json();
      onUpdateCustody(data);
    } catch (err) {
      alert(`Verification failed: ${err.message}`);
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h2>Chain of Custody &amp; Integrity Ledger</h2>
          <span className="hint">ISO/IEC 27037 dual SHA-256 + BLAKE3 cryptographic verification</span>
        </div>
        <button className="btn btn-secondary" onClick={handleVerify} disabled={verifying}>
          {verifying ? 'Verifying...' : 'Re-Verify Hashes'}
        </button>
      </div>

      <div className={`verdict-banner mb-16 ${c.all_verified ? 'clean' : 'critical'}`}>
        <span className={`pill ${c.all_verified ? 'CLEAR' : 'CRITICAL'}`}>
          {c.all_verified ? 'VERIFIED' : 'UNVERIFIED'}
        </span>
        <span>
          {c.all_verified
            ? `All ${c.items.length} evidence artifact(s) match their sealed SHA-256 and BLAKE3 digests.`
            : 'One or more evidence artifacts failed verification or none registered.'}
        </span>
      </div>

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Evidence File</th>
              <th>Size</th>
              <th>Read-Only</th>
              <th>SHA-256</th>
              <th>BLAKE3</th>
            </tr>
          </thead>
          <tbody>
            {(c.items || []).map((it, idx) => (
              <tr key={`${it.file}-${idx}`}>
                <td><strong>{it.file}</strong></td>
                <td className="mono-sm">{Number(it.size_bytes || 0).toLocaleString()} B</td>
                <td>
                  <span className={`pill ${it.read_only ? 'CLEAR' : 'MEDIUM'}`}>
                    {it.read_only ? 'READ-ONLY' : 'WRITABLE'}
                  </span>
                </td>
                <td className="mono-sm" title={it.sha256}>{(it.sha256 || '').slice(0, 18)}...</td>
                <td className="mono-sm" title={it.blake3}>{(it.blake3 || '').slice(0, 18)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
