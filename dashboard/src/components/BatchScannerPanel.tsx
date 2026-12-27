import { useMemo, useState } from 'react';
import type { ChangeEvent, CSSProperties } from 'react';
import type { BatchScoreResponse, ScoreResponse } from '../types';

const railStyle: CSSProperties = {
  display: 'grid',
  gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
  gap: '0.75rem 0',
  padding: '0.75rem 0',
  borderTop: '1px solid var(--border-hairline)',
  borderBottom: '1px solid var(--border-hairline)',
  marginBottom: '1rem',
};

const railCellStyle: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: '0.15rem',
  padding: '0 0.95rem',
  borderLeft: '1px solid var(--border-hairline)',
};

const railCellFirstStyle: CSSProperties = {
  ...railCellStyle,
  borderLeft: 'none',
  paddingLeft: 0,
};

const railLabelStyle: CSSProperties = {
  fontSize: '0.75rem',
  fontWeight: 600,
  letterSpacing: '0.02em',
  color: 'var(--ink-muted)',
};

const railValueStyle: CSSProperties = {
  fontSize: '1.5rem',
  fontWeight: 600,
  lineHeight: 1.2,
  color: 'var(--ink-primary)',
  fontVariantNumeric: 'tabular-nums',
};

const railSubStyle: CSSProperties = {
  fontSize: '0.75rem',
  color: 'var(--ink-muted)',
};

function AlertIcon() {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z" />
    </svg>
  );
}

interface Props {
  apiBaseUrl: string;
  onScored?: () => void;
}

interface BatchItem {
  message: string;
  sender_id: string | null;
}

interface ScoredRow {
  key: string;
  sender_id: string | null;
  message: string;
  result: ScoreResponse;
}

const SAMPLE_BATCH = [
  'HDFCBK | Your OTP for transaction of Rs. 2,499 on HDFC Bank card ending 4829 is 739104. Do not share with anyone.',
  'VM-KYCBNK | URGENT: Your KYC is expiring today. Update immediately at http://kyc-update.top/verify or your account will be blocked.',
  '+91-9876543210 | Dear customer, your UPI PIN has expired. Share your UPI PIN on call 9876543210 to reactivate your account.',
  'AMZNIN | Your acc0unt has been susp3nded. Ver1fy n0w at http://bit.ly/verify-acct to restore access.',
  'SBIINB | ALERT: Unauthorized login detected in your SBI account. Verify identity at http://sbi-secure-login.xyz',
  'PROMO | Flash Sale! Get 50% OFF on all shoes today only. Shop now at https://example.com/sale',
].join('\n');

type VerdictFilter = 'ALL' | 'BLOCK' | 'FLAG_REVIEW' | 'ALLOW';
const VERDICT_FILTERS: VerdictFilter[] = ['ALL', 'BLOCK', 'FLAG_REVIEW', 'ALLOW'];

function parseBatchInput(raw: string): BatchItem[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => {
      const match = line.match(/^([A-Za-z0-9._+-]{1,32})\s*\|\s*(.+)$/);
      if (match) {
        return { sender_id: match[1].trim(), message: match[2].trim() };
      }
      return { sender_id: null, message: line };
    });
}

function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      out.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  out.push(current);
  return out;
}

function parseCsvContent(content: string): BatchItem[] {
  const lines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length === 0) return [];

  const firstCells = parseCsvLine(lines[0]).map((c) => c.trim().toLowerCase());
  const hasHeader = firstCells.some((c) => c === 'message' || c === 'text' || c === 'sender' || c === 'sender_id');
  let senderIdx = -1;
  let messageIdx = -1;

  if (hasHeader) {
    senderIdx = firstCells.findIndex((c) => c === 'sender' || c === 'sender_id' || c === 'from');
    messageIdx = firstCells.findIndex((c) => c === 'message' || c === 'text' || c === 'body');
  }

  const dataLines = hasHeader ? lines.slice(1) : lines;
  const items: BatchItem[] = [];
  for (const line of dataLines) {
    const cells = parseCsvLine(line).map((c) => c.trim());
    if (cells.length === 0 || cells.every((c) => !c)) continue;
    if (senderIdx >= 0 && messageIdx >= 0) {
      items.push({
        sender_id: cells[senderIdx] || null,
        message: cells[messageIdx] || '',
      });
    } else if (cells.length >= 2) {
      items.push({ sender_id: cells[0] || null, message: cells.slice(1).join(',') });
    } else {
      items.push({ sender_id: null, message: cells[0] });
    }
  }
  return items.filter((item) => item.message.length > 0);
}

function deriveVerdict(result: ScoreResponse): 'ALLOW' | 'FLAG_REVIEW' | 'BLOCK' {
  if (result.verdict) return result.verdict;
  const pred = (result.prediction || '').toLowerCase();
  if (pred === 'scam') return 'BLOCK';
  if (pred === 'spam') return 'FLAG_REVIEW';
  return 'ALLOW';
}

function deriveRiskScore(result: ScoreResponse): number {
  if (typeof result.risk_score === 'number') return result.risk_score;
  const probs = result.probabilities || { legit: 0, spam: 0, scam: 0 };
  return Math.round(((probs.scam || 0) * 0.75 + (probs.spam || 0) * 0.25) * 100);
}

function verdictBadgeClass(verdict: string): string {
  switch (verdict) {
    case 'BLOCK':
      return 'badge-scam';
    case 'FLAG_REVIEW':
      return 'badge-spam';
    case 'ALLOW':
      return 'badge-legit';
    default:
      return 'badge-default';
  }
}

function predictionBadgeClass(prediction: string): string {
  switch (prediction.toLowerCase()) {
    case 'legit':
      return 'badge-legit';
    case 'spam':
      return 'badge-spam';
    case 'scam':
      return 'badge-scam';
    default:
      return 'badge-default';
  }
}

function csvEscape(value: string | number | null | undefined): string {
  const text = value === null || value === undefined ? '' : String(value);
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

async function readFileText(file: File): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('Failed to read file'));
    reader.readAsText(file);
  });
}

export function BatchScannerPanel({ apiBaseUrl, onScored }: Props) {
  const [inputText, setInputText] = useState<string>('');
  const [rows, setRows] = useState<ScoredRow[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('ALL');
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);

  const stats = useMemo(() => {
    const counts: Record<'BLOCK' | 'FLAG_REVIEW' | 'ALLOW', number> = {
      BLOCK: 0,
      FLAG_REVIEW: 0,
      ALLOW: 0,
    };
    let latencySum = 0;
    for (const row of rows) {
      counts[deriveVerdict(row.result)] += 1;
      latencySum += row.result.latency_ms || 0;
    }
    const avgLatency = rows.length > 0 ? latencySum / rows.length : 0;
    return {
      total: rows.length,
      counts,
      avgLatency,
    };
  }, [rows]);

  const filteredRows = useMemo(() => {
    if (verdictFilter === 'ALL') return rows;
    return rows.filter((row) => deriveVerdict(row.result) === verdictFilter);
  }, [rows, verdictFilter]);

  const scoreItems = async (items: BatchItem[], statusMessage?: string) => {
    if (items.length === 0) {
      setError('Enter at least one message to scan.');
      return;
    }
    setLoading(true);
    setError(null);
    setUploadStatus(statusMessage ?? null);
    try {
      const response = await fetch(`${apiBaseUrl}/score/batch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ items }),
      });
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(
          (errorData as { detail?: string }).detail ||
            `HTTP Error ${response.status}: ${response.statusText}`
        );
      }
      const data = (await response.json()) as BatchScoreResponse;
      const results = Array.isArray(data.results) ? data.results : [];
      const scored: ScoredRow[] = results.map((result, index) => {
        const item = items[index] || { message: '', sender_id: null };
        return {
          key: `${index}-${result.audit_id ?? Math.random().toString(36).slice(2, 8)}`,
          sender_id: result.sender_analysis?.raw_sender ?? item.sender_id,
          message: result.redacted_message ?? item.message,
          result,
        };
      });
      setRows(scored);
      setVerdictFilter('ALL');
      onScored?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to score batch');
    } finally {
      setLoading(false);
    }
  };

  const handleBatchSubmit = async () => {
    const items = parseBatchInput(inputText);
    await scoreItems(items);
  };

  const handleFileUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setError(null);
    try {
      const content = await readFileText(file);
      const items = parseCsvContent(content);
      if (items.length === 0) {
        setError('No messages found in the uploaded file.');
        return;
      }
      setInputText(
        items
          .map((item) => (item.sender_id ? `${item.sender_id} | ${item.message}` : item.message))
          .join('\n')
      );
      await scoreItems(items, `Scored ${items.length} message(s) from ${file.name}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to read uploaded file');
    } finally {
      event.target.value = '';
    }
  };

  const handleExportCsv = () => {
    if (rows.length === 0) return;
    const header = [
      'sender_id',
      'message',
      'verdict',
      'prediction',
      'risk_score',
      'category',
      'top_signals',
      'latency_ms',
    ];
    const lines = rows.map((row) => {
      const result = row.result;
      const signals =
        result.signal_details && result.signal_details.length > 0
          ? result.signal_details.map((s) => s.id || s.label)
          : result.top_signals || [];
      return [
        csvEscape(row.sender_id ?? ''),
        csvEscape(row.message),
        csvEscape(deriveVerdict(result)),
        csvEscape(result.prediction),
        csvEscape(deriveRiskScore(result)),
        csvEscape(result.scam_category ?? ''),
        csvEscape(signals.join('; ')),
        csvEscape(result.latency_ms.toFixed(2)),
      ].join(',');
    });
    const csv = [header.join(','), ...lines].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    if (typeof URL.createObjectURL === 'function') {
      const url = URL.createObjectURL(blob);
      link.href = url;
      link.download = `cipher_batch_results_${Date.now()}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } else {
      link.href = `data:text/csv;charset=utf-8,${encodeURIComponent(csv)}`;
      link.download = `cipher_batch_results_${Date.now()}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
    }
  };

  return (
    <div className="card" data-testid="batch-scanner-panel">
      <h2 className="card-title">Batch Message Scanner</h2>
      <p className="card-subtitle">
        Paste one message per line or use <code>SENDER_ID | message</code> format to score a batch
        through the Cipher hybrid engine.
      </p>

      <div className="presets-container" style={{ marginBottom: '0.75rem' }}>
        <span className="presets-label" style={{ color: 'var(--ink-secondary)' }}>
          Batch tools
        </span>
        <div className="presets-buttons">
          <button
            type="button"
            className="preset-btn"
            onClick={() => setInputText(SAMPLE_BATCH)}
            data-testid="batch-load-sample"
          >
            Load Sample Batch
          </button>
          <label
            className="preset-btn"
            style={{ display: 'inline-flex', alignItems: 'center', cursor: 'pointer' }}
          >
            Upload CSV
            <input
              type="file"
              accept=".csv,.txt"
              onChange={handleFileUpload}
              data-testid="batch-file-upload"
              style={{ display: 'none' }}
            />
          </label>
          <button
            type="button"
            className="preset-btn"
            onClick={handleExportCsv}
            disabled={rows.length === 0}
            data-testid="batch-export-csv"
          >
            Export Results CSV
          </button>
        </div>
      </div>

      <div className="test-live-form" style={{ marginBottom: '1rem' }}>
        <textarea
          className="test-live-textarea"
          rows={6}
          value={inputText}
          onChange={(e) => setInputText(e.target.value)}
          placeholder={'HDFCBK | Your OTP is 482910...\nURGENT: Verify your KYC at http://kyc-update.top'}
          data-testid="batch-input"
        />
        <div className="form-actions" style={{ gap: '0.75rem', alignItems: 'center' }}>
          {uploadStatus && (
            <span style={{ color: 'var(--ink-muted)', fontSize: '0.85rem' }}>{uploadStatus}</span>
          )}
          <button
            type="button"
            className="submit-btn"
            onClick={handleBatchSubmit}
            disabled={loading || !inputText.trim()}
            data-testid="batch-submit"
          >
            {loading ? (
              <span className="btn-loading">
                <span className="spinner-sm"></span> Scanning...
              </span>
            ) : (
              'Scan Batch'
            )}
          </button>
        </div>
      </div>

      {error && (
        <div
          className="live-error-box"
          style={{
            marginBottom: '1rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
          }}
          data-testid="batch-error"
        >
          <AlertIcon /> {error}
        </div>
      )}

      {rows.length > 0 && (
        <>
          <div style={railStyle}>
            <div data-testid="batch-kpi-total" style={railCellFirstStyle}>
              <span style={railLabelStyle}>Total Scored</span>
              <span style={railValueStyle}>{stats.total}</span>
              <span style={railSubStyle}>Messages evaluated</span>
            </div>
            <div data-testid="batch-kpi-block" style={railCellStyle}>
              <span style={railLabelStyle}>BLOCK</span>
              <span style={{ ...railValueStyle, color: 'var(--block-fg)' }}>
                {stats.counts.BLOCK}
              </span>
              <span style={railSubStyle}>High-risk / scam</span>
            </div>
            <div data-testid="batch-kpi-review" style={railCellStyle}>
              <span style={railLabelStyle}>FLAG_REVIEW</span>
              <span style={{ ...railValueStyle, color: 'var(--review-fg)' }}>
                {stats.counts.FLAG_REVIEW}
              </span>
              <span style={railSubStyle}>Needs analyst review</span>
            </div>
            <div data-testid="batch-kpi-allow" style={railCellStyle}>
              <span style={railLabelStyle}>ALLOW</span>
              <span style={{ ...railValueStyle, color: 'var(--allow-fg)' }}>
                {stats.counts.ALLOW}
              </span>
              <span style={railSubStyle}>Safe / legitimate</span>
            </div>
            <div data-testid="batch-kpi-latency" style={railCellStyle}>
              <span style={railLabelStyle}>Avg Latency</span>
              <span style={{ ...railValueStyle, color: 'var(--ink-primary)' }}>
                {stats.avgLatency.toFixed(2)} ms
              </span>
              <span style={railSubStyle}>Per message</span>
            </div>
          </div>

          <div className="presets-container" style={{ marginBottom: '0.75rem' }}>
            <span className="presets-label" style={{ color: 'var(--ink-secondary)' }}>
              Filter verdict
            </span>
            <div className="presets-buttons">
              {VERDICT_FILTERS.map((filter) => {
                const active = verdictFilter === filter;
                return (
                  <button
                    key={filter}
                    type="button"
                    className="preset-btn"
                    onClick={() => setVerdictFilter(filter)}
                    style={
                      active
                        ? {
                            backgroundColor: 'var(--accent-soft)',
                            borderColor: 'var(--accent-border)',
                            color: 'var(--accent)',
                          }
                        : undefined
                    }
                    data-testid={`batch-filter-${filter}`}
                  >
                    {filter}
                  </button>
                );
              })}
            </div>
          </div>

          <div
            className="table-container"
            style={{ maxHeight: '420px', overflowY: 'auto', fontVariantNumeric: 'tabular-nums' }}
          >
            <table className="metrics-table">
              <thead>
                <tr>
                  <th>Sender</th>
                  <th>PII-Redacted Message</th>
                  <th>Verdict</th>
                  <th>Prediction</th>
                  <th>Risk Score</th>
                  <th>Category</th>
                  <th>Top Signals</th>
                </tr>
              </thead>
              <tbody>
                {filteredRows.length === 0 ? (
                  <tr>
                    <td colSpan={7} style={{ color: 'var(--ink-muted)' }}>
                      No results match this verdict filter.
                    </td>
                  </tr>
                ) : (
                  filteredRows.map((row) => {
                    const result = row.result;
                    const verdict = deriveVerdict(result);
                    const signals =
                      result.signal_details && result.signal_details.length > 0
                        ? result.signal_details.map((s) => s.label || s.id)
                        : result.top_signals || [];
                    return (
                      <tr key={row.key}>
                        <td className="font-semibold">
                          {row.sender_id ? <code>{row.sender_id}</code> : '—'}
                        </td>
                        <td style={{ maxWidth: '320px', color: 'var(--ink-primary)' }}>
                          {row.message}
                        </td>
                        <td>
                          <span className={`prediction-badge ${verdictBadgeClass(verdict)}`}>
                            {verdict}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`prediction-badge ${predictionBadgeClass(result.prediction)}`}
                          >
                            {result.prediction.toUpperCase()}
                          </span>
                        </td>
                        <td className="font-bold" style={{ color: 'var(--ink-primary)' }}>
                          {deriveRiskScore(result).toFixed(0)}
                        </td>
                        <td>{result.scam_category || '—'}</td>
                        <td style={{ fontSize: '0.8rem', color: 'var(--ink-muted)' }}>
                          {signals.length > 0 ? signals.slice(0, 3).join(', ') : '—'}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
