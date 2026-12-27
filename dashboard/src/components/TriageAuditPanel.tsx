import { useEffect, useState } from 'react';
import type { AuditEntry } from '../types';

interface Props {
  apiBaseUrl: string;
  refreshKey?: number;
  onFeedbackSubmitted?: () => void;
}

type TriageView = 'queue' | 'audit';
type CorrectLabel = 'legit' | 'spam' | 'scam';
type VerdictValue = 'ALL' | 'BLOCK' | 'FLAG_REVIEW' | 'ALLOW';

const VERDICT_OPTIONS: VerdictValue[] = ['ALL', 'BLOCK', 'FLAG_REVIEW', 'ALLOW'];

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

function formatTimestamp(value: string): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

function extractItems(data: unknown): { items: AuditEntry[]; total: number } {
  if (Array.isArray(data)) {
    return { items: data as AuditEntry[], total: data.length };
  }
  if (data && typeof data === 'object') {
    const obj = data as { items?: AuditEntry[]; total?: number };
    const items = Array.isArray(obj.items) ? obj.items : [];
    return { items, total: typeof obj.total === 'number' ? obj.total : items.length };
  }
  return { items: [], total: 0 };
}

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

export function TriageAuditPanel({
  apiBaseUrl,
  refreshKey = 0,
  onFeedbackSubmitted,
}: Props) {
  const [view, setView] = useState<TriageView>('queue');
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState<string>('');
  const [verdictFilter, setVerdictFilter] = useState<VerdictValue>('ALL');
  const [reloadToken, setReloadToken] = useState<number>(0);
  const [pendingId, setPendingId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const loadEntries = async () => {
      setLoading(true);
      setError(null);
      try {
        let url: string;
        if (view === 'queue') {
          url = `${apiBaseUrl}/review-queue`;
        } else {
          const params = new URLSearchParams();
          if (verdictFilter !== 'ALL') params.set('verdict', verdictFilter);
          if (search.trim()) params.set('search', search.trim());
          const query = params.toString();
          url = `${apiBaseUrl}/audit${query ? `?${query}` : ''}`;
        }
        const response = await fetch(url);
        if (!response.ok) {
          const errorData = await response.json().catch(() => ({}));
          throw new Error(
            (errorData as { detail?: string }).detail ||
              `HTTP Error ${response.status}: ${response.statusText}`
          );
        }
        const data = await response.json();
        const parsed = extractItems(data);
        if (!cancelled) {
          setEntries(parsed.items);
          setTotal(parsed.total);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to load audit entries');
          setEntries([]);
          setTotal(0);
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    loadEntries();
    return () => {
      cancelled = true;
    };
  }, [apiBaseUrl, view, verdictFilter, search, refreshKey, reloadToken]);

  const submitFeedback = async (entry: AuditEntry, correctLabel: CorrectLabel) => {
    setPendingId(entry.id);
    setActionError(null);
    try {
      const response = await fetch(`${apiBaseUrl}/feedback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          audit_id: entry.id,
          redacted_message: entry.redacted_message,
          original_prediction: entry.prediction,
          correct_label: correctLabel,
        }),
      });
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(
          (errorData as { detail?: string }).detail ||
            `HTTP Error ${response.status}: ${response.statusText}`
        );
      }
      setEntries((prev) =>
        prev.map((row) =>
          row.id === entry.id
            ? { ...row, reviewed: true, reviewed_label: correctLabel }
            : row
        )
      );
      onFeedbackSubmitted?.();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to submit feedback');
    } finally {
      setPendingId(null);
    }
  };

  return (
    <div className="card" data-testid="triage-audit-panel">
      <h2 className="card-title">Analyst Triage &amp; PII-Redacted Audit Log</h2>
      <p className="card-subtitle">
        Review flagged messages, inspect PII-redacted audit history, and submit analyst labels for
        retraining.
      </p>

      <div className="presets-container" style={{ marginBottom: '0.75rem' }}>
        <div className="presets-buttons">
          <button
            type="button"
            className="preset-btn"
            onClick={() => setView('queue')}
            style={
              view === 'queue'
                ? {
                    backgroundColor: 'var(--accent-soft)',
                    borderColor: 'var(--accent-border)',
                    color: 'var(--accent)',
                  }
                : undefined
            }
            data-testid="triage-queue-tab"
          >
            Flagged Review Queue
          </button>
          <button
            type="button"
            className="preset-btn"
            onClick={() => setView('audit')}
            style={
              view === 'audit'
                ? {
                    backgroundColor: 'var(--accent-soft)',
                    borderColor: 'var(--accent-border)',
                    color: 'var(--accent)',
                  }
                : undefined
            }
            data-testid="triage-audit-tab"
          >
            Full PII-Redacted Audit Log
          </button>
        </div>
      </div>

      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: '0.75rem',
          alignItems: 'center',
          marginBottom: '0.75rem',
        }}
      >
        <input
          type="text"
          className="test-live-textarea"
          style={{
            flex: '1 1 220px',
            width: 'auto',
            padding: '0.5rem 0.75rem',
            color: 'var(--ink-primary)',
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border-hairline)',
          }}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search redacted messages or senders..."
          data-testid="triage-search-input"
        />
        <select
          className="test-live-textarea"
          style={{
            width: 'auto',
            padding: '0.5rem 0.75rem',
            color: 'var(--ink-primary)',
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border-hairline)',
          }}
          value={verdictFilter}
          onChange={(e) => setVerdictFilter(e.target.value as VerdictValue)}
          data-testid="triage-verdict-filter"
        >
          {VERDICT_OPTIONS.map((option) => (
            <option key={option} value={option}>
              {option === 'ALL' ? 'All Verdicts' : option}
            </option>
          ))}
        </select>
        <button
          type="button"
          className="preset-btn"
          onClick={() => setReloadToken((v) => v + 1)}
          data-testid="triage-refresh"
        >
          Refresh
        </button>
        <a
          href={`${apiBaseUrl}/feedback/export`}
          download="feedback.jsonl"
          className="preset-btn"
          style={{ textDecoration: 'none' }}
          data-testid="triage-export-feedback"
        >
          Export Feedback JSONL
        </a>
        <span
          style={{
            color: 'var(--ink-muted)',
            fontSize: '0.85rem',
            fontVariantNumeric: 'tabular-nums',
          }}
        >
          {view === 'queue' ? `${entries.length} flagged item(s)` : `${total} total record(s)`}
        </span>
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
          data-testid="triage-error"
        >
          <AlertIcon /> {error}
        </div>
      )}

      {actionError && (
        <div
          className="live-error-box"
          style={{
            marginBottom: '1rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
          }}
          data-testid="triage-action-error"
        >
          <AlertIcon /> {actionError}
        </div>
      )}

      {loading ? (
        <div style={{ padding: '1rem', color: 'var(--ink-muted)' }} data-testid="triage-loading">
          Loading triage records...
        </div>
      ) : entries.length === 0 ? (
        <div style={{ padding: '1rem', color: 'var(--ink-muted)' }} data-testid="triage-empty">
          {view === 'queue'
            ? 'No flagged items need review right now.'
            : 'No audit records match the current filters.'}
        </div>
      ) : (
        <div className="table-container" style={{ fontVariantNumeric: 'tabular-nums' }}>
          <table className="metrics-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Sender</th>
                <th>PII-Redacted Message</th>
                <th>Verdict</th>
                <th>Prediction</th>
                <th>Risk</th>
                <th>Category</th>
                <th>Status / Triage</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={entry.id} data-testid={`triage-row-${entry.id}`}>
                  <td
                    style={{
                      fontSize: '0.8rem',
                      whiteSpace: 'nowrap',
                      color: 'var(--ink-muted)',
                    }}
                  >
                    {formatTimestamp(entry.created_at)}
                  </td>
                  <td>
                    {entry.sender_id ? <code>{entry.sender_id}</code> : '—'}
                  </td>
                  <td style={{ maxWidth: '320px', color: 'var(--ink-primary)' }}>
                    <div>{entry.redacted_message}</div>
                    {entry.pii_redacted && Object.keys(entry.pii_redacted).length > 0 && (
                      <div
                        style={{
                          display: 'flex',
                          gap: '0.3rem',
                          flexWrap: 'wrap',
                          marginTop: '0.35rem',
                        }}
                      >
                        {Object.entries(entry.pii_redacted)
                          .filter(([, count]) => count > 0)
                          .map(([entity, count]) => (
                            <span
                              key={entity}
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                padding: '0.1rem 0.45rem',
                                borderRadius: '9999px',
                                backgroundColor: 'var(--bg-subtle)',
                                border: '1px solid var(--border-hairline)',
                                color: 'var(--ink-secondary)',
                                fontSize: '0.7rem',
                                fontWeight: 600,
                                fontVariantNumeric: 'tabular-nums',
                              }}
                            >
                              {entity.toUpperCase()}: {count}
                            </span>
                          ))}
                      </div>
                    )}
                  </td>
                  <td>
                    <span className={`prediction-badge ${verdictBadgeClass(entry.verdict)}`}>
                      {entry.verdict}
                    </span>
                  </td>
                  <td>
                    <span className={`prediction-badge ${predictionBadgeClass(entry.prediction)}`}>
                      {entry.prediction.toUpperCase()}
                    </span>
                  </td>
                  <td className="font-bold" style={{ color: 'var(--ink-primary)' }}>
                    {entry.risk_score.toFixed(0)}
                  </td>
                  <td>{entry.scam_category}</td>
                  <td>
                    {entry.reviewed ? (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                        <span className="prediction-badge badge-legit">
                          Reviewed: {(entry.reviewed_label || 'confirmed').toUpperCase()}
                        </span>
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                        <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="preset-btn"
                            disabled={pendingId === entry.id}
                            onClick={() => submitFeedback(entry, 'legit')}
                            data-testid={`triage-confirm-legit-${entry.id}`}
                            style={{
                              borderColor: 'var(--allow-border)',
                              color: 'var(--allow-fg)',
                            }}
                          >
                            Confirm Legit
                          </button>
                          <button
                            type="button"
                            className="preset-btn"
                            disabled={pendingId === entry.id}
                            onClick={() => submitFeedback(entry, 'spam')}
                            data-testid={`triage-confirm-spam-${entry.id}`}
                            style={{
                              borderColor: 'var(--review-border)',
                              color: 'var(--review-fg)',
                            }}
                          >
                            Confirm Spam
                          </button>
                          <button
                            type="button"
                            className="preset-btn"
                            disabled={pendingId === entry.id}
                            onClick={() => submitFeedback(entry, 'scam')}
                            data-testid={`triage-confirm-scam-${entry.id}`}
                            style={{
                              borderColor: 'var(--block-border)',
                              color: 'var(--block-fg)',
                            }}
                          >
                            Confirm Scam
                          </button>
                        </div>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
