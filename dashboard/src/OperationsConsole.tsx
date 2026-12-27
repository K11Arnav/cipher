import { useCallback, useEffect, useState } from 'react';
import { ClassDistributionChart } from './components/ClassDistributionChart';
import { FeatureImportanceChart } from './components/FeatureImportanceChart';
import { MetricsTable } from './components/MetricsTable';
import { ConfusionMatrix } from './components/ConfusionMatrix';
import { LatencyPanel } from './components/LatencyPanel';
import { TestLivePanel } from './components/TestLivePanel';
import { BatchScannerPanel } from './components/BatchScannerPanel';
import { TriageAuditPanel } from './components/TriageAuditPanel';
import { PolicyRulesPanel } from './components/PolicyRulesPanel';
import { BenchmarkPanel } from './components/BenchmarkPanel';
import type { DashboardData, OpsSummary } from './types';

import { API_BASE_URL } from './config';

export type OpsTab = 'overview' | 'batch' | 'triage' | 'policy' | 'benchmark';

function isValidOpsSummary(value: unknown): value is OpsSummary {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Partial<OpsSummary>;
  return (
    typeof candidate.total_scored === 'number' &&
    Boolean(candidate.verdict_counts && typeof candidate.verdict_counts === 'object')
  );
}

async function loadOpsSummaryData(): Promise<OpsSummary | null> {
  try {
    const res = await fetch(`${API_BASE_URL}/ops/summary`);
    if (!res.ok) return null;
    const json: unknown = await res.json();
    if (isValidOpsSummary(json)) {
      return json;
    }
  } catch {
    // Gracefully ignore ops summary fetch errors
  }
  return null;
}

export default function OperationsConsole({ activeTab, setActiveTab }: {
  activeTab: OpsTab;
  setActiveTab: (tab: OpsTab) => void;
}) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [opsSummary, setOpsSummary] = useState<OpsSummary | null>(null);
  const [opsRefreshKey, setOpsRefreshKey] = useState<number>(0);

  const refreshOps = useCallback(() => {
    setOpsRefreshKey((prev) => prev + 1);
    void loadOpsSummaryData().then((summary) => {
      if (summary) {
        setOpsSummary(summary);
      }
    });
  }, []);

  useEffect(() => {
    let cancelled = false;

    const fetchDashboardData = async () => {
      try {
        setLoading(true);
        setError(null);
        const res = await fetch(`${API_BASE_URL}/dashboard-data`);
        if (!res.ok) {
          throw new Error(`HTTP error! status: ${res.status} ${res.statusText}`);
        }
        const json: DashboardData = await res.json();
        if (!cancelled) {
          setData(json);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to fetch dashboard data');
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };

    const fetchInitialOpsSummary = async () => {
      const summary = await loadOpsSummaryData();
      if (!cancelled && summary) {
        setOpsSummary(summary);
      }
    };

    void fetchDashboardData();
    void fetchInitialOpsSummary();

    return () => {
      cancelled = true;
    };
  }, []);

  const homeLink = <a className="cipher-overview-link" href="#/">Cipher home</a>;

  if (loading) {
    return (
      <div className="loading-container" role="status" data-testid="loading-state">
        <span className="spinner" aria-hidden="true" />
        <p>Loading Cipher Dashboard Analytics...</p>
        {homeLink}
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="error-container" role="alert" data-testid="error-state">
        <h2>Failed to Load Dashboard</h2>
        <p className="error-message">{error || 'Unknown error occurred while fetching backend data.'}</p>
        <p className="error-subtext">
          Ensure FastAPI backend is running at <code>{API_BASE_URL}</code>
        </p>
        {homeLink}
      </div>
    );
  }

  return (
    <div className="dashboard-root" data-testid="dashboard-root">
      <header className="dashboard-header">
        <div className="dashboard-brand">
          <svg className="cipher-mark" viewBox="0 0 36 36" width="36" height="36"
            fill="none" stroke="currentColor" strokeWidth="1.75" aria-hidden="true">
            <path d="M18 2.5 33.5 11v14L18 33.5 2.5 25V11L18 2.5Z" />
            <path d="m24 14-6-3.5-6 3.5v8l6 3.5 6-3.5M18 18h9" />
          </svg>
          <div>
            <h1 className="dashboard-title">Cipher Analytics &amp; Operations Console</h1>
            <p className="dashboard-subtitle">Inspect live SMS risk and review model performance.</p>
          </div>
        </div>
        <div className="cipher-console-actions">
          {homeLink}
          <div className="status-badge">
            <span className="status-dot" aria-hidden="true" /> API Connected
          </div>
        </div>
      </header>

      <nav className="ops-tabs" data-testid="ops-tabs" aria-label="Operations Console Tabs">
        <button
          type="button"
          className={`ops-tab ${activeTab === 'overview' ? 'active' : ''}`}
          aria-current={activeTab === 'overview' ? 'page' : undefined}
          onClick={() => setActiveTab('overview')}
          data-testid="tab-overview"
        >
          Overview &amp; Live Inspector
        </button>
        <button
          type="button"
          className={`ops-tab ${activeTab === 'batch' ? 'active' : ''}`}
          aria-current={activeTab === 'batch' ? 'page' : undefined}
          onClick={() => setActiveTab('batch')}
          data-testid="tab-batch"
        >
          Batch Scanner
        </button>
        <button
          type="button"
          className={`ops-tab ${activeTab === 'triage' ? 'active' : ''}`}
          aria-current={activeTab === 'triage' ? 'page' : undefined}
          onClick={() => setActiveTab('triage')}
          data-testid="tab-triage"
        >
          Triage &amp; Audit Log
          {opsSummary && opsSummary.review_queue_size > 0 && (
            <span className="tab-badge" data-testid="triage-tab-badge">
              {opsSummary.review_queue_size}
            </span>
          )}
        </button>
        <button
          type="button"
          className={`ops-tab ${activeTab === 'policy' ? 'active' : ''}`}
          aria-current={activeTab === 'policy' ? 'page' : undefined}
          onClick={() => setActiveTab('policy')}
          data-testid="tab-policy"
        >
          Policy &amp; Rules
        </button>
        <button
          type="button"
          className={`ops-tab ${activeTab === 'benchmark' ? 'active' : ''}`}
          aria-current={activeTab === 'benchmark' ? 'page' : undefined}
          onClick={() => setActiveTab('benchmark')}
          data-testid="tab-benchmark"
        >
          Threat Benchmark
        </button>
      </nav>

      {opsSummary && (
        <section aria-label="Live operations metrics" className="ops-kpi-strip" data-testid="ops-kpi-strip">
          <div className="ops-kpi-item">
            <span className="ops-kpi-label">Total scored</span>
            <span className="ops-kpi-value">{opsSummary.total_scored}</span>
          </div>
          <div className="ops-kpi-item">
            <span className="ops-kpi-label">Blocked</span>
            <span className="ops-kpi-value">
              {opsSummary.verdict_counts.BLOCK ?? 0}
            </span>
          </div>
          <div className="ops-kpi-item">
            <span className="ops-kpi-label">Flagged for review</span>
            <span className="ops-kpi-value">
              {opsSummary.review_queue_size}
            </span>
          </div>
          <div className="ops-kpi-item">
            <span className="ops-kpi-label">Live avg latency</span>
            <span className="ops-kpi-value">
              {(opsSummary.avg_latency_ms ?? 0).toFixed(2)} ms
            </span>
          </div>
          <div className="ops-kpi-item">
            <span className="ops-kpi-label">Analyst feedback</span>
            <span className="ops-kpi-value">
              {opsSummary.feedback_count}
            </span>
          </div>
        </section>
      )}

      <main className="dashboard-grid">
        {activeTab === 'overview' && (
          <>
            <TestLivePanel apiBaseUrl={API_BASE_URL} onScored={refreshOps} />
            <LatencyPanel data={data.latency_percentiles} />
            <MetricsTable data={data.metrics_by_model} />
            <div className="charts-row">
              <ClassDistributionChart data={data.class_distribution} />
              <FeatureImportanceChart data={data.feature_importance} />
            </div>
            <ConfusionMatrix data={data.confusion_matrix} />
          </>
        )}

        {activeTab === 'batch' && (
          <BatchScannerPanel apiBaseUrl={API_BASE_URL} onScored={refreshOps} />
        )}

        {activeTab === 'triage' && (
          <TriageAuditPanel
            apiBaseUrl={API_BASE_URL}
            refreshKey={opsRefreshKey}
            onFeedbackSubmitted={refreshOps}
          />
        )}

        {activeTab === 'policy' && <PolicyRulesPanel apiBaseUrl={API_BASE_URL} />}

        {activeTab === 'benchmark' && <BenchmarkPanel apiBaseUrl={API_BASE_URL} />}
      </main>
    </div>
  );
}
