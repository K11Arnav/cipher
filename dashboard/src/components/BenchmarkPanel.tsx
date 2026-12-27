import { useEffect, useState } from 'react';
import type { CSSProperties } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts';
import type { BenchmarkMetrics } from '../types';

interface Props {
  apiBaseUrl: string;
}

const CLASSES: Array<'legit' | 'spam' | 'scam'> = ['legit', 'spam', 'scam'];

const railStyle: CSSProperties = {
  display: 'grid',
  gridTemplateColumns: 'repeat(auto-fit, minmax(165px, 1fr))',
  gap: '0.85rem 0',
  padding: '0.85rem 0',
  borderTop: '1px solid var(--border-hairline)',
  borderBottom: '1px solid var(--border-hairline)',
  marginBottom: '1.25rem',
};

const railCellStyle: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: '0.2rem',
  padding: '0 0.95rem',
  borderLeft: '1px solid var(--border-hairline)',
};

const railCellFirstStyle: CSSProperties = {
  ...railCellStyle,
  borderLeft: 'none',
  paddingLeft: 0,
};

const railLabelStyle: CSSProperties = {
  fontSize: '0.74rem',
  fontWeight: 600,
  letterSpacing: '0.02em',
  color: 'var(--ink-muted)',
};

const railValueStyle: CSSProperties = {
  fontSize: '1.25rem',
  fontWeight: 600,
  lineHeight: 1.25,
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

function formatRate(value: number): string {
  return `${Math.round(value * 100)}%`;
}

export function BenchmarkPanel({ apiBaseUrl }: Props) {
  const [benchmark, setBenchmark] = useState<BenchmarkMetrics | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const loadBenchmark = async () => {
      setLoading(true);
      setError(null);
      try {
        const response = await fetch(`${apiBaseUrl}/benchmark`);
        if (!response.ok) {
          const errorData = await response.json().catch(() => ({}));
          throw new Error(
            (errorData as { detail?: string }).detail ||
              `HTTP Error ${response.status}: ${response.statusText}`
          );
        }
        const raw = await response.json();
        let data: BenchmarkMetrics | null = null;
        if (raw && typeof raw === 'object') {
          if ('raw_ml' in raw && 'hybrid_engine' in raw) {
            data = raw as BenchmarkMetrics;
          } else if ('benchmark' in raw) {
            const nested = (raw as { benchmark?: unknown }).benchmark;
            if (nested && typeof nested === 'object' && 'raw_ml' in nested) {
              data = nested as BenchmarkMetrics;
            }
          }
        }
        if (!data) {
          throw new Error('Benchmark metrics payload is malformed.');
        }
        if (!cancelled) {
          setBenchmark(data);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to load benchmark metrics');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    loadBenchmark();
    return () => {
      cancelled = true;
    };
  }, [apiBaseUrl]);

  if (loading) {
    return (
      <div className="card" data-testid="benchmark-panel">
        <h2 className="card-title">Real-World Benchmark: Raw ML vs Cipher Hybrid Engine</h2>
        <p className="card-subtitle">Loading benchmark metrics...</p>
      </div>
    );
  }

  if (error || !benchmark) {
    return (
      <div className="card" data-testid="benchmark-panel">
        <h2 className="card-title">Real-World Benchmark: Raw ML vs Cipher Hybrid Engine</h2>
        <div
          className="live-error-box"
          style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}
          data-testid="benchmark-error"
        >
          <AlertIcon /> {error || 'Benchmark metrics unavailable.'}
        </div>
      </div>
    );
  }

  const raw = benchmark.raw_ml;
  const hybrid = benchmark.hybrid_engine;
  const chartData = benchmark.by_subcategory.map((item) => ({
    subcategory: item.subcategory,
    raw_ml_accuracy: Number((item.raw_ml_accuracy * 100).toFixed(1)),
    hybrid_accuracy: Number((item.hybrid_accuracy * 100).toFixed(1)),
  }));

  return (
    <div className="card" data-testid="benchmark-panel">
      <h2 className="card-title">Real-World Benchmark: Raw ML vs Cipher Hybrid Engine</h2>
      <p className="card-subtitle">
        Before/after comparison across {benchmark.total_cases} real-world benchmark cases
        (version {benchmark.benchmark_version}).
      </p>

      <div style={railStyle}>
        <div data-testid="benchmark-kpi-macro-f1" style={railCellFirstStyle}>
          <span style={railLabelStyle}>Macro F1</span>
          <span style={railValueStyle}>
            {raw.macro_f1.toFixed(2)} → {hybrid.macro_f1.toFixed(2)}
          </span>
          <span style={railSubStyle}>Raw ML Ensemble → Hybrid Engine</span>
        </div>
        <div data-testid="benchmark-kpi-otp-fp" style={railCellStyle}>
          <span style={railLabelStyle}>Legit Bank OTP False Positive Rate</span>
          <span style={railValueStyle}>
            {formatRate(raw.legit_otp_fp_rate)} → {formatRate(hybrid.legit_otp_fp_rate)}
          </span>
          <span style={railSubStyle}>Lower is better</span>
        </div>
        <div data-testid="benchmark-kpi-scam-recall" style={railCellStyle}>
          <span style={railLabelStyle}>Modern Scam Recall</span>
          <span style={railValueStyle}>
            {formatRate(raw.scam_recall)} → {formatRate(hybrid.scam_recall)}
          </span>
          <span style={railSubStyle}>Higher is better</span>
        </div>
        <div data-testid="benchmark-kpi-adversarial-recall" style={railCellStyle}>
          <span style={railLabelStyle}>Adversarial Evasion Recall</span>
          <span style={railValueStyle}>
            {formatRate(raw.adversarial_evasion_recall)} →{' '}
            {formatRate(hybrid.adversarial_evasion_recall)}
          </span>
          <span style={railSubStyle}>Leetspeak / obfuscated scams</span>
        </div>
        <div data-testid="benchmark-kpi-latency" style={railCellStyle}>
          <span style={railLabelStyle}>Mean / p95 Latency</span>
          <span style={railValueStyle}>
            {hybrid.latency_ms.avg.toFixed(1)} ms / {hybrid.latency_ms.p95.toFixed(1)} ms
          </span>
          <span style={railSubStyle}>
            Raw ML: {raw.latency_ms.avg.toFixed(1)} ms / {raw.latency_ms.p95.toFixed(1)} ms
          </span>
        </div>
      </div>

      <h3 className="signals-title">Per-Subcategory Accuracy (Raw ML vs Hybrid Engine)</h3>
      <div style={{ width: '100%', height: 380, marginBottom: '1.25rem' }}>
        <ResponsiveContainer>
          <BarChart
            data={chartData}
            margin={{ top: 10, right: 20, left: 0, bottom: 85 }}
          >
            <CartesianGrid strokeDasharray="3 3" stroke="#e4e1d9" vertical={false} />
            <XAxis
              dataKey="subcategory"
              stroke="#78716c"
              tick={{ fontSize: 10, fill: '#78716c' }}
              tickLine={false}
              angle={-35}
              textAnchor="end"
              interval={0}
              height={85}
            />
            <YAxis
              stroke="#78716c"
              tick={{ fontSize: 11, fill: '#78716c' }}
              tickLine={false}
              axisLine={false}
              domain={[0, 100]}
              tickFormatter={(value: number) => `${value}%`}
            />
            <Tooltip
              formatter={(value) => `${value}%`}
              cursor={{ fill: 'rgba(24, 23, 21, 0.04)' }}
              contentStyle={{
                backgroundColor: '#ffffff',
                borderColor: '#e4e1d9',
                color: '#181715',
                borderRadius: '0.5rem',
                fontSize: '0.8rem',
              }}
            />
            <Legend wrapperStyle={{ fontSize: '0.85rem', color: '#78716c' }} />
            <Bar
              dataKey="raw_ml_accuracy"
              name="Raw ML Ensemble"
              fill="#a8a29e"
              radius={[3, 3, 0, 0]}
            />
            <Bar
              dataKey="hybrid_accuracy"
              name="Cipher Hybrid Engine"
              fill="#1d4ed8"
              radius={[3, 3, 0, 0]}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>

      <h3 className="signals-title">Per-Class Precision / Recall / F1 Comparison</h3>
      <div className="table-container" style={{ fontVariantNumeric: 'tabular-nums' }}>
        <table className="metrics-table">
          <thead>
            <tr>
              <th>Class</th>
              <th>Raw Precision</th>
              <th>Raw Recall</th>
              <th>Raw F1</th>
              <th>Hybrid Precision</th>
              <th>Hybrid Recall</th>
              <th>Hybrid F1</th>
              <th>Support</th>
            </tr>
          </thead>
          <tbody>
            {CLASSES.map((cls) => {
              const rawClass = raw.per_class[cls];
              const hybridClass = hybrid.per_class[cls];
              return (
                <tr key={cls}>
                  <td className="font-semibold" style={{ color: 'var(--ink-primary)' }}>
                    {cls.toUpperCase()}
                  </td>
                  <td>{(rawClass.precision * 100).toFixed(1)}%</td>
                  <td>{(rawClass.recall * 100).toFixed(1)}%</td>
                  <td>{(rawClass.f1 * 100).toFixed(1)}%</td>
                  <td className="font-bold" style={{ color: 'var(--accent)' }}>
                    {(hybridClass.precision * 100).toFixed(1)}%
                  </td>
                  <td className="font-bold" style={{ color: 'var(--accent)' }}>
                    {(hybridClass.recall * 100).toFixed(1)}%
                  </td>
                  <td className="font-bold" style={{ color: 'var(--accent)' }}>
                    {(hybridClass.f1 * 100).toFixed(1)}%
                  </td>
                  <td>{hybridClass.support}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {benchmark.external_benchmarks && benchmark.external_benchmarks.datasets.length > 0 && (
        <div data-testid="external-benchmarks">
          <h3 className="signals-title">External Datasets Cipher Was Not Trained On</h3>
          <p className="card-subtitle">
            {benchmark.external_benchmarks.note} Generated{' '}
            {new Date(benchmark.external_benchmarks.generated_at).toLocaleDateString()},
            seed {benchmark.external_benchmarks.seed}, capped at{' '}
            {benchmark.external_benchmarks.cap_per_class.toLocaleString()} per class.
          </p>
          <div className="table-container" style={{ fontVariantNumeric: 'tabular-nums' }}>
            <table className="metrics-table">
              <thead>
                <tr>
                  <th>Dataset</th>
                  <th>Cases</th>
                  <th>Hybrid Accuracy</th>
                  <th>Hybrid Macro F1</th>
                  <th>Raw ML Accuracy</th>
                  <th>Legit False Positives</th>
                  <th>Scam / Spam Recall</th>
                  <th>Unknown Destination</th>
                </tr>
              </thead>
              <tbody>
                {benchmark.external_benchmarks.datasets.map((ds) => {
                  const counts = ds.class_counts;
                  const positiveRecall =
                    ds.mode === 'link_only'
                      ? ds.scam_recall
                      : ds.hybrid?.per_class['spam']?.recall ?? ds.hybrid?.per_class['scam']?.recall;
                  return (
                    <tr key={ds.name}>
                      <td className="font-semibold" style={{ color: 'var(--ink-primary)' }}>
                        {ds.name}
                        <div style={{ fontWeight: 400, color: 'var(--ink-muted)', fontSize: '0.75rem' }}>
                          {Object.entries(counts).map(([k, v]) => `${k}: ${v.toLocaleString()}`).join(' · ')}
                        </div>
                      </td>
                      <td>{ds.total_cases.toLocaleString()}</td>
                      <td>
                        {ds.hybrid ? formatRate(ds.hybrid.accuracy) : '—'}
                        {ds.hybrid_binary_accuracy != null && (
                          <div style={{ color: 'var(--ink-muted)', fontSize: '0.75rem' }}>
                            legit-vs-not {formatRate(ds.hybrid_binary_accuracy)}
                          </div>
                        )}
                      </td>
                      <td>{ds.hybrid ? ds.hybrid.macro_f1.toFixed(2) : '—'}</td>
                      <td>{ds.raw_ml ? formatRate(ds.raw_ml.accuracy) : '—'}</td>
                      <td>{formatRate(ds.legit_false_positive_rate)}</td>
                      <td>{positiveRecall != null ? formatRate(positiveRecall) : '—'}</td>
                      <td>{ds.unknown_destination != null ? `${ds.unknown_destination.toLocaleString()} (${formatRate(ds.unknown_rate ?? 0)})` : '—'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {benchmark.external_benchmarks.datasets.map((ds) => (
            <p key={ds.name} className="card-subtitle" style={{ marginTop: '0.4rem' }}>
              {ds.name} — {ds.source}
              {ds.note ? ` ${ds.note}` : ''}
            </p>
          ))}
        </div>
      )}

      {benchmark.trained_models && (
        <div data-testid="trained-models">
          <h3 className="signals-title">Trained Email &amp; URL Models (Held-Out)</h3>
          <p className="card-subtitle">
            {benchmark.trained_models.split}. Generated{' '}
            {new Date(benchmark.trained_models.generated_at).toLocaleDateString()}.
          </p>
          <div className="table-container" style={{ fontVariantNumeric: 'tabular-nums' }}>
            <table className="metrics-table">
              <thead>
                <tr>
                  <th>Model</th>
                  <th>Held-Out Cases</th>
                  <th>Accuracy</th>
                  <th>Macro F1</th>
                  <th>Legit False Positives</th>
                  <th>Positive Recall</th>
                  <th>Avg Latency</th>
                </tr>
              </thead>
              <tbody>
                {([
                  ['Email (SpamAssassin)', benchmark.trained_models.email, 'spam'],
                  ['URL (PhiUSIIL)', benchmark.trained_models.url, 'scam'],
                ] as const).map(([name, m, positive]) => (
                  <tr key={name}>
                    <td className="font-semibold" style={{ color: 'var(--ink-primary)' }}>{name}</td>
                    <td>{m.test_cases.toLocaleString()}</td>
                    <td>{formatRate(m.accuracy)}</td>
                    <td>{m.macro_f1.toFixed(2)}</td>
                    <td>{formatRate(m.legit_false_positive_rate)}</td>
                    <td>{m.per_class[positive] ? formatRate(m.per_class[positive].recall) : '—'}</td>
                    <td>{m.latency_ms_avg.toFixed(1)} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="card-subtitle" style={{ marginTop: '0.4rem' }}>
            Email: {benchmark.trained_models.email.model}. URL: {benchmark.trained_models.url.model}.
            Random splits can share domains between train and test, so URL figures are an upper bound on fresh-domain performance.
          </p>
        </div>
      )}
    </div>
  );
}
