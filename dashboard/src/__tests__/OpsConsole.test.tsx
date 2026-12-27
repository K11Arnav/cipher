import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import App from '../App';
import { TestLivePanel } from '../components/TestLivePanel';
import { BatchScannerPanel } from '../components/BatchScannerPanel';
import { TriageAuditPanel } from '../components/TriageAuditPanel';
import { PolicyRulesPanel } from '../components/PolicyRulesPanel';
import { BenchmarkPanel } from '../components/BenchmarkPanel';
import type {
  AuditListResponse,
  BatchScoreResponse,
  BenchmarkMetrics,
  DashboardData,
  OpsSummary,
  PolicyConfig,
  ScoreResponse,
} from '../types';

const mockDashboardData: DashboardData = {
  class_distribution: {
    real: { legit: 6000, spam: 1500, scam: 15 },
    synthetic: { legit: 340000, spam: 98000, scam: 50000 },
  },
  feature_importance: [
    { feature: 'message_length', importance: 2000 },
    { feature: 'urgency_score', importance: 300 },
  ],
  metrics_by_model: {
    baseline: { macro_f1: 0.84, legit_f1: 0.98, spam_f1: 0.9, scam_f1: 0.57 },
    lightgbm: { macro_f1: 0.89, legit_f1: 0.98, spam_f1: 0.93, scam_f1: 0.5 },
    fasttext: { macro_f1: 0.89, legit_f1: 0.98, spam_f1: 0.89, scam_f1: 0.66 },
    ensemble: { macro_f1: 0.91, legit_f1: 0.98, spam_f1: 0.95, scam_f1: 0.8 },
  },
  confusion_matrix: {
    labels: ['legit', 'spam', 'scam'],
    matrix: [
      [945, 8, 0],
      [13, 210, 0],
      [0, 1, 2],
    ],
  },
  latency_percentiles: {
    p50: 2.31,
    p95: 2.71,
    p99: 3.15,
  },
};

const mockOpsSummary: OpsSummary = {
  total_scored: 128,
  verdict_counts: { ALLOW: 74, FLAG_REVIEW: 12, BLOCK: 42 },
  prediction_counts: { legit: 74, spam: 14, scam: 40 },
  category_counts: { kyc_phishing: 22, otp_theft: 20 },
  review_queue_size: 7,
  feedback_count: 9,
  false_positive_count: 1,
  false_negative_count: 0,
  agreement_rate: 0.89,
  avg_latency_ms: 2.14,
  p95_latency_ms: 3.05,
  top_signals: [{ signal: 'suspicious_tld', count: 19 }],
};

const mockReviewQueue: AuditListResponse = {
  items: [
    {
      id: 'aud-101',
      created_at: '2026-12-27T06:00:00Z',
      sender_id: 'VM-HDFCBK',
      redacted_message: 'Your OTP for HDFC txn ending [ACCOUNT] is [OTP].',
      message_hash: 'abc123def456',
      prediction: 'spam',
      verdict: 'FLAG_REVIEW',
      risk_score: 46,
      scam_category: 'suspicious_link',
      probabilities: { legit: 0.42, spam: 0.48, scam: 0.1 },
      signals: ['has_otp_request'],
      pii_redacted: { otp: 1, account: 1 },
      latency_ms: 1.9,
      tenant_id: 'default',
      reviewed: false,
      reviewed_label: null,
    },
  ],
  total: 1,
  limit: 50,
  offset: 0,
};

const mockPolicy: PolicyConfig = {
  scam_block_threshold: 0.65,
  scam_review_threshold: 0.35,
  spam_block_threshold: 0.8,
  protect_verified_dlt_otps: true,
  allowlist_senders: ['HDFCBK'],
  allowlist_domains: ['hdfcbank.com'],
  blocklist_senders: [],
  blocklist_domains: ['sbi-kyc-update.top'],
  custom_rules: [],
};

const mockBenchmark: BenchmarkMetrics = {
  benchmark_version: 'v2.0',
  total_cases: 50,
  generated_at: '2026-12-27T06:00:00Z',
  raw_ml: {
    macro_f1: 0.54,
    accuracy: 0.58,
    per_class: {
      legit: { precision: 0.72, recall: 0.6, f1: 0.65, support: 15 },
      spam: { precision: 0.55, recall: 0.8, f1: 0.65, support: 10 },
      scam: { precision: 0.85, recall: 0.24, f1: 0.37, support: 25 },
    },
    legit_otp_fp_rate: 0.6,
    legit_transactional_fp_rate: 0.4,
    scam_recall: 0.24,
    adversarial_evasion_recall: 0.0,
    latency_ms: { avg: 1.6, p50: 1.5, p95: 2.2, p99: 2.8 },
  },
  hybrid_engine: {
    macro_f1: 0.96,
    accuracy: 0.96,
    per_class: {
      legit: { precision: 0.94, recall: 1.0, f1: 0.97, support: 15 },
      spam: { precision: 1.0, recall: 0.9, f1: 0.95, support: 10 },
      scam: { precision: 0.96, recall: 0.96, f1: 0.96, support: 25 },
    },
    legit_otp_fp_rate: 0.0,
    legit_transactional_fp_rate: 0.0,
    scam_recall: 0.96,
    adversarial_evasion_recall: 1.0,
    latency_ms: { avg: 2.1, p50: 2.0, p95: 2.9, p99: 3.4 },
    verdict_distribution: { ALLOW: 16, FLAG_REVIEW: 9, BLOCK: 25 },
  },
  by_subcategory: [
    {
      subcategory: 'legit_bank_otp',
      expected_label: 'legit',
      count: 10,
      raw_ml_accuracy: 0.4,
      hybrid_accuracy: 1.0,
    },
    {
      subcategory: 'kyc_phishing',
      expected_label: 'scam',
      count: 15,
      raw_ml_accuracy: 0.2,
      hybrid_accuracy: 0.96,
    },
  ],
};

describe('Cipher Operations Console (Phase 3B)', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/#/console');
    vi.restoreAllMocks();
  });

  afterEach(() => {
    window.history.replaceState(null, '', '/');
    vi.restoreAllMocks();
  });

  it('switches cleanly across all 5 tabs in App and renders Live Ops KPI strip + review badge', async () => {
    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/dashboard-data')) {
        return { ok: true, json: async () => mockDashboardData } as Response;
      }
      if (url.endsWith('/ops/summary')) {
        return { ok: true, json: async () => mockOpsSummary } as Response;
      }
      if (url.includes('/review-queue')) {
        return { ok: true, json: async () => mockReviewQueue } as Response;
      }
      if (url.endsWith('/policy')) {
        return { ok: true, json: async () => mockPolicy } as Response;
      }
      if (url.endsWith('/benchmark')) {
        return { ok: true, json: async () => mockBenchmark } as Response;
      }
      return { ok: true, json: async () => ({}) } as Response;
    });

    vi.stubGlobal('fetch', fetchMock);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('dashboard-root')).toBeDefined();
    });

    // Live Ops KPI strip & Triage queue badge
    await waitFor(() => {
      expect(screen.getByTestId('ops-kpi-strip')).toBeDefined();
    });
    expect(screen.getByText('128')).toBeDefined();
    expect(screen.getByTestId('triage-tab-badge').textContent).toContain('7');

    // Default tab 1: Overview & Live Inspector
    expect(screen.getByTestId('test-live-panel')).toBeDefined();

    // Tab 2: Batch Scanner
    fireEvent.click(screen.getByTestId('tab-batch'));
    expect(screen.getByTestId('batch-scanner-panel')).toBeDefined();

    // Tab 3: Triage & Audit Log
    fireEvent.click(screen.getByTestId('tab-triage'));
    await waitFor(() => {
      expect(screen.getByTestId('triage-audit-panel')).toBeDefined();
    });

    // Tab 4: Policy & Rules
    fireEvent.click(screen.getByTestId('tab-policy'));
    await waitFor(() => {
      expect(screen.getByTestId('policy-rules-panel')).toBeDefined();
    });

    // Tab 5: Threat Benchmark
    fireEvent.click(screen.getByTestId('tab-benchmark'));
    await waitFor(() => {
      expect(screen.getByTestId('benchmark-panel')).toBeDefined();
    });

    // Return to Overview
    fireEvent.click(screen.getByTestId('tab-overview'));
    expect(screen.getByTestId('test-live-panel')).toBeDefined();
  });

  it('renders enriched TestLivePanel verdict, risk score, real signals, PII redaction, sender ID, and inline feedback', async () => {
    const enrichedScoreResponse: ScoreResponse = {
      prediction: 'scam',
      probabilities: { legit: 0.02, spam: 0.04, scam: 0.94 },
      top_signals: ['spoofed_dlt_header', 'suspicious_tld'],
      latency_ms: 2.2,
      verdict: 'BLOCK',
      risk_score: 94,
      scam_category: 'kyc_phishing',
      policy_reason: 'Blocked: scam probability 0.94 exceeds block threshold 0.65.',
      signal_details: [
        {
          id: 'spoofed_dlt_header',
          label: 'Lookalike / Spoofed DLT Header',
          category: 'sender',
          severity: 'critical',
          evidence: 'AD-HDFC0K -> HDFCBK',
          score_impact: 0.4,
        },
        {
          id: 'shortened_url',
          label: 'URL Shortener Obfuscation',
          category: 'url',
          severity: 'high',
          evidence: 'tinyurl.com/hdfc-unblock',
          score_impact: 0.25,
        },
      ],
      sender_analysis: {
        raw_sender: 'AD-HDFC0K',
        normalized_header: 'HDFC0K',
        sender_type: 'dlt_header',
        dlt_category: 'AD',
        is_verified_dlt: false,
        spoofed_target: 'HDFCBK',
        brand_mismatch: null,
      },
      model_breakdown: {
        lightgbm: { legit: 0.2, spam: 0.2, scam: 0.6 },
        fasttext: { legit: 0.15, spam: 0.15, scam: 0.7 },
        ml_ensemble: { legit: 0.12, spam: 0.16, scam: 0.72 },
        hybrid_final: { legit: 0.02, spam: 0.04, scam: 0.94 },
        threat_boost: 0.22,
      },
      pii_detected: true,
      pii_entities: { account: 1, otp: 1 },
      redacted_message:
        'Your debit card ending [ACCOUNT] is temporarily blocked. Share [OTP] to reactivate or click tinyurl.com/hdfc-unblock',
      audit_id: 'aud-live-99',
    };

    const onScored = vi.fn();
    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/score')) {
        return { ok: true, json: async () => enrichedScoreResponse } as Response;
      }
      if (url.endsWith('/feedback')) {
        return { ok: true, json: async () => ({ status: 'recorded' }) } as Response;
      }
      return { ok: true, json: async () => ({}) } as Response;
    });

    vi.stubGlobal('fetch', fetchMock);

    render(<TestLivePanel apiBaseUrl="http://localhost:8000" onScored={onScored} />);

    // Verify all 4 new presets are present and clicking Spoofed Sender populates sender + text
    expect(screen.getByText('Legit HDFC OTP')).toBeDefined();
    expect(screen.getByText('Modern KYC Phishing')).toBeDefined();
    expect(screen.getByText('Leetspeak Evasion')).toBeDefined();
    fireEvent.click(screen.getByText('Spoofed Sender'));

    const senderInput = screen.getByTestId('test-live-sender-input') as HTMLInputElement;
    const messageInput = screen.getByTestId('test-live-input') as HTMLTextAreaElement;
    expect(senderInput.value).toBe('AD-HDFC0K');
    expect(messageInput.value).toContain('tinyurl.com/hdfc-unblock');

    fireEvent.click(screen.getByTestId('test-live-submit'));

    await waitFor(() => {
      expect(screen.getByTestId('live-result')).toBeDefined();
    });

    // Verify sender_id was submitted in /score payload
    expect(fetchMock).toHaveBeenCalledWith(
      'http://localhost:8000/score',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          message:
            'Your debit card ending 4421 is temporarily blocked. Share OTP to reactivate or click tinyurl.com/hdfc-unblock',
          sender_id: 'AD-HDFC0K',
        }),
      })
    );
    expect(onScored).toHaveBeenCalledTimes(1);

    // Enriched SOC metadata
    expect(screen.getByTestId('live-verdict-badge').textContent).toContain('BLOCK');
    expect(screen.getByTestId('live-risk-score').textContent).toContain('94');
    expect(screen.getByTestId('live-scam-category').textContent).toContain('kyc_phishing');
    expect(screen.getByTestId('live-policy-reason').textContent).toContain(
      'exceeds block threshold'
    );
    expect(screen.getByTestId('live-sender-strip').textContent).toContain(
      'Spoofed Target: HDFCBK'
    );

    // Real signal details table
    const realSignalsText = screen.getByTestId('real-signals-table').textContent || '';
    expect(realSignalsText).toContain('Lookalike / Spoofed DLT Header');
    expect(realSignalsText).toContain('AD-HDFC0K -> HDFCBK');
    expect(realSignalsText).toContain('+0.40');
    expect(realSignalsText).toContain('critical');

    // Model agreement breakdown
    expect(screen.getByTestId('live-model-breakdown').textContent).toContain('Hybrid Final');

    // PII redaction box
    const piiText = screen.getByTestId('live-pii-box').textContent || '';
    expect(piiText).toContain('ACCOUNT: 1');
    expect(piiText).toContain('OTP: 1');
    expect(piiText).toContain('ending [ACCOUNT]');

    // Inline feedback submission
    fireEvent.click(screen.getByTestId('feedback-btn-legit'));

    await waitFor(() => {
      expect(screen.getByTestId('live-feedback-confirmation')).toBeDefined();
    });

    expect(fetchMock).toHaveBeenCalledWith(
      'http://localhost:8000/feedback',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          audit_id: 'aud-live-99',
          original_prediction: 'scam',
          correct_label: 'legit',
          message:
            'Your debit card ending 4421 is temporarily blocked. Share OTP to reactivate or click tinyurl.com/hdfc-unblock',
          sender_id: 'AD-HDFC0K',
        }),
      })
    );
  });

  it('loads sample batch in BatchScannerPanel, posts to /score/batch, and renders verdict counts & results table', async () => {
    const mockBatchResponse: BatchScoreResponse = {
      results: [
        {
          prediction: 'legit',
          probabilities: { legit: 0.96, spam: 0.03, scam: 0.01 },
          top_signals: [],
          latency_ms: 1.5,
          verdict: 'ALLOW',
          risk_score: 3,
          scam_category: 'legit_transactional',
          redacted_message: 'Your OTP for transaction on HDFC Bank card ending [ACCOUNT] is [OTP].',
        },
        {
          prediction: 'scam',
          probabilities: { legit: 0.01, spam: 0.04, scam: 0.95 },
          top_signals: ['suspicious_tld'],
          latency_ms: 2.3,
          verdict: 'BLOCK',
          risk_score: 95,
          scam_category: 'kyc_phishing',
          redacted_message:
            'URGENT: Your KYC is expiring today. Update at http://kyc-update.top/verify',
        },
      ],
      summary: {
        total: 2,
        prediction_counts: { legit: 1, spam: 0, scam: 1 },
        verdict_counts: { ALLOW: 1, FLAG_REVIEW: 0, BLOCK: 1 },
        avg_latency_ms: 1.9,
      },
    };

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => mockBatchResponse,
    } as Response);
    vi.stubGlobal('fetch', fetchMock);

    render(<BatchScannerPanel apiBaseUrl="http://localhost:8000" />);

    fireEvent.click(screen.getByTestId('batch-load-sample'));
    const batchInput = screen.getByTestId('batch-input') as HTMLTextAreaElement;
    expect(batchInput.value).toContain('HDFCBK | Your OTP');

    fireEvent.click(screen.getByTestId('batch-submit'));

    await waitFor(() => {
      expect(screen.getByTestId('batch-kpi-total').textContent).toContain('2');
    });

    expect(fetchMock).toHaveBeenCalledWith(
      'http://localhost:8000/score/batch',
      expect.objectContaining({ method: 'POST' })
    );

    expect(screen.getByTestId('batch-kpi-block').textContent).toContain('1');
    expect(screen.getByTestId('batch-kpi-allow').textContent).toContain('1');
    expect(screen.getByText('kyc_phishing')).toBeDefined();
  });

  it('loads /review-queue in TriageAuditPanel, displays redacted PII chips, and submits Confirm Legit feedback', async () => {
    const onFeedbackSubmitted = vi.fn();
    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/review-queue')) {
        return { ok: true, json: async () => mockReviewQueue } as Response;
      }
      if (url.endsWith('/feedback')) {
        return { ok: true, json: async () => ({ status: 'ok' }) } as Response;
      }
      return { ok: true, json: async () => ({}) } as Response;
    });

    vi.stubGlobal('fetch', fetchMock);

    render(
      <TriageAuditPanel
        apiBaseUrl="http://localhost:8000"
        onFeedbackSubmitted={onFeedbackSubmitted}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('triage-row-aud-101')).toBeDefined();
    });

    expect(
      screen.getByText('Your OTP for HDFC txn ending [ACCOUNT] is [OTP].')
    ).toBeDefined();
    expect(screen.getByText('OTP: 1')).toBeDefined();
    expect(screen.getByText('ACCOUNT: 1')).toBeDefined();

    fireEvent.click(screen.getByTestId('triage-confirm-legit-aud-101'));

    await waitFor(() => {
      expect(screen.getByText('Reviewed: LEGIT')).toBeDefined();
    });

    expect(fetchMock).toHaveBeenCalledWith(
      'http://localhost:8000/feedback',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          audit_id: 'aud-101',
          redacted_message: 'Your OTP for HDFC txn ending [ACCOUNT] is [OTP].',
          original_prediction: 'spam',
          correct_label: 'legit',
        }),
      })
    );
    expect(onFeedbackSubmitted).toHaveBeenCalledTimes(1);
  });

  it('loads /policy in PolicyRulesPanel, toggles DLT protection, saves via PUT /policy, and creates rule via POST /rules', async () => {
    const fetchMock = vi
      .fn()
      .mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method || 'GET';
        if (url.endsWith('/policy') && method === 'GET') {
          return { ok: true, json: async () => mockPolicy } as Response;
        }
        if (url.endsWith('/policy') && method === 'PUT') {
          const updated = JSON.parse(String(init?.body));
          return { ok: true, json: async () => updated } as Response;
        }
        if (url.endsWith('/rules') && method === 'POST') {
          const body = JSON.parse(String(init?.body));
          return {
            ok: true,
            json: async () => ({
              id: 'rule-501',
              name: body.name,
              pattern: body.pattern,
              match_type: body.match_type,
              action: body.action,
              category: 'custom_rule',
              enabled: true,
              created_at: '2026-12-27T06:05:00Z',
            }),
          } as Response;
        }
        return { ok: true, json: async () => ({}) } as Response;
      });

    vi.stubGlobal('fetch', fetchMock);

    render(<PolicyRulesPanel apiBaseUrl="http://localhost:8000" />);

    const dltCheckbox = (await screen.findByTestId(
      'policy-protect-dlt-otps'
    )) as HTMLInputElement;
    expect(dltCheckbox.checked).toBe(true);

    // Toggle DLT protection off and save policy
    fireEvent.click(dltCheckbox);
    expect(dltCheckbox.checked).toBe(false);

    fireEvent.click(screen.getByTestId('policy-save-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('policy-save-banner').textContent).toContain(
        'Policy saved successfully.'
      );
    });

    expect(fetchMock).toHaveBeenCalledWith(
      'http://localhost:8000/policy',
      expect.objectContaining({
        method: 'PUT',
      })
    );

    // Create a custom rule
    fireEvent.change(screen.getByTestId('rule-name-input'), {
      target: { value: 'Block APK Phishing' },
    });
    fireEvent.change(screen.getByTestId('rule-pattern-input'), {
      target: { value: '.apk' },
    });
    fireEvent.click(screen.getByTestId('rule-create-btn'));

    await waitFor(() => {
      expect(screen.getByText('Block APK Phishing')).toBeDefined();
    });

    expect(fetchMock).toHaveBeenCalledWith(
      'http://localhost:8000/rules',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          name: 'Block APK Phishing',
          match_type: 'keyword',
          pattern: '.apk',
          action: 'BLOCK',
        }),
      })
    );
  });

  it('loads /benchmark in BenchmarkPanel and displays Raw ML vs Hybrid KPIs', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => mockBenchmark,
    } as Response);

    vi.stubGlobal('fetch', fetchMock);

    render(<BenchmarkPanel apiBaseUrl="http://localhost:8000" />);

    await waitFor(() => {
      expect(screen.getByTestId('benchmark-kpi-macro-f1').textContent).toContain('0.54 → 0.96');
    });

    expect(screen.getByTestId('benchmark-kpi-otp-fp').textContent).toContain('60% → 0%');
    expect(screen.getByTestId('benchmark-kpi-scam-recall').textContent).toContain('24% → 96%');
    expect(screen.getByTestId('benchmark-kpi-adversarial-recall').textContent).toContain(
      '0% → 100%'
    );

    // Per-class comparison table formatted to 1 decimal place
    expect(screen.getAllByText('96.0%').length).toBeGreaterThan(0);
    expect(screen.getAllByText('100.0%').length).toBeGreaterThan(0);
  });
});
