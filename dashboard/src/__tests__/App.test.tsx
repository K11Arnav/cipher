import { render, screen, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import App from '../App';
import type { DashboardData } from '../types';

const mockDashboardData: DashboardData = {
  class_distribution: {
    real: { legit: 6000, spam: 1500, scam: 15 },
    synthetic: { legit: 340000, spam: 98000, scam: 50000 },
  },
  feature_importance: [
    { feature: 'message_length', importance: 2000 },
    { feature: 'special_char_ratio', importance: 1500 },
    { feature: 'urgency_score', importance: 300 },
  ],
  metrics_by_model: {
    baseline: { macro_f1: 0.84, legit_f1: 0.98, spam_f1: 0.90, scam_f1: 0.57 },
    lightgbm: { macro_f1: 0.89, legit_f1: 0.98, spam_f1: 0.93, scam_f1: 0.50 },
    fasttext: { macro_f1: 0.89, legit_f1: 0.98, spam_f1: 0.89, scam_f1: 0.66 },
    ensemble: { macro_f1: 0.91, legit_f1: 0.98, spam_f1: 0.95, scam_f1: 0.80 },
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

describe('Dashboard App Component', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/#/console');
    vi.restoreAllMocks();
  });

  afterEach(() => {
    window.history.replaceState(null, '', '/');
    vi.restoreAllMocks();
  });

  it('renders loading state initially', () => {
    vi.stubGlobal('fetch', vi.fn().mockImplementation(() => new Promise(() => {})));
    render(<App />);
    expect(screen.getByTestId('loading-state')).toBeDefined();
    expect(screen.getByText(/Loading Cipher Dashboard Analytics/i)).toBeDefined();
  });

  it('renders all dashboard panels given successful fetch', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => mockDashboardData,
      } as Response)
    );

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('dashboard-root')).toBeDefined();
    });

    // Header
    expect(screen.getByText('Cipher Analytics & Operations Console')).toBeDefined();

    // Latency Panel values
    expect(screen.getByText('2.31 ms')).toBeDefined();
    expect(screen.getByText('2.71 ms')).toBeDefined();
    expect(screen.getByText('3.15 ms')).toBeDefined();

    // Metrics Table values
    expect(screen.getByText('Stacked Ensemble Meta-Learner (Final)')).toBeDefined();
    expect(screen.getByText('91.00%')).toBeDefined();

    // Feature Importance Chart title
    expect(screen.getByText('Top Risk Signals & Feature Importance')).toBeDefined();

    // Confusion Matrix Title
    expect(screen.getByText('Ensemble Confusion Matrix')).toBeDefined();
  });

  it('renders error state on API failure', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 500,
        statusText: 'Internal Server Error',
      } as Response)
    );

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('error-state')).toBeDefined();
    });

    expect(screen.getByText('Failed to Load Dashboard')).toBeDefined();
    expect(screen.getByText(/HTTP error! status: 500/i)).toBeDefined();
  });
});
