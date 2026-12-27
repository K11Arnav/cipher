import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { TestLivePanel } from '../components/TestLivePanel';

describe('TestLivePanel Component', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders correctly with title, preset buttons, input textarea, and submit button', () => {
    render(<TestLivePanel apiBaseUrl="http://localhost:8000" />);

    expect(screen.getByText('Test Live Message Scoring')).toBeDefined();
    expect(screen.getByTestId('test-live-input')).toBeDefined();
    expect(screen.getByTestId('test-live-submit')).toBeDefined();

    expect(screen.getByText('Urgent Bank Scam')).toBeDefined();
    expect(screen.getByText('Legit OTP')).toBeDefined();
    expect(screen.getByText('Spam Promo')).toBeDefined();
  });

  it('populates message textarea when a preset button is clicked', () => {
    render(<TestLivePanel apiBaseUrl="http://localhost:8000" />);

    const presetBtn = screen.getByText('Urgent Bank Scam');
    fireEvent.click(presetBtn);

    const textarea = screen.getByTestId('test-live-input') as HTMLTextAreaElement;
    expect(textarea.value).toContain('URGENT: Your bank account');
  });

  it('disables submit button when message input is empty', () => {
    render(<TestLivePanel apiBaseUrl="http://localhost:8000" />);

    const submitBtn = screen.getByTestId('test-live-submit') as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(true);
  });

  it('submits score request and renders live prediction results upon success', async () => {
    const mockScoreResponse = {
      prediction: 'scam',
      probabilities: { legit: 0.05, spam: 0.15, scam: 0.8 },
      top_signals: ['urgency_score', 'url_is_shortened'],
      latency_ms: 1.84,
    };

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => mockScoreResponse,
    } as Response);

    vi.stubGlobal('fetch', fetchMock);

    render(<TestLivePanel apiBaseUrl="http://localhost:8000" />);

    const textarea = screen.getByTestId('test-live-input');
    fireEvent.change(textarea, { target: { value: 'URGENT verify account at http://bit.ly/test' } });

    const submitBtn = screen.getByTestId('test-live-submit');
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(screen.getByTestId('live-result')).toBeDefined();
    });

    expect(fetchMock).toHaveBeenCalledWith('http://localhost:8000/score', expect.objectContaining({
      method: 'POST',
      body: JSON.stringify({ message: 'URGENT verify account at http://bit.ly/test' }),
    }));

    expect(screen.getAllByText('SCAM').length).toBeGreaterThan(0);
    expect(screen.getAllByText('80.0%').length).toBeGreaterThan(0);
    expect(screen.getByText('1.8 ms')).toBeDefined();

    // Verify top signals
    expect(screen.getByText('High Urgency / Alarmist Wording')).toBeDefined();
    expect(screen.getByText('Shortened / Obfuscated Link Present')).toBeDefined();
  });

  it('displays error box when API request fails', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: false,
      status: 422,
      statusText: 'Unprocessable Entity',
      json: async () => ({ detail: 'Message cannot be empty.' }),
    } as Response);

    vi.stubGlobal('fetch', fetchMock);

    render(<TestLivePanel apiBaseUrl="http://localhost:8000" />);

    const textarea = screen.getByTestId('test-live-input');
    fireEvent.change(textarea, { target: { value: 'test msg' } });

    const submitBtn = screen.getByTestId('test-live-submit');
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(screen.getByTestId('live-error')).toBeDefined();
    });

    expect(screen.getByText(/Message cannot be empty/i)).toBeDefined();
  });
});
