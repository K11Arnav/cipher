import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { API_BASE_URL } from '../config';

const response = (payload: unknown) => ({ ok: true, json: async () => payload });
const score = { verdict: 'ALLOW', risk_score: 4.2, latency_ms: 1.2, top_signals: ['verified_sender'] };
const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

describe('Cipher landing page', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    window.history.replaceState(null, '', '/');
  });

  it('links only configured chat destinations and never includes the message in the URL', () => {
    vi.stubEnv('VITE_CIPHER_TELEGRAM_BOT', '@CipherExampleBot');
    vi.stubEnv('VITE_CIPHER_WHATSAPP_NUMBER', '+15551234567');
    const { rerender } = render(<App />);
    expect(screen.getByRole('link', { name: 'Telegram' })).toHaveAttribute('href', 'https://t.me/CipherExampleBot');
    expect(screen.getByRole('link', { name: 'WhatsApp' })).toHaveAttribute('href', 'https://wa.me/15551234567');
    vi.stubEnv('VITE_CIPHER_TELEGRAM_BOT', 'bad/link');
    vi.stubEnv('VITE_CIPHER_WHATSAPP_NUMBER', '');
    rerender(<App />);
    expect(screen.queryByText('Forward a text to Cipher on')).not.toBeInTheDocument();
  });

  it('checks just the address, explains the warning, and clears it on edit', async () => {
    const mock = vi.fn().mockResolvedValue(response({
      domain: 'paypal.billing.example', verdict: 'LIKELY_SCAM',
      reasons: ['The address uses a brand name on an unofficial domain.'],
      signals: ['brand_impersonation_domain'],
    }));
    vi.stubGlobal('fetch', mock);
    render(<App />);
    click('Check a link');
    expect(screen.queryByLabelText('Sender ID (optional)')).not.toBeInTheDocument();
    const field = screen.getByLabelText('Link to check');
    fireEvent.change(field, { target: { value: '  paypal.billing.example  ' } });
    expect(mock).not.toHaveBeenCalled();
    const decoder = within(screen.getByRole('region', { name: 'Link checker' }));
    fireEvent.click(decoder.getByRole('button', { name: 'Check link' }));
    expect(await screen.findByText('Likely scam')).toBeInTheDocument();
    expect(mock.mock.calls[0][0]).toBe(`${API_BASE_URL}/score/link`);
    expect(JSON.parse(mock.mock.calls[0][1].body)).toEqual({ url: 'paypal.billing.example' });
    expect(screen.getByText('paypal[.]billing[.]example').closest('a')).toBeNull();
    expect(screen.getByText(/unofficial domain/)).toBeInTheDocument();
    fireEvent.change(field, { target: { value: 'example.org' } });
    expect(screen.queryByText('Likely scam')).not.toBeInTheDocument();
  });

  it('explains invalid addresses without showing a sample result', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 422 }));
    render(<App />);
    click('Check a link');
    fireEvent.change(screen.getByLabelText('Link to check'), { target: { value: 'not a link' } });
    const decoder = within(screen.getByRole('region', { name: 'Link checker' }));
    fireEvent.click(decoder.getByRole('button', { name: 'Check link' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter one web address');
    expect(screen.queryByText('Recorded sample')).not.toBeInTheDocument();
  });

  it('shows separate link verdicts alongside the message verdict', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response({
      ...score, verdict: 'FLAG_REVIEW', url_analysis: { only_links: false, links: [
        { domain: 'example.org', verdict: 'NO_OBVIOUS_RISK', signals: [], reasons: [] },
        { domain: 'bit.ly', verdict: 'UNKNOWN', signals: ['url_shortened'], reasons: ['Short link.'] },
      ] },
    })));
    render(<App />);
    click('Check your SMS');
    fireEvent.change(screen.getByLabelText('SMS to check'), { target: { value: 'See example.org and bit.ly/abc' } });
    click('Check SMS');
    expect(await screen.findByText('Review')).toBeInTheDocument();
    expect(screen.getByText('Link 1 · No obvious warning signs')).toBeInTheDocument();
    expect(screen.getByText('Link 2 · Destination unknown')).toBeInTheDocument();
  });

  it('shows an identified recording without contacting any API on load', () => {
    render(<App />);
    expect(screen.getByText('Recorded sample')).toBeInTheDocument();
    expect(screen.getByText('Block')).toBeInTheDocument();
    expect(screen.getByRole('link', {name: 'Open console'})).toHaveAttribute('href', '#/console');
    expect(fetch).not.toHaveBeenCalled();
  });

  it('scores the selected example with its sender and ignores superseded results', async () => {
    let finish!: (value: unknown) => void;
    const mock = vi.fn().mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
      .mockResolvedValueOnce(response(score));
    vi.stubGlobal('fetch', mock);
    render(<App />);
    click('Fake sender');
    click('Bank OTP');
    expect(mock.mock.calls[0][1].signal.aborted).toBe(true);
    expect(mock.mock.calls[1][0]).toBe(`${API_BASE_URL}/score`);
    expect(JSON.parse(mock.mock.calls[1][1].body)).toMatchObject({
      sender_id: 'VK-HDFCBK', record_audit: false,
    });
    expect(await screen.findByText('Live result')).toBeInTheDocument();
    await act(async () => finish(response({ ...score, verdict: 'BLOCK' })));
    expect(screen.getByText('Allow')).toBeInTheDocument();
    expect(screen.getByText('verified sender')).toBeInTheDocument();
  });

  it('only submits a custom message on request and discards the verdict on edit', async () => {
    const mock = vi.fn().mockResolvedValue(response({ ...score, verdict: 'FLAG_REVIEW' }));
    vi.stubGlobal('fetch', mock);
    render(<App />);
    click('Check your SMS');
    const field = screen.getByRole('textbox', {name: 'SMS to check'});
    expect(screen.getByRole('button', {name: 'Check SMS'})).toBeDisabled();
    fireEvent.change(field, {target: {value: ' Test message '}});
    expect(mock).not.toHaveBeenCalled();
    click('Check SMS');
    expect(await screen.findByText('Review')).toBeInTheDocument();
    expect(JSON.parse(mock.mock.calls[0][1].body)).toEqual({message: 'Test message', record_audit: false});
    fireEvent.change(field, {target: {value: 'Updated message'}});
    expect(screen.queryByText('Review')).not.toBeInTheDocument();
  });

  it('includes an optional sender and explains an API rate limit', async () => {
    const mock = vi.fn().mockResolvedValue({ ok: false, status: 429 });
    vi.stubGlobal('fetch', mock);
    render(<App />);
    click('Check your SMS');
    fireEvent.change(screen.getByLabelText('SMS to check'), {target: {value: 'Test message'}});
    fireEvent.change(screen.getByLabelText('Sender ID (optional)'), {target: {value: ' AD-HDFC0K '}});
    click('Check SMS');
    expect(await screen.findByRole('alert')).toHaveTextContent('Wait a minute');
    expect(JSON.parse(mock.mock.calls[0][1].body).sender_id).toBe('AD-HDFC0K');
  });

  it('uses recorded results only for known examples when offline', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
    render(<App />);
    click('Bank OTP');
    expect(await screen.findByText('Recorded sample')).toBeInTheDocument();
    expect(screen.getByText('Allow')).toBeInTheDocument();
    click('Check your SMS');
    fireEvent.change(screen.getByRole('textbox', {name: 'SMS to check'}), {target: {value: 'Hello'}});
    click('Check SMS');
    expect(await screen.findByRole('alert')).toHaveTextContent('Couldn’t check');
    expect(screen.queryByText('Allow')).not.toBeInTheDocument();
    expect(screen.queryByText('Recorded sample')).not.toBeInTheDocument();
  });

  it('explains the example and compares the benchmark', async () => {
    render(<App />);
    click('Compare with ML alone');
    expect(screen.getByText('6/50')).toBeInTheDocument();
    click('Check the sender and links');
    expect(screen.getByText('Expected domain: hdfcbank.com')).toBeInTheDocument();
    // No API integration snippet: Cipher has no public API URL to show.
    expect(screen.queryByText(/localhost/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Python' })).not.toBeInTheDocument();
  });

  it('opens a console deep link and can return home even when the API is down', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 503 }));
    window.history.replaceState(null, '', '/#/console/triage');
    render(<App />);
    expect(await screen.findByTestId('error-state')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('link', {name: 'Cipher home'}));
    await waitFor(() => expect(screen.getByText('SMS decoder')).toBeInTheDocument());
  });
});
