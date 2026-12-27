import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { LinkCheck, ScoreResponse } from '../types';
import { LinkResults } from './LinkResults';
import '../landing.css';

type LandingProps = {
  apiBaseUrl: string;
};

type SignalReadout = {
  verdict: NonNullable<ScoreResponse['verdict']>;
  risk: number;
  latency: number;
  evidence: string[];
  links?: LinkCheck[];
  transform?: { label: string; text: string };
};

const scenarios: Array<{ label: string; sender: string; message: string; snapshot: SignalReadout }> = [
  {
    label: 'Bank OTP',
    sender: 'VK-HDFCBK',
    message: '123456 is your OTP for HDFC Bank NetBanking txn of Rs.4,250.00 at AMAZON. Valid for 5 mins. Do not share OTP with anyone. Bank never asks for OTP.',
    snapshot: {
      verdict: 'ALLOW', risk: 4.2, latency: 3.78,
      evidence: ['Verified DLT', 'Protective OTP markers'],
      transform: { label: 'PII redaction', text: '123456 → <OTP>' },
    },
  },
  {
    label: 'Fake sender',
    sender: 'AD-HDFC0K',
    message: 'Dear customer, your O T P for K Y C update is pending. Share O T P with our agent to avoid suspension. Call 9876501234.',
    snapshot: {
      verdict: 'BLOCK', risk: 100, latency: 2.0,
      evidence: ['Lookalike DLT header', 'Credential solicitation', 'Spaced letters'],
      transform: { label: 'Sender spoof', text: 'AD-HDFC0K → HDFCBK' },
    },
  },
  {
    label: 'Disguised text',
    sender: '+919876543210',
    message: 'URG3NT: Y0ur H D F C account is bl0cked. V3rify now at http://hdfc-secure.top/v or lose access.',
    snapshot: {
      verdict: 'BLOCK', risk: 100, latency: 1.29,
      evidence: ['Digits for letters', 'Spaced letters', 'Lookalike domain'],
      transform: { label: 'Decoded', text: 'URG3NT: Y0ur H D F C → urgent: your hdfc' },
    },
  },
  {
    label: 'KYC phishing',
    sender: 'VM-SBIUPD',
    message: 'SBI Alert: Your PAN is invalid. Rs.0 balance if not updated in 1 hr. Update: http://sbi-kyc-update.top/pan Call 9876543210.',
    snapshot: {
      verdict: 'BLOCK', risk: 100, latency: 1.53,
      evidence: ['Brand impersonation', 'High-abuse TLD', 'KYC suspension threat'],
      transform: { label: 'Domain impersonation', text: 'sbi-kyc-update.top ≠ sbi.co.in' },
    },
  },
];

const defaultExample = 2;
const officialDomains: Record<string, string> = { sbi: 'sbi.co.in', hdfc: 'hdfcbank.com' };

function liveReadout(score: ScoreResponse, message: string, sender?: string): SignalReadout {
  if (!score.verdict || !Object.hasOwn(verdicts, score.verdict) || !Number.isFinite(score.risk_score) || !Number.isFinite(score.latency_ms)) {
    throw new Error('Incomplete score response');
  }

  const impersonation = score.url_analysis?.impersonated_brands?.[0];
  const spoof = score.sender_analysis?.spoofed_target;
  const decoded = score.obfuscation;
  let transform: SignalReadout['transform'];

  if (impersonation && !decoded?.techniques.length) {
    const official = Object.hasOwn(officialDomains, impersonation.brand) ? officialDomains[impersonation.brand] : null;
    transform = {
      label: 'Domain impersonation',
      text: official ? `${impersonation.domain} ≠ ${official}` : impersonation.domain,
    };
  } else if (spoof) {
    transform = { label: 'Sender spoof', text: `${sender ?? score.sender_analysis?.normalized_header} → ${spoof}` };
  } else if (decoded?.techniques.length) {
    transform = { label: 'Decoded', text: decoded.deobfuscated_text };
  } else if (score.redacted_message && score.redacted_message !== message) {
    transform = { label: 'PII redaction', text: score.redacted_message };
  }

  return {
    verdict: score.verdict,
    risk: score.risk_score!,
    latency: score.latency_ms,
    evidence: score.signal_details?.length
      ? score.signal_details.filter(signal => signal.category !== 'url' || !score.url_analysis?.links?.length).sort((a, b) => Math.abs(b.score_impact) - Math.abs(a.score_impact))
        .slice(0, 3).map((signal) => signal.label)
      : (score.top_signals ?? []).slice(0, 3).map((signal) => signal.replaceAll('_', ' ')),
    links: score.url_analysis?.links,
    transform: score.url_analysis?.links?.length ? undefined : transform,
  };
}

function CipherBrand() {
  return (
    <a className="landing-brand" href="#/" aria-label="Cipher home">
      <svg viewBox="0 0 36 36" width="28" height="28" fill="none" stroke="currentColor" strokeWidth="1.75" aria-hidden="true">
        <path d="M18 2.5 33.5 11v14L18 33.5 2.5 25V11L18 2.5Z" />
        <path d="m24 14-6-3.5-6 3.5v8l6 3.5 6-3.5M18 18h9" />
      </svg>
      Cipher
    </a>
  );
}

function ScanIcon() {
  return (
    <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
      <path d="M3 8V5q0-2 2-2h3m8 0h3q2 0 2 2v3m0 8v3q0 2-2 2h-3M8 21H5q-2 0-2-2v-3M2 12h20M8 8h8m-8 8h5"/>
    </svg>
  );
}

const verdicts = { BLOCK: 'Block', ALLOW: 'Allow', FLAG_REVIEW: 'Review' };

function Result({ result }: { result: SignalReadout }) {
  return (
    <div className="decoder-result" data-verdict={result.verdict}>
      <div className="decoder-summary">
        <strong>
          <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor"
            strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M12 2 3.5 5v6c0 5.5 5 9.5 8.5 11 3.5-1.5 8.5-5.5 8.5-11V5Z"/>
            <path d={result.verdict === 'ALLOW' ? 'm8 12 3 3 5-6' : 'M12 7v5m0 4v-.2'}/>
          </svg>
          {verdicts[result.verdict]}
        </strong>
        <span>Risk <b>{result.risk}/100</b></span>
        <span>{result.latency.toFixed(2)} ms</span>
      </div>
      {result.transform && <div className="decoder-change">
        <span>{result.transform.label}</span>
        <code>{result.transform.text}</code>
      </div>}
      <LinkResults links={result.links}/>
      {result.evidence.length > 0 && (
        <ul aria-label="Matched evidence">
          {result.evidence.map((label, index) => <li key={index}>{label}</li>)}
        </ul>
      )}
    </div>
  );
}

function ChatLinks() {
  const bot = import.meta.env.VITE_CIPHER_TELEGRAM_BOT?.trim().replace(/^@/, '') ?? '';
  const number = import.meta.env.VITE_CIPHER_WHATSAPP_NUMBER?.trim().replace(/^\+/, '') ?? '';
  const sms = import.meta.env.VITE_CIPHER_SMS_NUMBER?.trim() ?? '';
  const telegram = /^[a-z0-9_]{2,29}bot$/i.test(bot);
  const whatsapp = /^[1-9][0-9]{6,14}$/.test(number);
  const smsNumber = /^\+[1-9][0-9]{6,14}$/.test(sms) ? sms : '';
  if (!telegram && !whatsapp && !smsNumber) return null;

  const parts: string[] = [];
  if (telegram) parts.push('telegram');
  if (whatsapp) parts.push('whatsapp');
  if (smsNumber) parts.push('sms');

  return (
    <div className="chat-links">
      <span>Forward a text to Cipher on</span>
      {telegram && <a href={'https://t.me/' + bot}>Telegram</a>}
      {parts.length > 1 && telegram && ' · '}
      {whatsapp && <a href={'https://wa.me/' + number}>WhatsApp</a>}
      {smsNumber && parts.length > 1 && (telegram || whatsapp) && ' · '}
      {smsNumber && <span>SMS {smsNumber}</span>}
    </div>
  );
}

function SignalDecoder({ apiBaseUrl }: LandingProps) {
  const [index, setIndex] = useState<number | null>(defaultExample);
  const [draft, setDraft] = useState('');
  const [sender, setSender] = useState('');
  const [linkMode, setLinkMode] = useState(false);
  const [url, setUrl] = useState('');
  const [checks, setChecks] = useState<LinkCheck[]>([]);
  const [error, setError] = useState('');
  const [result, setResult] = useState<SignalReadout | null>(scenarios[defaultExample].snapshot);
  const [status, setStatus] = useState<'snapshot' | 'scoring' | 'live' | 'unavailable' | 'editing'>('snapshot');
  const request = useRef<AbortController | null>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const sample = index === null ? null : scenarios[index];

  function cancelRequest() {
    request.current?.abort();
    request.current = null;
  }

  useEffect(() => cancelRequest, []);

  function clearResult() {
    cancelRequest();
    setResult(null);
    setChecks([]);
    setStatus('editing');
  }

  function edit(link: boolean) {
    setLinkMode(link);
    clearResult();
    setIndex(null);
    requestAnimationFrame(() => {
      input.current?.focus();
      input.current?.scrollIntoView?.({ block: 'center' });
    });
  }

  async function decode(selected: number | null) {
    cancelRequest();
    const controller = new AbortController();
    request.current = controller;
    const example = selected === null ? null : scenarios[selected];
    const checkLink = !example && linkMode;
    setLinkMode(checkLink);
    setChecks([]);
    const message = example?.message ?? draft.trim();
    const senderId = example?.sender ?? (sender.trim() || undefined);
    setError('Couldn’t check this right now. Check your connection and try again.');
    setIndex(selected);
    setResult(null);
    setStatus('scoring');

    function showFallback() {
      setResult(example?.snapshot ?? null);
      setStatus(example ? 'snapshot' : 'unavailable');
    }

    const timeout = window.setTimeout(() => {
      if (request.current !== controller) return;
      cancelRequest();
      showFallback();
    }, 5000);
    try {
      const response = await fetch(`${apiBaseUrl}/score${checkLink ? '/link' : ''}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(checkLink ? { url: url.trim() } : { message, sender_id: senderId, record_audit: false }),
        signal: controller.signal,
      });
      if (request.current !== controller) return;
      if (!response.ok) {
        if (checkLink && response.status === 422) setError('Enter one web address, such as example.org.');
        if (response.status === 401) setError('This service requires a key. Sign in to check your message.');
        if (response.status === 429) setError('Too many checks. Wait a minute and try again.');
        showFallback();
        return;
      }
      const data = await response.json();
      if (request.current !== controller) return;
      if (checkLink) {
        if (!data?.verdict || !Array.isArray(data.signals) || !Array.isArray(data.reasons)) {
          throw new Error('Incomplete link response');
        }
        setChecks([data]);
      } else if (data?.url_analysis?.only_links && data.url_analysis.links?.length) {
        setChecks(data.url_analysis.links);
      } else {
        setResult(liveReadout(data, message, senderId));
      }
      setStatus('live');
    } catch {
      if (request.current !== controller) return;
      showFallback();
    } finally {
      window.clearTimeout(timeout);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if ((linkMode ? url : draft).trim() && status !== 'scoring') void decode(null);
  }

  return (
    <div className="landing-wrap hero-content">
      <div className="landing-intro">
        <h1>Spot SMS scams<br/>before you tap.</h1>
        <p>Cipher checks the sender, links and wording of a text, then shows you what looks suspicious.</p>
        <div className="landing-actions">
          <button type="button" className="landing-button" onClick={() => edit(false)}><ScanIcon/>Check your SMS</button>
          <button className="link-action" type="button" onClick={() => edit(true)}>Check a link</button>
        </div>
        <ChatLinks/>
      </div>
      <section className="landing-decoder" aria-labelledby="decoder-title">
        <div className="decoder-head">
          <h2 id="decoder-title">
            <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor"
              strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M5 4h14q2 0 2 2v10q0 2-2 2H9l-6 4V6q0-2 2-2Z M8 9h8m-8 4h5"/>
            </svg>
            {linkMode ? 'Link checker' : 'SMS decoder'}
          </h2>
          <span role="status">
            {{ snapshot: 'Recorded sample', scoring: 'Checking…', live: 'Live result', unavailable: 'Check failed', editing: linkMode ? 'Your link' : 'Your message' }[status]}
          </span>
        </div>
        <div className="decoder-body">
          {sample ? (
            <>
              <div className="decoder-sender">From <code>{sample.sender}</code></div>
              <p className="decoder-message">{sample.message}</p>
            </>
          ) : (
            <form onSubmit={submit} onChange={clearResult} autoComplete="off">
              <textarea ref={input} aria-label={linkMode ? 'Link to check' : 'SMS to check'}
                placeholder={linkMode ? 'Paste a link or domain' : 'Paste a text message here'}
                rows={3} value={linkMode ? url : draft} required maxLength={2000} spellCheck={false}
                onChange={event => linkMode ? setUrl(event.target.value) : setDraft(event.target.value)}/>
              {!linkMode && <input aria-label="Sender ID (optional)" placeholder="Sender ID (optional)"
                value={sender} onChange={event => setSender(event.target.value)}/>}
              <div className="decoder-submit">
                <span>{linkMode ? 'Cipher checks the address without opening it or adding it to the audit log.' :
                  'Sent to Cipher\u2019s service without an audit entry. Remove private details first.'}</span>
                <button type="submit" className="landing-button"
                  disabled={!(linkMode ? url : draft).trim() || status === 'scoring'}>
                  {linkMode ? 'Check link' : 'Check SMS'}
                </button>
              </div>
            </form>
          )}
          <div aria-live="polite">
            {result && <Result result={result}/>}
            <LinkResults links={checks}/>
            {status === 'unavailable' && <p role="alert">{error}</p>}
          </div>
        </div>
        <div className="decoder-examples" role="group" aria-label="Try a sample SMS">
          {scenarios.map((item, i) => (
            <button type="button" key={item.sender} aria-pressed={index === i}
              onClick={() => void decode(i)}>{item.label}</button>
          ))}
        </div>
      </section>
    </div>
  );
}

// A static interference pattern keeps the message itself still and readable.
const signal = (
  <svg className="signal-wave" viewBox="0 0 1440 220" preserveAspectRatio="none"
    fill="none" stroke="currentColor" strokeWidth=".8" aria-hidden="true">
    {Array.from({ length: 48 }, (_, i) => (
      <path key={i} d={`M-10 ${48 + i * 3}
        C215 ${340 - i * 6}, 390 ${-75 + i * 7}, 680 ${132 + i}
        S1050 ${245 - i * 6}, 1210 ${127 - i}
        S1400 ${-22 + i * 5}, 1460 ${55 + i * 2}`}/>
    ))}
  </svg>
);

export function LandingPage({ apiBaseUrl }: LandingProps) {
  return (
    <div className="landing">
      <header className="landing-wrap landing-header">
        <CipherBrand/>
        <nav aria-label="Main">
          <a href="#how-it-works">How it works</a>
          <a href="#benchmark">Benchmark</a>
          <a href="#email">Email</a>
          <a href="#url">Links</a>
        </nav>
        <a className="landing-button console-link" href="#/console">
          Open console
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
            <path d="M3 13 13 3M4 3h9v9"/>
          </svg>
        </a>
      </header>
      <main>
        <div className="landing-hero">
          {signal}
          <SignalDecoder apiBaseUrl={apiBaseUrl}/>
        </div>
        <Benchmark/>
        <Pipeline/>
        <EmailChecker apiBaseUrl={apiBaseUrl}/>
        <UrlChecker apiBaseUrl={apiBaseUrl}/>
      </main>
      <footer className="landing-wrap landing-footer">
        <CipherBrand/>
        <a href="#/console/batch">Batch scanner</a>
        <a href="#/console/triage">Review queue</a>
        <a href="#/console/policy">Policy rules</a>
      </footer>
    </div>
  );
}

// Recorded run in results/benchmark_metrics.json v1.0.0. The console shows the server's current report.
const comparison = [
  ['Scams detected', '49/50', '6/50'],
  ['Bank OTPs misclassified', '0/10', '7/10'],
  ['Disguised scams detected', '10/10', '1/10'],
  ['Mean scoring time', '1.13 ms', '0.44 ms'],
];

function Benchmark() {
  const [compare, setCompare] = useState(false);
  return (
    <section id="benchmark" className="landing-benchmark" aria-labelledby="bench-heading">
      <div className="landing-wrap">
        <div className="benchmark-head">
          <h2 id="bench-heading">Cipher on 90 curated messages</h2>
          <button type="button" aria-pressed={compare} onClick={() => setCompare(!compare)}>
            {compare ? 'Hide comparison' : 'Compare with ML alone'}
          </button>
        </div>
        <dl>
          {comparison.map(([name, hybrid, ml]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{hybrid}</dd>
              {compare && <dd>ML alone <b>{ml}</b></dd>}
            </div>
          ))}
        </dl>
        {compare && <p>These results cover a small set of SMS messages used during development. They don’t measure standalone link detection. The 10 disguised scams are part of the 50 scam messages. <a href="#/console/benchmark">View full benchmark</a></p>}
      </div>
    </section>
  );
}

interface EmailResult { prediction: string; spam_probability: number; latency_ms: number }

function EmailChecker({ apiBaseUrl }: LandingProps) {
  const [subject, setSubject] = useState('');
  const [text, setText] = useState('');
  const [result, setResult] = useState<EmailResult | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true); setError(''); setResult(null);
    try {
      const response = await fetch(`${apiBaseUrl}/score/email`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ subject, text }),
      });
      if (!response.ok) throw new Error(String(response.status));
      setResult(await response.json());
    } catch {
      setError('Couldn’t check this email right now. Try again later.');
    } finally { setBusy(false); }
  }

  return (
    <section className="landing-wrap landing-split" id="email" aria-labelledby="email-heading">
      <div>
        <h2 id="email-heading">Check an email</h2>
        <p>Emails don’t behave like SMS, so Cipher uses a separate email model trained on the public SpamAssassin corpus and measured on held-out mail it never saw during training. Paste a subject and body to try it.</p>
      </div>
      <div className="landing-decoder">
        <div className="decoder-head"><h2>Email checker</h2><span role="status">{busy ? 'Checking…' : result ? 'Live result' : 'Your email'}</span></div>
        <div className="decoder-body">
          <form className="checker-form" onSubmit={submit} onChange={() => { setResult(null); setError(''); }} autoComplete="off">
            <input aria-label="Email subject" placeholder="Subject (optional)" value={subject}
              onChange={event => setSubject(event.target.value)} maxLength={500}/>
            <textarea aria-label="Email body" placeholder="Paste the email body here" rows={5}
              value={text} required maxLength={20000} spellCheck={false}
              onChange={event => setText(event.target.value)}/>
            <div className="decoder-submit">
              <span>Checked by the email model only. Nothing is stored.</span>
              <button type="submit" className="landing-button" disabled={!text.trim() || busy}>Check email</button>
            </div>
          </form>
          <div aria-live="polite">
            {result && (
              <div className="decoder-result" data-verdict={result.prediction === 'spam' ? 'BLOCK' : 'ALLOW'}>
                <div className="decoder-summary">
                  <strong>{result.prediction === 'spam' ? 'Likely spam' : 'Likely legit'}</strong>
                  <span><b>{Math.round(result.spam_probability * 100)}%</b> spam probability</span>
                  <span>{result.latency_ms.toFixed(1)} ms</span>
                </div>
              </div>
            )}
            {error && <p role="alert">{error}</p>}
          </div>
        </div>
      </div>
    </section>
  );
}

interface UrlResult {
  domain: string | null; heuristic_verdict: string; heuristic_reasons: string[];
  model_phishing_probability: number | null; model_verdict: string | null; latency_ms: number;
}

function UrlChecker({ apiBaseUrl }: LandingProps) {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState<UrlResult | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true); setError(''); setResult(null);
    try {
      const response = await fetch(`${apiBaseUrl}/score/url`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim() }),
      });
      if (!response.ok) throw new Error(String(response.status));
      setResult(await response.json());
    } catch {
      setError('Enter one web address and try again.');
    } finally { setBusy(false); }
  }

  const modelPct = result?.model_phishing_probability != null
    ? Math.round(result.model_phishing_probability * 100) : null;

  return (
    <section className="landing-wrap landing-split" id="url" aria-labelledby="url-heading">
      <div>
        <h2 id="url-heading">Check a link</h2>
        <p>Two independent checks on the address alone — never by opening the page. Rules catch brand impersonation and known patterns; a LightGBM model trained on PhiUSIIL phishing URLs plus Tranco top-site legit URLs scores structural signals like length, subdomains and suspicious endings.</p>
      </div>
      <div className="landing-decoder">
        <div className="decoder-head"><h2>Link checker</h2><span role="status">{busy ? 'Checking…' : result ? 'Live result' : 'Your link'}</span></div>
        <div className="decoder-body">
          <form className="checker-form" onSubmit={submit} onChange={() => { setResult(null); setError(''); }} autoComplete="off">
            <input aria-label="URL to check" placeholder="Paste a link or domain" value={url} required
              maxLength={2000} spellCheck={false} onChange={event => setUrl(event.target.value)}/>
            <div className="decoder-submit">
              <span>Cipher checks the address without opening it.</span>
              <button type="submit" className="landing-button" disabled={!url.trim() || busy}>Check link</button>
            </div>
          </form>
          <div aria-live="polite">
            {result && (
              <div className="decoder-result" data-verdict={result.heuristic_verdict === 'NO_OBVIOUS_RISK' ? 'ALLOW' : 'BLOCK'}>
                <div className="decoder-summary">
                  <strong>{result.heuristic_verdict.replaceAll('_', ' ').toLowerCase()}</strong>
                  {modelPct != null && <span><b>{modelPct}%</b> phishing probability (model)</span>}
                  <span>{result.latency_ms.toFixed(1)} ms</span>
                </div>
                <ul aria-label="Link reasons">
                  {result.heuristic_reasons.map(reason => <li key={reason}>{reason}</li>)}
                </ul>
              </div>
            )}
            {error && <p role="alert">{error}</p>}
          </div>
        </div>
      </div>
    </section>
  );
}

const stages = [
  ['Read disguised words', 'Cipher joins spaced letters and replaces lookalike characters so the models can read the original request.', 'URG3NT: Y0ur H D F C', 'urgent: your hdfc'],
  ['Check the sender and links', 'Cipher compares the sender ID and linked domains with known bank details. Here a personal number claims to represent HDFC.', 'hdfc-secure.top', 'Expected domain: hdfcbank.com'],
  ['Score the message', 'FastText reads the wording. LightGBM weighs features such as urgency and URLs. Logistic regression combines their predictions before Cipher adds the sender and domain checks.', 'Unverified sender + lookalike domain', 'Risk score: 100/100'],
  ['Apply your policy', 'Your rules and thresholds determine whether to allow, review or block the message. Cipher masks detected personal details before writing audit entries.', 'Default policy for this example', 'Block'],
];

function Pipeline() {
  const [step, setStep] = useState(0);
  return (
    <section className="landing-wrap landing-split" id="how-it-works" aria-labelledby="pipeline-heading">
      <div>
        <h2 id="pipeline-heading">How Cipher reads<br/>a disguised text</h2>
        <div className="steps">
          {stages.map(([name], i) => (
            <button key={name} type="button" onClick={() => setStep(i)} aria-pressed={step === i}>
              {name}
              <svg width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
                <path d="M6 3l6 6-6 6"/>
              </svg>
            </button>
          ))}
        </div>
      </div>
      <div className="stage" aria-live="polite">
        <div className="stage-example">
          <code>{stages[step][2]}</code>
          <svg width="24" height="32" viewBox="0 0 24 32" stroke="currentColor" strokeWidth="1.5" fill="none" aria-hidden="true">
            <path d="M12 2v28m-9-9 9 9 9-9"/>
          </svg>
          <code>{stages[step][3]}</code>
        </div>
        <p>{stages[step][1]}</p>
      </div>
    </section>
  );
}

