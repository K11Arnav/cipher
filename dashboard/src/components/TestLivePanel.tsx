import React, { useState } from 'react';
import type { ScoreResponse } from '../types';
import { LinkResults } from './LinkResults';

interface TestLivePanelProps {
  apiBaseUrl?: string;
  onScored?: () => void;
}

interface PresetOption {
  label: string;
  senderId?: string;
  text: string;
}

const PRESETS: PresetOption[] = [
  {
    label: 'Urgent Bank Scam',
    text: 'URGENT: Your bank account #4829 has been compromised. Verify your identity immediately at http://bit.ly/bank-verify or your account will be suspended.',
  },
  {
    label: 'Legit OTP',
    text: 'Your login verification code for MyApp is 482910. Do not share this code with anyone.',
  },
  {
    label: 'Spam Promo',
    text: 'Flash sale! Get 50% off all shoes today only. Shop now at https://example.com/sale',
  },
  {
    label: 'Legit HDFC OTP',
    senderId: 'VK-HDFCBK',
    text: '482910 is your OTP for HDFC Bank NetBanking txn of Rs 15,000. Do not share OTP with anyone. Valid for 5 mins.',
  },
  {
    label: 'Modern KYC Phishing',
    senderId: 'VM-SBIUPD',
    text: 'Dear Customer, Your SBI YONO account has been suspended today. Update PAN & KYC immediately https://sbi-kyc-update.top/login or account permanently blocked.',
  },
  {
    label: 'Leetspeak Evasion',
    senderId: '+919876543210',
    text: 'URG3NT: Y0ur H D F C a/c is bl0cked. V3rify KYC n0w at bit.ly/hdfc-kyc or call +919876543210',
  },
  {
    label: 'Spoofed Sender',
    senderId: 'AD-HDFC0K',
    text: 'Your debit card ending 4421 is temporarily blocked. Share OTP to reactivate or click tinyurl.com/hdfc-unblock',
  },
];

const SIGNAL_METADATA: Record<
  string,
  {
    label: string;
    feature: string;
    contribution: string;
    direction: string;
    directionType: 'scam' | 'spam' | 'legit';
  }
> = {
  urgency_score: {
    label: 'High Urgency / Alarmist Wording',
    feature: 'urgency_score',
    contribution: '+ High Risk (+0.35)',
    direction: 'Scam Trigger',
    directionType: 'scam',
  },
  url_is_shortened: {
    label: 'Shortened / Obfuscated Link Present',
    feature: 'url_is_shortened',
    contribution: '+ High Risk (+0.40)',
    direction: 'Scam / Phishing',
    directionType: 'scam',
  },
  has_otp_request: {
    label: 'Authentication / OTP Request',
    feature: 'has_otp_request',
    contribution: '+ Med Risk (+0.25)',
    direction: 'Credential Theft Risk',
    directionType: 'scam',
  },
  has_currency_amount: {
    label: 'Financial Amount Mentioned',
    feature: 'has_currency_amount',
    contribution: '+ Med Risk (+0.20)',
    direction: 'Financial Scam/Spam',
    directionType: 'spam',
  },
  has_url: {
    label: 'External Web Link Included',
    feature: 'has_url',
    contribution: '+ Med Risk (+0.20)',
    direction: 'Spam / Phishing Link',
    directionType: 'spam',
  },
};

const CLASSES = ['legit', 'spam', 'scam'] as const;

const CHECKS = [
  ['Adversarial normalization', 'Reads through altered spelling and spacing.'],
  ['DLT sender spoof check', 'Checks the sender header for lookalikes.'],
  ['URL and brand impersonation', 'Looks for suspicious links and brand mismatches.'],
  ['Hybrid LightGBM + FastText ensemble', 'Combines message features and text predictions.'],
  ['PII redaction', 'Masks sensitive values in the audit copy.'],
] as const;

const ICON_PATHS = {
  shield: 'M12 22s7-3.5 7-10V5l-7-3-7 3v7c0 6.5 7 10 7 10Z',
  check: 'm5 12 4 4L19 6',
  alert: 'M12 8v5m0 3h.01M10.3 4.8 3 18h18L13.7 4.8a2 2 0 0 0-3.4 0Z',
  clock: 'M12 7v5l3 2m6-2a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z',
};

function InspectionIcon({ name }: { name: keyof typeof ICON_PATHS }) {
  return (
    <svg className="inspection-icon" viewBox="0 0 24 24" width="14" height="14"
      fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round"
      strokeLinejoin="round" aria-hidden="true">
      <path d={ICON_PATHS[name]} />
    </svg>
  );
}

export function TestLivePanel({
  apiBaseUrl = 'http://localhost:8000',
  onScored,
}: TestLivePanelProps) {
  const [message, setMessage] = useState<string>('');
  const [senderId, setSenderId] = useState<string>('');
  const [status, setStatus] = useState<'idle' | 'loading' | 'success' | 'error'>('idle');
  const [scored, setScored] = useState<{
    result: ScoreResponse;
    request: { message: string; sender_id?: string };
  } | null>(null);
  const result = scored?.result;
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [feedbackStatus, setFeedbackStatus] = useState<'idle' | 'submitting' | 'submitted' | 'error'>('idle');
  const [feedbackLabel, setFeedbackLabel] = useState<string | null>(null);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!message.trim() || status === 'loading' || feedbackStatus === 'submitting') return;

    setStatus('loading');
    setErrorMessage(null);
    setFeedbackStatus('idle');
    setFeedbackLabel(null);
    setFeedbackError(null);

    const trimmedSender = senderId.trim();
    const requestPayload = trimmedSender
      ? { message: message.trim(), sender_id: trimmedSender }
      : { message: message.trim() };

    try {
      const response = await fetch(`${apiBaseUrl}/score`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(requestPayload),
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(
          errorData.detail || `HTTP Error ${response.status}: ${response.statusText}`
        );
      }

      const data: ScoreResponse = await response.json();
      setScored({ result: data, request: requestPayload });
      setStatus('success');
      onScored?.();
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to score message');
      setStatus('error');
    }
  };

  const handleSubmitFeedback = async (correctLabel: 'legit' | 'spam' | 'scam') => {
    if (!scored || feedbackStatus === 'submitting' || feedbackStatus === 'submitted') return;
    setFeedbackStatus('submitting');
    setFeedbackError(null);
    try {
      const response = await fetch(`${apiBaseUrl}/feedback`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          audit_id: scored.result.audit_id,
          original_prediction: scored.result.prediction,
          correct_label: correctLabel,
          ...scored.request,
        }),
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(
          errorData.detail || `HTTP Error ${response.status}: ${response.statusText}`
        );
      }

      setFeedbackLabel(correctLabel);
      setFeedbackStatus('submitted');
      onScored?.();
    } catch (err) {
      setFeedbackError(err instanceof Error ? err.message : 'Failed to submit feedback');
      setFeedbackStatus('error');
    }
  };

  const getPredictionBadgeClass = (pred: string) => {
    switch (pred.toLowerCase()) {
      case 'legit':
        return 'badge-legit';
      case 'spam':
        return 'badge-spam';
      case 'scam':
        return 'badge-scam';
      default:
        return 'badge-default';
    }
  };

  const getVerdictClass = (verdict: string) => {
    switch (verdict) {
      case 'ALLOW':
        return 'verdict-allow';
      case 'FLAG_REVIEW':
        return 'verdict-review';
      case 'BLOCK':
        return 'verdict-block';
      default:
        return '';
    }
  };

  const getSeverityClass = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical':
        return 'severity-critical';
      case 'high':
        return 'severity-high';
      case 'medium':
        return 'severity-medium';
      case 'low':
        return 'severity-low';
      case 'safe':
        return 'severity-safe';
      default:
        return 'severity-low';
    }
  };

  const formatImpact = (impact: number) => {
    return impact >= 0 ? `+${impact.toFixed(2)}` : impact.toFixed(2);
  };

  const getConfidenceText = (res: ScoreResponse) => {
    const predKey = res.prediction.toLowerCase() as 'legit' | 'spam' | 'scam';
    const prob = res.probabilities[predKey] ?? 0;
    return `${(prob * 100).toFixed(1)}%`;
  };

  const senderAnalysis = result?.sender_analysis;
  const hasSenderAnalysis = Boolean(
    senderAnalysis &&
      (senderAnalysis.raw_sender ||
        senderAnalysis.spoofed_target ||
        senderAnalysis.brand_mismatch)
  );
  const hasRealSignalDetails = Boolean(
    result?.signal_details && result.signal_details.length > 0
  );

  return (
    <div className="card inspector-split" data-testid="test-live-panel">
      <section className="inspector-composer" aria-labelledby="composer-title">
        <h2 id="composer-title" className="card-title">Test Live Message Scoring</h2>
        <p className="card-subtitle">
          Enter a message or choose a preset to inspect its risk signals.
        </p>

        <div className="presets-container">
          <span className="presets-label">Presets</span>
          <div className="presets-buttons">
            {PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                className="preset-btn"
                onClick={() => {
                  setMessage(preset.text);
                  setSenderId(preset.senderId ?? '');
                }}
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleSubmit} className="test-live-form">
          <label className="sender-input-row">
            <span>Sender ID <span className="field-hint">(optional)</span></span>
            <input
              type="text"
              className="sender-input"
              value={senderId}
              onChange={(e) => setSenderId(e.target.value)}
              placeholder="e.g. VK-HDFCBK"
              data-testid="test-live-sender-input"
            />
          </label>

          <label className="sender-input-row">
            <span>SMS message</span>
            <textarea
              className="test-live-textarea"
              rows={5}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Paste an SMS message or link"
              data-testid="test-live-input"
            />
          </label>

          <div className="form-actions">
            <button
              type="submit"
              className="submit-btn"
              disabled={status === 'loading' || feedbackStatus === 'submitting' || !message.trim()}
              data-testid="test-live-submit"
            >
              {status === 'loading' ? (
                <span className="btn-loading">
                  <span className="spinner-sm"></span> Scoring…
                </span>
              ) : (
                'Test Live'
              )}
            </button>
          </div>
        </form>

        {status === 'error' && errorMessage && (
          <div className="live-error-box" role="alert" data-testid="live-error">
            <InspectionIcon name="alert" /> {errorMessage}
          </div>
        )}
      </section>

      <section className="inspector-dossier" aria-labelledby="dossier-title" aria-busy={status === 'loading'}>
        <h2 id="dossier-title" className="card-title">Inspection dossier</h2>
        {status !== 'success' && (
          <div className="dossier-empty">
            {status === 'loading' ? (
              <p role="status">Scoring message…</p>
            ) : (
              <>
                <p className="card-subtitle">Score a message to see its verdict, probabilities, and supporting evidence.</p>
                <dl className="dossier-checks">
                  {CHECKS.map(([title, description]) => (
                    <div key={title}>
                      <InspectionIcon name="check" />
                      <dt>{title}</dt>
                      <dd>{description}</dd>
                    </div>
                  ))}
                </dl>
              </>
            )}
          </div>
        )}

        {status === 'success' && result && (
          <div className="live-result-container" data-testid="live-result">
            <div className="result-header">
              <div className="prediction-summary">
                {result.verdict && (
                  <span
                    className={`verdict-badge ${getVerdictClass(result.verdict)}`}
                    data-testid="live-verdict-badge"
                  >
                    {result.verdict}
                  </span>
                )}
                <span className="summary-label">Prediction:</span>
                <span className={`prediction-badge ${getPredictionBadgeClass(result.prediction)}`}>
                  {result.prediction.toUpperCase()}
                </span>
                <span className="confidence-text">
                  Confidence: <strong>{getConfidenceText(result)}</strong>
                </span>
                {typeof result.risk_score === 'number' && (
                  <span className="risk-score-pill" data-testid="live-risk-score">
                    Risk score: <strong>{result.risk_score}</strong>/100
                  </span>
                )}
                {result.scam_category && (
                  <span className="category-chip" data-testid="live-scam-category">
                    {result.scam_category}
                  </span>
                )}
              </div>
              <div className="latency-callout">
                <InspectionIcon name="clock" /> Latency: <strong>{result.latency_ms.toFixed(1)} ms</strong>
              </div>
            </div>

            {result.verdict && result.policy_reason && (
              <div className="policy-reason-callout" data-testid="live-policy-reason">
                <InspectionIcon name="shield" /> <strong>Policy decision</strong> {result.policy_reason}
              </div>
            )}

            <LinkResults links={result.url_analysis?.links}/>

            {hasSenderAnalysis && senderAnalysis && (
              <div className="sender-strip" data-testid="live-sender-strip">
                <span className="summary-label"><InspectionIcon name="shield" /> Sender &amp; DLT verification</span>
                {senderAnalysis.raw_sender && (
                  <code>{senderAnalysis.raw_sender}</code>
                )}
                {senderAnalysis.dlt_category && (
                  <span className="category-chip">{senderAnalysis.dlt_category}</span>
                )}
                {senderAnalysis.is_verified_dlt ? (
                  <span className="sender-verified"><InspectionIcon name="check" /> Verified DLT header</span>
                ) : (
                  !senderAnalysis.spoofed_target &&
                  !senderAnalysis.brand_mismatch && (
                    <span className="category-chip">
                      {senderAnalysis.sender_type || 'Unverified Sender'}
                    </span>
                  )
                )}
                {senderAnalysis.spoofed_target && (
                  <span className="sender-alert">
                    <InspectionIcon name="alert" /> Spoofed Target: {senderAnalysis.spoofed_target}
                  </span>
                )}
                {senderAnalysis.brand_mismatch && (
                  <span className="sender-alert">
                    <InspectionIcon name="alert" /> Brand Mismatch: {senderAnalysis.brand_mismatch}
                  </span>
                )}
              </div>
            )}

            <div className="probability-breakdown">
              <h3 className="breakdown-title">Class probabilities</h3>
              {CLASSES.map((c) => {
                const prob = result.probabilities[c] ?? 0;
                const pct = (prob * 100).toFixed(1);
                return (
                  <div key={c} className="prob-row">
                    <span className="prob-label">{c}</span>
                    <div className="prob-bar-track">
                      <div
                        className={`prob-bar-fill fill-${c}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    <span className="prob-value">{pct}%</span>
                  </div>
                );
              })}
            </div>

            <div className="top-signals-section">
              <h3 className="signals-title">Risk signals and evidence</h3>
              {hasRealSignalDetails && result.signal_details ? (
                <div className="signals-table-container">
                  <table className="signals-table" data-testid="real-signals-table">
                    <thead>
                      <tr>
                        <th>Signal</th>
                        <th>Category</th>
                        <th>Matched Evidence</th>
                        <th>Impact</th>
                        <th>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.signal_details.map((detail) => (
                        <tr key={detail.id}>
                          <td>{detail.label}</td>
                          <td>
                            <span className="category-chip">{detail.category}</span>
                          </td>
                          <td>
                            <code>{detail.evidence}</code>
                          </td>
                          <td className="contrib-val">{formatImpact(detail.score_impact)}</td>
                          <td>
                            <span className={`direction-badge ${getSeverityClass(detail.severity)}`}>
                              {detail.severity}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : result.top_signals.length === 0 ? (
                <p className="no-signals-text">
                  <InspectionIcon name="check" /> No high-risk anomaly signals triggered for this message.
                </p>
              ) : (
                <div className="signals-table-container">
                  <table className="signals-table">
                    <thead>
                      <tr>
                        <th>Signal Description</th>
                        <th>Feature</th>
                        <th>Contribution</th>
                        <th>Direction</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.top_signals.map((sig) => {
                        const meta = SIGNAL_METADATA[sig] || {
                          label: sig,
                          feature: sig,
                          contribution: '+ Risk Triggered',
                          direction: 'Risk Driver',
                          directionType: 'scam',
                        };
                        return (
                          <tr key={sig}>
                            <td>{meta.label}</td>
                            <td>
                              <code>{meta.feature}</code>
                            </td>
                            <td className="contrib-val">{meta.contribution}</td>
                            <td>
                              <span className={`direction-badge dir-${meta.directionType}`}>
                                {meta.direction}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {result.model_breakdown && (
              <details className="model-breakdown-section" data-testid="live-model-breakdown">
                <summary className="signals-title">
                  Model agreement breakdown <span className="field-hint">({formatImpact(result.model_breakdown.threat_boost)} threat boost)</span>
                </summary>
                <div className="signals-table-container">
                <table className="signals-table model-table">
                  <thead>
                    <tr>
                      <th scope="col">Model</th>
                      <th scope="col">Legit</th>
                      <th scope="col">Spam</th>
                      <th scope="col">Scam</th>
                    </tr>
                  </thead>
                  <tbody>
                    {([
                      ['LightGBM', result.model_breakdown.lightgbm],
                      ['FastText', result.model_breakdown.fasttext],
                      ['ML Ensemble', result.model_breakdown.ml_ensemble],
                      ['Hybrid Final', result.model_breakdown.hybrid_final],
                    ] as const).map(([label, probs]) => (
                      <tr key={label}>
                        <th scope="row">{label}</th>
                        {CLASSES.map((c) => <td key={c}>{((probs[c] ?? 0) * 100).toFixed(1)}%</td>)}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
            )}

            {result.pii_detected && result.redacted_message && (
              <div className="pii-box" data-testid="live-pii-box">
                <div className="pii-box-header">
                  <strong>PII redaction</strong>
                  {result.pii_entities &&
                    Object.entries(result.pii_entities)
                      .filter(([, count]) => count > 0)
                      .map(([entity, count]) => (
                        <span key={entity} className="pii-chip">
                          {entity.toUpperCase()}: {count}
                        </span>
                      ))}
                </div>
                <div className="pii-redacted-text">
                  <code>
                    {result.redacted_message.split(/(\[[A-Z_]+\])/g).map((part, index) =>
                      /^\[[A-Z_]+\]$/.test(part) ? <mark key={index}>{part}</mark> : part
                    )}
                  </code>
                </div>
              </div>
            )}

            {result.prediction && (
              <div className="feedback-bar" data-testid="live-feedback-bar">
                <span className="summary-label">Analyst feedback</span>
                {feedbackStatus === 'submitted' && feedbackLabel ? (
                  <span className="feedback-confirm" role="status" data-testid="live-feedback-confirmation">
                    <InspectionIcon name="check" /> Feedback submitted: marked as <strong>{feedbackLabel.toUpperCase()}</strong>
                  </span>
                ) : (
                  <div className="feedback-actions">
                    <button
                      type="button"
                      className="feedback-btn"
                      disabled={feedbackStatus === 'submitting'}
                      onClick={() => handleSubmitFeedback('legit')}
                      data-testid="feedback-btn-legit"
                    >
                      Actually Legit
                    </button>
                    <button
                      type="button"
                      className="feedback-btn"
                      disabled={feedbackStatus === 'submitting'}
                      onClick={() => handleSubmitFeedback('spam')}
                      data-testid="feedback-btn-spam"
                    >
                      Actually Spam
                    </button>
                    <button
                      type="button"
                      className="feedback-btn"
                      disabled={feedbackStatus === 'submitting'}
                      onClick={() => handleSubmitFeedback('scam')}
                      data-testid="feedback-btn-scam"
                    >
                      Actually Scam
                    </button>
                  </div>
                )}
                {feedbackStatus === 'error' && feedbackError && (
                  <span className="feedback-error" role="alert">{feedbackError}</span>
                )}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
