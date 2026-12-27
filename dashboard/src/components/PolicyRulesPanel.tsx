import { useEffect, useState } from 'react';
import type { CSSProperties, FormEvent } from 'react';
import type { CustomRule, PolicyConfig } from '../types';

const sectionTitleStyle: CSSProperties = {
  margin: '0 0 0.75rem 0',
  fontSize: '0.95rem',
  fontWeight: 600,
  color: 'var(--ink-primary)',
};

const fieldLabelStyle: CSSProperties = {
  display: 'block',
  fontSize: '0.78rem',
  fontWeight: 500,
  color: 'var(--ink-muted)',
  marginBottom: '0.2rem',
};

const fieldStyle: CSSProperties = {
  width: '100%',
  padding: '0.4rem 0.6rem',
  fontSize: '0.85rem',
  color: 'var(--ink-primary)',
  backgroundColor: 'var(--bg-surface)',
  borderColor: 'var(--border-hairline)',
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

function CheckIcon() {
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
      <path d="m5 12 4.5 4.5L19 7" />
    </svg>
  );
}

function RemoveIcon() {
  return (
    <svg
      width="12"
      height="12"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M18 6 6 18" />
      <path d="m6 6 12 12" />
    </svg>
  );
}

interface Props {
  apiBaseUrl: string;
}

interface BannerMessage {
  type: 'success' | 'error';
  text: string;
}

function normalizePolicy(raw: unknown): PolicyConfig {
  let source: unknown = raw;
  if (raw && typeof raw === 'object' && 'policy' in raw) {
    source = (raw as { policy?: unknown }).policy;
  }
  const obj =
    source && typeof source === 'object' ? (source as Partial<PolicyConfig>) : {};
  return {
    scam_block_threshold:
      typeof obj.scam_block_threshold === 'number' ? obj.scam_block_threshold : 0.65,
    scam_review_threshold:
      typeof obj.scam_review_threshold === 'number' ? obj.scam_review_threshold : 0.35,
    spam_block_threshold:
      typeof obj.spam_block_threshold === 'number' ? obj.spam_block_threshold : 0.8,
    protect_verified_dlt_otps:
      typeof obj.protect_verified_dlt_otps === 'boolean' ? obj.protect_verified_dlt_otps : true,
    allowlist_senders: Array.isArray(obj.allowlist_senders) ? obj.allowlist_senders : [],
    allowlist_domains: Array.isArray(obj.allowlist_domains) ? obj.allowlist_domains : [],
    blocklist_senders: Array.isArray(obj.blocklist_senders) ? obj.blocklist_senders : [],
    blocklist_domains: Array.isArray(obj.blocklist_domains) ? obj.blocklist_domains : [],
    custom_rules: Array.isArray(obj.custom_rules) ? obj.custom_rules : [],
  };
}

function extractPolicy(raw: unknown): PolicyConfig | null {
  if (!raw || typeof raw !== 'object') return null;
  let source: unknown = raw;
  if ('policy' in raw) {
    source = (raw as { policy?: unknown }).policy;
  }
  if (!source || typeof source !== 'object') return null;
  const candidate = source as Partial<PolicyConfig>;
  if (
    typeof candidate.scam_block_threshold === 'number' &&
    typeof candidate.scam_review_threshold === 'number' &&
    typeof candidate.spam_block_threshold === 'number' &&
    Array.isArray(candidate.custom_rules)
  ) {
    return normalizePolicy(candidate);
  }
  return null;
}

function extractRule(raw: unknown): CustomRule | null {
  if (!raw || typeof raw !== 'object') return null;
  let source: unknown = raw;
  if ('rule' in raw) {
    source = (raw as { rule?: unknown }).rule;
  }
  if (!source || typeof source !== 'object') return null;
  const candidate = source as Partial<CustomRule>;
  if (typeof candidate.id === 'string' && typeof candidate.name === 'string') {
    return {
      id: candidate.id,
      name: candidate.name,
      pattern: candidate.pattern ?? '',
      match_type: candidate.match_type ?? 'keyword',
      action: candidate.action ?? 'BLOCK',
      category: candidate.category ?? 'custom_rule',
      enabled: candidate.enabled ?? true,
      created_at: candidate.created_at ?? new Date().toISOString(),
    };
  }
  return null;
}

function actionBadgeClass(action: string): string {
  switch (action) {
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

interface TagEditorProps {
  label: string;
  items: string[];
  onChange: (items: string[]) => void;
  placeholder: string;
  testId: string;
}

function TagEditor({ label, items, onChange, placeholder, testId }: TagEditorProps) {
  const [draft, setDraft] = useState<string>('');

  const addItem = () => {
    const value = draft.trim();
    if (!value) return;
    if (!items.includes(value)) {
      onChange([...items, value]);
    }
    setDraft('');
  };

  return (
    <div style={{ marginBottom: '0.9rem' }} data-testid={testId}>
      <div
        style={{
          fontSize: '0.82rem',
          fontWeight: 600,
          color: 'var(--ink-secondary)',
          marginBottom: '0.4rem',
        }}
      >
        {label}
      </div>
      <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', marginBottom: '0.4rem' }}>
        {items.length === 0 ? (
          <span style={{ fontSize: '0.8rem', color: 'var(--ink-muted)' }}>None configured</span>
        ) : (
          items.map((item) => (
            <span
              key={item}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                padding: '0.15rem 0.55rem',
                borderRadius: '9999px',
                backgroundColor: 'var(--bg-subtle)',
                border: '1px solid var(--border-hairline)',
                color: 'var(--ink-primary)',
                fontSize: '0.78rem',
                fontWeight: 500,
              }}
            >
              {item}
              <button
                type="button"
                onClick={() => onChange(items.filter((v) => v !== item))}
                aria-label={`Remove ${item}`}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  background: 'transparent',
                  border: 'none',
                  color: 'var(--ink-muted)',
                  cursor: 'pointer',
                  padding: 0,
                  lineHeight: 1,
                }}
              >
                <RemoveIcon />
              </button>
            </span>
          ))
        )}
      </div>
      <div style={{ display: 'flex', gap: '0.4rem' }}>
        <input
          type="text"
          className="test-live-textarea"
          style={{ ...fieldStyle, flex: 1, padding: '0.4rem 0.65rem' }}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              addItem();
            }
          }}
          placeholder={placeholder}
          data-testid={`${testId}-input`}
        />
        <button
          type="button"
          className="preset-btn"
          onClick={addItem}
          data-testid={`${testId}-add`}
        >
          Add
        </button>
      </div>
    </div>
  );
}

export function PolicyRulesPanel({ apiBaseUrl }: Props) {
  const [policy, setPolicy] = useState<PolicyConfig | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState<boolean>(false);
  const [saveBanner, setSaveBanner] = useState<BannerMessage | null>(null);

  const [ruleName, setRuleName] = useState<string>('');
  const [ruleMatchType, setRuleMatchType] = useState<CustomRule['match_type']>('keyword');
  const [rulePattern, setRulePattern] = useState<string>('');
  const [ruleAction, setRuleAction] = useState<CustomRule['action']>('BLOCK');
  const [ruleBusy, setRuleBusy] = useState<boolean>(false);
  const [ruleBanner, setRuleBanner] = useState<BannerMessage | null>(null);
  const [pendingRuleId, setPendingRuleId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const loadPolicy = async () => {
      setLoading(true);
      setLoadError(null);
      try {
        const response = await fetch(`${apiBaseUrl}/policy`);
        if (!response.ok) {
          const errorData = await response.json().catch(() => ({}));
          throw new Error(
            (errorData as { detail?: string }).detail ||
              `HTTP Error ${response.status}: ${response.statusText}`
          );
        }
        const data = await response.json();
        if (!cancelled) {
          setPolicy(normalizePolicy(data));
        }
      } catch (err) {
        if (!cancelled) {
          setLoadError(err instanceof Error ? err.message : 'Failed to load policy');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    loadPolicy();
    return () => {
      cancelled = true;
    };
  }, [apiBaseUrl]);

  const updatePolicy = (patch: Partial<PolicyConfig>) => {
    setPolicy((prev) => (prev ? { ...prev, ...patch } : prev));
  };

  const handleSavePolicy = async () => {
    if (!policy) return;
    setSaving(true);
    setSaveBanner(null);
    try {
      const response = await fetch(`${apiBaseUrl}/policy`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(policy),
      });
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(
          (errorData as { detail?: string }).detail ||
            `HTTP Error ${response.status}: ${response.statusText}`
        );
      }
      const data = await response.json().catch(() => null);
      const returnedPolicy = extractPolicy(data);
      if (returnedPolicy) {
        setPolicy(returnedPolicy);
      }
      setSaveBanner({ type: 'success', text: 'Policy saved successfully.' });
    } catch (err) {
      setSaveBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to save policy',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleCreateRule = async (e: FormEvent) => {
    e.preventDefault();
    const name = ruleName.trim();
    const pattern = rulePattern.trim();
    if (!name || !pattern) {
      setRuleBanner({ type: 'error', text: 'Rule name and pattern are required.' });
      return;
    }
    setRuleBusy(true);
    setRuleBanner(null);
    try {
      const response = await fetch(`${apiBaseUrl}/rules`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          match_type: ruleMatchType,
          pattern,
          action: ruleAction,
        }),
      });
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(
          (errorData as { detail?: string }).detail ||
            `HTTP Error ${response.status}: ${response.statusText}`
        );
      }
      const data = await response.json().catch(() => null);
      const createdRule = extractRule(data);
      const returnedPolicy = extractPolicy(data);
      if (createdRule) {
        setPolicy((prev) =>
          prev ? { ...prev, custom_rules: [...prev.custom_rules, createdRule] } : prev
        );
      } else if (returnedPolicy) {
        setPolicy(returnedPolicy);
      } else {
        const fallbackRule: CustomRule = {
          id: `local-${Date.now()}`,
          name,
          pattern,
          match_type: ruleMatchType,
          action: ruleAction,
          category: 'custom_rule',
          enabled: true,
          created_at: new Date().toISOString(),
        };
        setPolicy((prev) =>
          prev ? { ...prev, custom_rules: [...prev.custom_rules, fallbackRule] } : prev
        );
      }
      setRuleName('');
      setRulePattern('');
      setRuleMatchType('keyword');
      setRuleAction('BLOCK');
      setRuleBanner({ type: 'success', text: `Rule "${name}" created.` });
    } catch (err) {
      setRuleBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to create rule',
      });
    } finally {
      setRuleBusy(false);
    }
  };

  const handleToggleRule = async (rule: CustomRule) => {
    setPendingRuleId(rule.id);
    setRuleBanner(null);
    try {
      const response = await fetch(`${apiBaseUrl}/rules/${rule.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !rule.enabled }),
      });
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(
          (errorData as { detail?: string }).detail ||
            `HTTP Error ${response.status}: ${response.statusText}`
        );
      }
      const data = await response.json().catch(() => null);
      const updatedRule = extractRule(data);
      const returnedPolicy = extractPolicy(data);
      if (returnedPolicy) {
        setPolicy(returnedPolicy);
      } else {
        setPolicy((prev) =>
          prev
            ? {
                ...prev,
                custom_rules: prev.custom_rules.map((r) =>
                  r.id === rule.id
                    ? updatedRule
                      ? { ...r, ...updatedRule }
                      : { ...r, enabled: !r.enabled }
                    : r
                ),
              }
            : prev
        );
      }
    } catch (err) {
      setRuleBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to update rule',
      });
    } finally {
      setPendingRuleId(null);
    }
  };

  const handleDeleteRule = async (rule: CustomRule) => {
    setPendingRuleId(rule.id);
    setRuleBanner(null);
    try {
      const response = await fetch(`${apiBaseUrl}/rules/${rule.id}`, {
        method: 'DELETE',
      });
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(
          (errorData as { detail?: string }).detail ||
            `HTTP Error ${response.status}: ${response.statusText}`
        );
      }
      setPolicy((prev) =>
        prev
          ? { ...prev, custom_rules: prev.custom_rules.filter((r) => r.id !== rule.id) }
          : prev
      );
    } catch (err) {
      setRuleBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to delete rule',
      });
    } finally {
      setPendingRuleId(null);
    }
  };

  if (loading) {
    return (
      <div className="card" data-testid="policy-rules-panel">
        <h2 className="card-title">Policy Thresholds &amp; Custom Threat Rules</h2>
        <p className="card-subtitle">Loading policy configuration...</p>
      </div>
    );
  }

  if (loadError || !policy) {
    return (
      <div className="card" data-testid="policy-rules-panel">
        <h2 className="card-title">Policy Thresholds &amp; Custom Threat Rules</h2>
        <div
          className="live-error-box"
          style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}
          data-testid="policy-load-error"
        >
          <AlertIcon /> {loadError || 'Policy configuration unavailable.'}
        </div>
      </div>
    );
  }

  const thresholds: Array<{
    key: 'scam_block_threshold' | 'scam_review_threshold' | 'spam_block_threshold';
    label: string;
    description: string;
  }> = [
    {
      key: 'scam_block_threshold',
      label: 'Scam Block Threshold',
      description: 'Scam probability at or above this value is blocked immediately.',
    },
    {
      key: 'scam_review_threshold',
      label: 'Scam Review Threshold',
      description: 'Scam probability at or above this value is queued for analyst review.',
    },
    {
      key: 'spam_block_threshold',
      label: 'Spam Block Threshold',
      description: 'Spam probability at or above this value is blocked for spam predictions.',
    },
  ];

  return (
    <div className="card" data-testid="policy-rules-panel">
      <h2 className="card-title">Policy Thresholds &amp; Custom Threat Rules</h2>
      <p className="card-subtitle">
        Configure verdict thresholds, protective DLT OTP guards, sender/domain allowlists and
        blocklists, and custom threat rules.
      </p>

      <section>
        <h3 style={sectionTitleStyle}>Threshold Controls</h3>
        {thresholds.map(({ key, label, description }) => (
          <div key={key} style={{ marginBottom: '0.9rem' }}>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: '0.25rem',
              }}
            >
              <label
                htmlFor={`policy-${key}`}
                style={{ fontSize: '0.88rem', color: 'var(--ink-primary)' }}
              >
                {label}
              </label>
              <strong
                style={{
                  color: 'var(--accent)',
                  fontVariantNumeric: 'tabular-nums',
                  fontWeight: 600,
                }}
                data-testid={`policy-${key}-value`}
              >
                {policy[key].toFixed(2)}
              </strong>
            </div>
            <input
              id={`policy-${key}`}
              type="range"
              min={0.05}
              max={0.99}
              step={0.01}
              value={policy[key]}
              onChange={(e) => updatePolicy({ [key]: Number(e.target.value) })}
              style={{ width: '100%', accentColor: 'var(--accent)' }}
              data-testid={`policy-${key}`}
            />
            <div style={{ fontSize: '0.75rem', color: 'var(--ink-muted)' }}>{description}</div>
          </div>
        ))}

        <label
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.5rem',
            fontSize: '0.88rem',
            color: 'var(--ink-primary)',
            cursor: 'pointer',
          }}
        >
          <input
            type="checkbox"
            checked={policy.protect_verified_dlt_otps}
            onChange={(e) => updatePolicy({ protect_verified_dlt_otps: e.target.checked })}
            style={{ accentColor: 'var(--accent)' }}
            data-testid="policy-protect-dlt-otps"
          />
          Protect verified transactional OTPs from false positives
        </label>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.75rem',
            marginTop: '1rem',
            padding: '0.75rem 0.9rem',
            backgroundColor: 'var(--bg-subtle)',
            border: '1px solid var(--border-hairline)',
            borderRadius: '0.5rem',
          }}
        >
          <button
            type="button"
            className="submit-btn"
            onClick={handleSavePolicy}
            disabled={saving}
            data-testid="policy-save-btn"
          >
            {saving ? (
              <span className="btn-loading">
                <span className="spinner-sm"></span> Saving...
              </span>
            ) : (
              'Save Policy'
            )}
          </button>
          {saveBanner && (
            <span
              data-testid="policy-save-banner"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.35rem',
                fontSize: '0.85rem',
                color: saveBanner.type === 'success' ? 'var(--allow-fg)' : 'var(--block-fg)',
              }}
            >
              {saveBanner.type === 'success' ? <CheckIcon /> : <AlertIcon />}
              {saveBanner.text}
            </span>
          )}
        </div>
      </section>

      <section
        style={{
          borderTop: '1px solid var(--border-hairline)',
          marginTop: '1.25rem',
          paddingTop: '1.25rem',
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
          gap: '1.5rem',
        }}
      >
        <div>
          <h3 style={sectionTitleStyle}>Allowlists</h3>
          <TagEditor
            label="Verified DLT Headers (allowlist_senders)"
            items={policy.allowlist_senders}
            onChange={(items) => updatePolicy({ allowlist_senders: items })}
            placeholder="e.g. HDFCBK"
            testId="policy-allowlist-senders"
          />
          <TagEditor
            label="Allowlisted Domains"
            items={policy.allowlist_domains}
            onChange={(items) => updatePolicy({ allowlist_domains: items })}
            placeholder="e.g. hdfcbank.com"
            testId="policy-allowlist-domains"
          />
        </div>

        <div>
          <h3 style={sectionTitleStyle}>Blocklists</h3>
          <TagEditor
            label="Blocklisted Senders"
            items={policy.blocklist_senders}
            onChange={(items) => updatePolicy({ blocklist_senders: items })}
            placeholder="e.g. +91-9999999999"
            testId="policy-blocklist-senders"
          />
          <TagEditor
            label="Blocklisted Domains"
            items={policy.blocklist_domains}
            onChange={(items) => updatePolicy({ blocklist_domains: items })}
            placeholder="e.g. scam-link.top"
            testId="policy-blocklist-domains"
          />
        </div>
      </section>

      <section
        style={{
          borderTop: '1px solid var(--border-hairline)',
          marginTop: '1.25rem',
          paddingTop: '1.25rem',
        }}
      >
        <h3 style={sectionTitleStyle}>Custom Threat Rules Builder</h3>

        <form
          onSubmit={handleCreateRule}
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
            gap: '0.6rem',
            alignItems: 'end',
            marginBottom: '0.75rem',
          }}
        >
          <div>
            <label style={fieldLabelStyle}>Rule Name</label>
            <input
              type="text"
              className="test-live-textarea"
              style={fieldStyle}
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder="e.g. Block fake KYC links"
              data-testid="rule-name-input"
            />
          </div>
          <div>
            <label style={fieldLabelStyle}>Match Type</label>
            <select
              className="test-live-textarea"
              style={fieldStyle}
              value={ruleMatchType}
              onChange={(e) => setRuleMatchType(e.target.value as CustomRule['match_type'])}
              data-testid="rule-match-type-select"
            >
              <option value="keyword">keyword</option>
              <option value="regex">regex</option>
              <option value="domain">domain</option>
              <option value="sender">sender</option>
            </select>
          </div>
          <div>
            <label style={fieldLabelStyle}>Pattern</label>
            <input
              type="text"
              className="test-live-textarea"
              style={fieldStyle}
              value={rulePattern}
              onChange={(e) => setRulePattern(e.target.value)}
              placeholder="e.g. kyc-update.top"
              data-testid="rule-pattern-input"
            />
          </div>
          <div>
            <label style={fieldLabelStyle}>Action</label>
            <select
              className="test-live-textarea"
              style={fieldStyle}
              value={ruleAction}
              onChange={(e) => setRuleAction(e.target.value as CustomRule['action'])}
              data-testid="rule-action-select"
            >
              <option value="BLOCK">BLOCK</option>
              <option value="FLAG_REVIEW">FLAG_REVIEW</option>
              <option value="ALLOW">ALLOW</option>
            </select>
          </div>
          <div>
            <button
              type="submit"
              className="submit-btn"
              disabled={ruleBusy}
              data-testid="rule-create-btn"
            >
              {ruleBusy ? 'Creating...' : 'Add Rule'}
            </button>
          </div>
        </form>

        {ruleBanner && (
          <div
            data-testid="rule-banner"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.35rem',
              fontSize: '0.85rem',
              marginBottom: '0.6rem',
              color: ruleBanner.type === 'success' ? 'var(--allow-fg)' : 'var(--block-fg)',
            }}
          >
            {ruleBanner.type === 'success' ? <CheckIcon /> : <AlertIcon />}
            {ruleBanner.text}
          </div>
        )}

        {policy.custom_rules.length === 0 ? (
          <p style={{ color: 'var(--ink-muted)', fontSize: '0.85rem', margin: 0 }}>
            No custom threat rules configured yet.
          </p>
        ) : (
          <div className="table-container" style={{ fontVariantNumeric: 'tabular-nums' }}>
            <table className="metrics-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Match Type</th>
                  <th>Pattern</th>
                  <th>Action</th>
                  <th>Status</th>
                  <th>Controls</th>
                </tr>
              </thead>
              <tbody>
                {policy.custom_rules.map((rule) => (
                  <tr key={rule.id}>
                    <td className="font-semibold" style={{ color: 'var(--ink-primary)' }}>
                      {rule.name}
                    </td>
                    <td>
                      <code>{rule.match_type}</code>
                    </td>
                    <td>
                      <code>{rule.pattern}</code>
                    </td>
                    <td>
                      <span className={`prediction-badge ${actionBadgeClass(rule.action)}`}>
                        {rule.action}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`prediction-badge ${
                          rule.enabled ? 'badge-legit' : 'badge-default'
                        }`}
                      >
                        {rule.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="preset-btn"
                          disabled={pendingRuleId === rule.id}
                          onClick={() => handleToggleRule(rule)}
                          data-testid={`rule-toggle-${rule.id}`}
                        >
                          {rule.enabled ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          type="button"
                          className="preset-btn"
                          disabled={pendingRuleId === rule.id}
                          onClick={() => handleDeleteRule(rule)}
                          style={{
                            borderColor: 'var(--block-border)',
                            color: 'var(--block-fg)',
                          }}
                          data-testid={`rule-delete-${rule.id}`}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
