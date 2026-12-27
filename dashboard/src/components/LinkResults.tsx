import type { LinkCheck } from '../types';
import './LinkResults.css';

const labels = {
  LIKELY_SCAM: 'Likely scam',
  SUSPICIOUS: 'Suspicious link',
  UNKNOWN: 'Destination unknown',
  NO_OBVIOUS_RISK: 'No obvious warning signs',
};

export function LinkResults({ links }: { links?: LinkCheck[] }) {
  if (!links?.length) return null;
  return (
    <section className="link-results" aria-label="Link checks">
      {links.map((link, index) => (
        <div className="link-check" data-status={link.verdict} key={index}>
          <strong>{links.length > 1 && `Link ${index + 1} · `}{labels[link.verdict]}</strong>
          {link.domain && <code dir="ltr">{link.domain.replaceAll('.', '[.]')}</code>}
          {link.signals.length > 0 && link.reasons.map(reason => <p key={reason}>{reason}</p>)}
        </div>
      ))}
      <small>Address check only. Cipher didn’t visit the site or follow redirects.</small>
    </section>
  );
}
