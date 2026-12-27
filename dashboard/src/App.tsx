import { lazy, Suspense, useEffect, useState } from 'react';
import { LandingPage } from './components/LandingPage';
import { API_BASE_URL } from './config';
import type { OpsTab } from './OperationsConsole';

const OperationsConsole = lazy(() => import('./OperationsConsole'));

function readRoute(hash: string): OpsTab | null {
  if (hash === '#/console') return 'overview';
  const match = /^#\/console\/(overview|batch|triage|policy|benchmark)$/.exec(hash);
  return match ? match[1] as OpsTab : null;
}

export function App() {
  const [hash, setHash] = useState(() => window.location.hash);
  const activeTab = readRoute(hash);

  useEffect(() => {
    const syncHash = () => setHash(window.location.hash);
    window.addEventListener('hashchange', syncHash);
    return () => window.removeEventListener('hashchange', syncHash);
  }, []);

  useEffect(() => {
    if (activeTab || hash === '#/' || !hash) {
      if (window.scrollY) window.scrollTo(0, 0);
    } else {
      document.getElementById(hash.slice(1))?.scrollIntoView?.();
    }
  }, [hash, activeTab]);

  function navigate(nextHash: string) {
    window.location.hash = nextHash;
    setHash(nextHash);
  }

  function openConsole(tab: OpsTab = 'overview') {
    navigate(tab === 'overview' ? '#/console' : `#/console/${tab}`);
  }

  return activeTab ? (
    <Suspense fallback={<div className="loading-container" role="status" data-testid="loading-state">Loading Cipher Dashboard Analytics...</div>}>
      <OperationsConsole activeTab={activeTab} setActiveTab={openConsole} />
    </Suspense>
  ) : (
    <LandingPage apiBaseUrl={API_BASE_URL} />
  );
}

export default App;
