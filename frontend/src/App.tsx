import { useCallback, useEffect, useState } from 'react';
import {
  apiClient,
  clearStoredSession,
  getStoredToken,
  getStoredUser,
  setUnauthorizedHandler,
} from './api/client';
import type { UserInfo } from './api/types';
import { RoleBadge } from './components/Badges';
import { CallsAuditInspectorView } from './views/CallsAuditInspectorView';
import { HumanReviewQueueView } from './views/HumanReviewQueueView';
import { LoginView } from './views/LoginView';
import { MetricsOverviewView } from './views/MetricsOverviewView';
import { PolicyRegistryView } from './views/PolicyRegistryView';

type TabKey = 'overview' | 'calls' | 'reviews' | 'policies';

export function App() {
  const [user, setUser] = useState<UserInfo | null>(() => {
    const token = getStoredToken();
    const storedUser = getStoredUser();
    return token && storedUser ? storedUser : null;
  });
  const [activeTab, setActiveTab] = useState<TabKey>('overview');
  const [inspectCallId, setInspectCallId] = useState<string | null>(null);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);

  const handleUnauthorized = useCallback(() => {
    setUser(null);
    setSessionNotice('Session expired or unauthorized. Please sign in again.');
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(handleUnauthorized);
    return () => setUnauthorizedHandler(null);
  }, [handleUnauthorized]);

  useEffect(() => {
    const token = getStoredToken();
    if (token && !user) {
      apiClient
        .getMe()
        .then((me) => setUser(me))
        .catch(() => {
          clearStoredSession();
          setUser(null);
        });
    }
  }, [user]);

  function handleSignOut() {
    clearStoredSession();
    setUser(null);
    setActiveTab('overview');
    setSessionNotice(null);
  }

  function handleLoginSuccess(loggedInUser: UserInfo) {
    setSessionNotice(null);
    setUser(loggedInUser);
    setActiveTab('overview');
  }

  function handleInspectCallFromReviews(callId: string) {
    setInspectCallId(callId);
    setActiveTab('calls');
  }

  const clearInitialCall = useCallback(() => {
    setInspectCallId(null);
  }, []);

  if (!user) {
    return (
      <div className="app-unauth">
        {sessionNotice && (
          <div className="session-banner" role="alert">
            {sessionNotice}
          </div>
        )}
        <LoginView onLoginSuccess={handleLoginSuccess} />
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-left">
          <div className="brand-mark brand-mark-sm" aria-hidden="true">
            VG
          </div>
          <div>
            <h1 className="topbar-title">VoxGuard AI</h1>
            <span className="topbar-subtitle">Safety Audit Operations</span>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Primary navigation">
          <button
            type="button"
            className={`nav-tab ${activeTab === 'overview' ? 'nav-tab-active' : ''}`}
            onClick={() => setActiveTab('overview')}
          >
            Overview
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === 'calls' ? 'nav-tab-active' : ''}`}
            onClick={() => setActiveTab('calls')}
          >
            Calls &amp; Audits
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === 'reviews' ? 'nav-tab-active' : ''}`}
            onClick={() => setActiveTab('reviews')}
          >
            Review Queue
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === 'policies' ? 'nav-tab-active' : ''}`}
            onClick={() => setActiveTab('policies')}
          >
            Policies
          </button>
        </nav>

        <div className="topbar-user">
          <span className="username-label" data-testid="current-username">
            {user.username}
          </span>
          <RoleBadge role={user.role} />
          <button type="button" className="btn btn-ghost btn-xs" onClick={handleSignOut}>
            Sign Out
          </button>
        </div>
      </header>

      <main className="main-content">
        {activeTab === 'overview' && <MetricsOverviewView />}
        {activeTab === 'calls' && (
          <CallsAuditInspectorView
            userRole={user.role}
            initialCallId={inspectCallId}
            onClearInitialCall={clearInitialCall}
          />
        )}
        {activeTab === 'reviews' && (
          <HumanReviewQueueView
            userRole={user.role}
            onInspectCall={handleInspectCallFromReviews}
          />
        )}
        {activeTab === 'policies' && <PolicyRegistryView userRole={user.role} />}
      </main>
    </div>
  );
}

export default App;
