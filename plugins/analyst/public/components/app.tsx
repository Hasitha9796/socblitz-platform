import React, { useEffect, useState } from 'react';
import { Router, Route, Switch, Redirect, useHistory, useLocation } from 'react-router-dom';
import { EuiPage, EuiPageBody, EuiPageHeader, EuiTabs, EuiTab, EuiSpacer, EuiText, EuiNotificationBadge, EuiBadge } from '@elastic/eui';
import type { History } from 'history';
import type { CoreStart } from '../../../../src/core/public';
import type { AnalystApi, StatusWithAccess } from '../services/api';
import { OverviewPage } from './overview';
import { IncidentsPage } from './incidents';
import { IncidentPage } from './incident';
import { ClientsPage } from './clients';
import { SettingsPage } from './settings';

export interface AppDeps { core: CoreStart; api: AnalystApi; canWrite: boolean }

const TABS = [
  { id: 'overview', label: 'Overview', path: '/' },
  { id: 'incidents', label: 'Incidents', path: '/incidents' },
  { id: 'review', label: 'Needs review', path: '/review' },
  { id: 'approvals', label: 'Approvals', path: '/approvals' },
  { id: 'clients', label: 'Clients', path: '/clients' },
  { id: 'settings', label: 'Settings', path: '/settings' },
];

const Nav = ({ review, approvals }: { review: number; approvals: number }) => {
  const history = useHistory();
  const { pathname } = useLocation();
  const current = pathname === '/' ? 'overview' : TABS.slice(1).find((t) => pathname.startsWith(t.path))?.id ?? 'overview';
  return (
    <EuiTabs>
      {TABS.map((t) => (
        <EuiTab key={t.id} isSelected={current === t.id} onClick={() => history.push(t.path)}>
          {t.label}{t.id === 'review' && review > 0 && <>{' '}<EuiNotificationBadge color="accent">{review}</EuiNotificationBadge></>}
          {t.id === 'approvals' && approvals > 0 && <>{' '}<EuiNotificationBadge color="accent">{approvals}</EuiNotificationBadge></>}
        </EuiTab>
      ))}
    </EuiTabs>
  );
};

export const AnalystApp = ({ history, core, api }: Omit<AppDeps, 'canWrite'> & { history: History }) => {
  const [status, setStatus] = useState<StatusWithAccess>();
  const [review, setReview] = useState(0);
  const [approvals, setApprovals] = useState(0);
  useEffect(() => {
    let stop = false;
    const load = async () => {
      try {
        const s = await api.status();
        if (stop) return;
        setStatus(s);
        const r = await api.incidents({ status: 'review', size: 1 });
        if (!stop) setReview(r.total);
        const p = await api.incidents({ pending: true, size: 1 });
        if (!stop) setApprovals(p.total);
      } catch { /* status errors are shown on the pages */ }
    };
    load();
    const t = setInterval(load, 15000);
    return () => { stop = true; clearInterval(t); };
  }, [api]);
  const deps = { core, api, canWrite: !!status?.can_write };
  const state = !status ? null
    : !status.enabled ? <EuiBadge color="default">off</EuiBadge>
    : status.mode === 'shadow' ? <EuiBadge color="warning">shadow mode — decides, does not act</EuiBadge>
    : <EuiBadge color="success">active</EuiBadge>;
  return (
    <Router history={history}>
      <EuiPage restrictWidth={false} paddingSize="l">
        <EuiPageBody component="main">
          <EuiPageHeader
            pageTitle={<span>AI Analyst {state} {status && !status.can_write && <EuiBadge color="hollow">read-only</EuiBadge>}</span>}
            description={
              <EuiText size="s" color="subdued">
                An autonomous Tier-1 analyst: groups new alerts into incidents, investigates each one with Claude and the SOC's own data, closes false positives,
                opens cases for real threats and emails the affected client. Escalations are then investigated in depth (timeline, scope, root cause) and containment is
                proposed for an analyst to approve — approved actions run through Workflows. Every decision is explained, auditable and correctable.
              </EuiText>
            }
            bottomBorder
          />
          <Nav review={review} approvals={approvals} />
          <EuiSpacer size="m" />
          <Switch>
            <Route exact path="/" render={() => <OverviewPage {...deps} status={status} />} />
            <Route exact path="/incidents" render={() => <IncidentsPage {...deps} />} />
            <Route exact path="/review" render={() => <IncidentsPage {...deps} fixedStatus="review" />} />
            <Route exact path="/approvals" render={() => <IncidentsPage {...deps} pendingOnly />} />
            <Route path="/incidents/:id" render={({ match }) => <IncidentPage key={match.params.id} {...deps} id={decodeURIComponent(match.params.id)} />} />
            <Route exact path="/clients" render={() => <ClientsPage {...deps} />} />
            <Route exact path="/settings" render={() => <SettingsPage {...deps} />} />
            <Redirect to="/" />
          </Switch>
        </EuiPageBody>
      </EuiPage>
    </Router>
  );
};
