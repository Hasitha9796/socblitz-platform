import React, { useEffect, useState } from 'react';
import { Router, Route, Switch, Redirect, useHistory, useLocation } from 'react-router-dom';
import { EuiPage, EuiPageBody, EuiPageHeader, EuiTabs, EuiTab, EuiSpacer, EuiText, EuiNotificationBadge, EuiBadge } from '@elastic/eui';
import type { History } from 'history';
import type { CoreStart } from '../../../../src/core/public';
import type { WorkflowApi } from '../services/api';
import { WorkflowsPage, TemplatesPage } from './workflows';
import { EditorPage } from './editor';
import { ApprovalsPage, OverviewPage, RunPage, RunsPage, SettingsPage } from './pages';

export interface AppDeps { core: CoreStart; api: WorkflowApi }

const TABS = [
  { id: 'overview', label: 'Overview', path: '/' },
  { id: 'workflows', label: 'Workflows', path: '/workflows' },
  { id: 'templates', label: 'Templates', path: '/templates' },
  { id: 'runs', label: 'Runs', path: '/runs' },
  { id: 'approvals', label: 'Approvals', path: '/approvals' },
  { id: 'settings', label: 'Settings', path: '/settings' },
];

const Nav = ({ pending }: { pending: number }) => {
  const history = useHistory();
  const { pathname } = useLocation();
  const current = pathname === '/' ? 'overview' : TABS.slice(1).find((t) => pathname.startsWith(t.path))?.id ?? 'overview';
  return (
    <EuiTabs>
      {TABS.map((t) => (
        <EuiTab key={t.id} isSelected={current === t.id} onClick={() => history.push(t.path)}>
          {t.label}{t.id === 'approvals' && pending > 0 && <>{' '}<EuiNotificationBadge color="accent">{pending}</EuiNotificationBadge></>}
        </EuiTab>
      ))}
    </EuiTabs>
  );
};

export const WorkflowApp = ({ history, core, api }: AppDeps & { history: History }) => {
  const [canWrite, setCanWrite] = useState(false);
  const [pending, setPending] = useState(0);
  const [paused, setPaused] = useState(false);
  useEffect(() => {
    let stop = false;
    const load = async () => {
      try {
        const s = await api.status();
        if (stop) return;
        setCanWrite(s.can_write);
        setPaused(s.paused);
        const a = await api.approvals();
        if (!stop) setPending(a.length);
      } catch { /* status errors are shown on the pages */ }
    };
    load();
    const t = setInterval(load, 15000);
    return () => { stop = true; clearInterval(t); };
  }, [api]);
  const deps = { core, api, canWrite };
  return (
    <Router history={history}>
      <EuiPage restrictWidth={false} paddingSize="l">
        <EuiPageBody component="main">
          <EuiPageHeader
            pageTitle={<span>Response Workflows {paused && <EuiBadge color="danger">automation paused</EuiBadge>} {!canWrite && <EuiBadge color="hollow">read-only</EuiBadge>}</span>}
            description={
              <EuiText size="s" color="subdued">
                Automated playbooks that turn an alert into a handled incident: enrich, decide, ask an analyst when it matters, contain through Wazuh active
                response and SocBlitz Forensics, open and update the case, and tell the right people — every step recorded.
              </EuiText>
            }
            bottomBorder
          />
          <Nav pending={pending} />
          <EuiSpacer size="m" />
          <Switch>
            <Route exact path="/" render={() => <OverviewPage {...deps} />} />
            <Route exact path="/workflows" render={() => <WorkflowsPage {...deps} />} />
            <Route path="/workflows/:id" render={({ match }) => <EditorPage key={match.params.id} {...deps} id={decodeURIComponent(match.params.id)} />} />
            <Route exact path="/templates" render={() => <TemplatesPage {...deps} />} />
            <Route exact path="/runs" render={() => <RunsPage {...deps} />} />
            <Route path="/runs/:id" render={({ match }) => <RunPage {...deps} id={decodeURIComponent(match.params.id)} />} />
            <Route exact path="/approvals" render={() => <ApprovalsPage {...deps} />} />
            <Route exact path="/settings" render={() => <SettingsPage {...deps} />} />
            <Redirect to="/" />
          </Switch>
        </EuiPageBody>
      </EuiPage>
    </Router>
  );
};
