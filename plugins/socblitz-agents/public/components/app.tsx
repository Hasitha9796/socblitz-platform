import React from 'react';
import { Router, Route, Switch, Redirect, useHistory, useLocation } from 'react-router-dom';
import { EuiPage, EuiPageBody, EuiPageHeader, EuiTabs, EuiTab, EuiSpacer, EuiText } from '@elastic/eui';
import type { History } from 'history';
import type { CoreStart } from '../../../../src/core/public';
import { PLUGIN_NAME } from '../../common';
import type { WazuhApi } from '../services/wazuh_api';
import type { PackagesApi } from '../services/packages_api';
import type { RemoteApi } from '../services/remote_api';
import { AgentsList } from './agents_list';
import { Deploy } from './deploy';
import { Groups } from './groups';
import { AgentDetail } from './agent_detail';
import { Scripts } from './scripts';
import { Jobs } from './jobs';
import { MonitoringFleet } from './monitoring_fleet';

export interface AppDeps {
  core: CoreStart;
  wazuh: WazuhApi;
  packages: PackagesApi;
  remote: RemoteApi;
}

const TABS = [
  { id: 'agents', label: 'Agents', path: '/' },
  { id: 'deploy', label: 'Deploy new agent', path: '/deploy' },
  { id: 'groups', label: 'Group configuration', path: '/groups' },
  { id: 'scripts', label: 'Scripts', path: '/scripts' },
  { id: 'jobs', label: 'Scheduled jobs', path: '/jobs' },
  { id: 'monitoring', label: 'Monitoring', path: '/monitoring' },
];

const Nav = () => {
  const history = useHistory();
  const { pathname } = useLocation();
  const current = TABS.slice().sort((a, b) => b.path.length - a.path.length)
    .find((t) => (t.path === '/' ? pathname === '/' || pathname.startsWith('/agents/') : pathname.startsWith(t.path)))?.id ?? 'agents';
  return (
    <EuiTabs>
      {TABS.map((t) => (
        <EuiTab key={t.id} isSelected={current === t.id} onClick={() => history.push(t.path)}>{t.label}</EuiTab>
      ))}
    </EuiTabs>
  );
};

export const SocBlitzAgentsApp = ({ history, ...deps }: AppDeps & { history: History }) => (
  <Router history={history}>
    <EuiPage restrictWidth={false} paddingSize="l">
      <EuiPageBody component="main">
        <EuiPageHeader
          pageTitle={PLUGIN_NAME}
          description={
            <EuiText size="s" color="subdued">
              Every endpoint running the SocBlitz Agent — deploy new ones, manage what each group collects, and open any endpoint for a remote shell,
              files, processes, services, inventory and resource monitoring.
            </EuiText>
          }
          bottomBorder
        />
        <Nav />
        <EuiSpacer size="m" />
        <Switch>
          <Route exact path="/" render={() => <AgentsList {...deps} />} />
          <Route exact path="/deploy" render={() => <Deploy {...deps} />} />
          <Route exact path="/groups" render={() => <Groups {...deps} />} />
          <Route exact path="/scripts" render={() => <Scripts {...deps} />} />
          <Route exact path="/jobs" render={() => <Jobs {...deps} />} />
          <Route exact path="/monitoring" render={() => <MonitoringFleet {...deps} />} />
          <Route path="/agents/:id/:tab?" render={({ match }) => <AgentDetail {...deps} agentId={match.params.id} tab={match.params.tab} />} />
          <Redirect to="/" />
        </Switch>
      </EuiPageBody>
    </EuiPage>
  </Router>
);
