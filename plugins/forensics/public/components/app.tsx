import React from 'react';
import { Router, Route, Switch, Redirect, useHistory, useLocation } from 'react-router-dom';
import { EuiPage, EuiPageBody, EuiPageHeader, EuiTabs, EuiTab, EuiSpacer, EuiText } from '@elastic/eui';
import type { History } from 'history';
import type { CoreStart } from '../../../../src/core/public';
import type { NavigationPublicPluginStart } from '../../../../src/plugins/navigation/public';
import { PLUGIN_NAME } from '../../common';
import type { ForensicsApi } from '../services/api';
import type { BrowserConfig } from '../types';
import { Overview } from './overview';
import { Endpoints } from './endpoints';
import { EndpointDetail } from './endpoint_detail';
import { FlowDetail } from './flow_detail';
import { Artifacts } from './artifacts';
import { Hunts } from './hunts';
import { HuntDetail } from './hunt_detail';
import { VqlConsole } from './vql_console';
import { Setup } from './setup';

export interface AppDeps {
  core: CoreStart;
  navigation: NavigationPublicPluginStart;
  api: ForensicsApi;
  config: BrowserConfig;
}

const TABS: Array<{ id: string; label: string; path: string }> = [
  { id: 'overview', label: 'Overview', path: '/' },
  { id: 'endpoints', label: 'Endpoints', path: '/endpoints' },
  { id: 'hunts', label: 'Hunts', path: '/hunts' },
  { id: 'artifacts', label: 'Artifacts', path: '/artifacts' },
  { id: 'vql', label: 'VQL console', path: '/vql' },
  { id: 'setup', label: 'Setup', path: '/setup' },
];

const Nav = ({ config }: { config: BrowserConfig }) => {
  const history = useHistory();
  const { pathname } = useLocation();
  const current =
    TABS.slice()
      .sort((a, b) => b.path.length - a.path.length)
      .find((t) => (t.path === '/' ? pathname === '/' : pathname.startsWith(t.path)))?.id ?? 'overview';
  return (
    <EuiTabs>
      {TABS.filter((t) => t.id !== 'vql' || config.allowRawVql).map((t) => (
        <EuiTab key={t.id} isSelected={current === t.id} onClick={() => history.push(t.path)}>
          {t.label}
        </EuiTab>
      ))}
    </EuiTabs>
  );
};

export const ForensicsApp = ({ history, ...deps }: AppDeps & { history: History }) => (
  <Router history={history}>
    <EuiPage restrictWidth={false} paddingSize="l" className="socblitzForensicsApp">
      <EuiPageBody component="main">
        <EuiPageHeader
          pageTitle={PLUGIN_NAME}
          description={
            <EuiText size="s" color="subdued">
              Live digital forensics and incident response on your endpoints, powered by the SocBlitz Digital Forensics engine and correlated with your Wazuh agents.
            </EuiText>
          }
          bottomBorder
        />
        <Nav config={deps.config} />
        <EuiSpacer size="m" />
        <Switch>
          <Route exact path="/" render={() => <Overview {...deps} />} />
          <Route exact path="/endpoints" render={() => <Endpoints {...deps} />} />
          <Route exact path="/endpoints/:clientId" render={() => <EndpointDetail {...deps} />} />
          <Route exact path="/endpoints/:clientId/flows/:flowId" render={() => <FlowDetail {...deps} />} />
          <Route exact path="/hunts" render={() => <Hunts {...deps} />} />
          <Route exact path="/hunts/:huntId" render={() => <HuntDetail {...deps} />} />
          <Route exact path="/artifacts" render={() => <Artifacts {...deps} />} />
          <Route exact path="/vql" render={() => <VqlConsole {...deps} />} />
          <Route exact path="/setup" render={() => <Setup {...deps} />} />
          <Redirect to="/" />
        </Switch>
      </EuiPageBody>
    </EuiPage>
  </Router>
);
