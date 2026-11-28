import React from 'react';
import { Router, Route, Switch, Redirect, useHistory, useLocation } from 'react-router-dom';
import { EuiPage, EuiPageBody, EuiPageHeader, EuiTabs, EuiTab, EuiSpacer, EuiText } from '@elastic/eui';
import type { History } from 'history';
import type { CoreStart } from '../../../../src/core/public';
import type { PatchApi } from '../services/api';
import { OverviewPage } from './overview';
import { VulnerabilitiesPage } from './vulnerabilities';
import { CvePage } from './cve_detail';
import { HostsPage } from './hosts';
import { HostPage } from './host_detail';
import { UpdatesPage } from './updates';
import { JobsPage } from './jobs';
import { SettingsPage } from './settings';
import { ExceptionsPage } from './exceptions';
import { ReportsPage } from './reports';

export interface AppDeps { core: CoreStart; api: PatchApi }

const TABS = [
  { id: 'overview', label: 'Overview', path: '/' },
  { id: 'cves', label: 'Vulnerabilities', path: '/cves' },
  { id: 'hosts', label: 'Hosts', path: '/hosts' },
  { id: 'updates', label: 'Available updates', path: '/updates' },
  { id: 'jobs', label: 'Patch jobs', path: '/jobs' },
  { id: 'exceptions', label: 'Exceptions', path: '/exceptions' },
  { id: 'reports', label: 'Reports', path: '/reports' },
  { id: 'settings', label: 'Settings', path: '/settings' },
];

const Nav = () => {
  const history = useHistory();
  const { pathname } = useLocation();
  const current = pathname === '/' ? 'overview' : TABS.slice(1).find((t) => pathname.startsWith(t.path))?.id ?? 'overview';
  return <EuiTabs>{TABS.map((t) => <EuiTab key={t.id} isSelected={current === t.id} onClick={() => history.push(t.path)}>{t.label}</EuiTab>)}</EuiTabs>;
};

export const PatchApp = ({ history, ...deps }: AppDeps & { history: History }) => (
  <Router history={history}>
    <EuiPage restrictWidth={false} paddingSize="l">
      <EuiPageBody component="main">
        <EuiPageHeader
          pageTitle="Vulnerability & Patch Management"
          description={
            <EuiText size="s" color="subdued">
              Risk-based vulnerability management: what the detector found on every host (running kernels only), ranked by real-world exploitation
              (CISA KEV, EPSS) and asset criticality, joined with the updates that fix it — staged patch rollouts, exceptions, SLAs, MTTR and alerts.
            </EuiText>
          }
          bottomBorder
        />
        <Nav />
        <EuiSpacer size="m" />
        <Switch>
          <Route exact path="/" render={() => <OverviewPage {...deps} />} />
          <Route exact path="/cves" render={() => <VulnerabilitiesPage {...deps} />} />
          <Route path="/cves/:id" render={({ match }) => <CvePage {...deps} id={decodeURIComponent(match.params.id)} />} />
          <Route exact path="/hosts" render={() => <HostsPage {...deps} />} />
          <Route path="/hosts/:id" render={({ match }) => <HostPage {...deps} id={decodeURIComponent(match.params.id)} />} />
          <Route exact path="/updates" render={() => <UpdatesPage {...deps} />} />
          <Route path="/jobs" render={() => <JobsPage {...deps} />} />
          <Route exact path="/exceptions" render={() => <ExceptionsPage {...deps} />} />
          <Route exact path="/reports" render={() => <ReportsPage {...deps} />} />
          <Route exact path="/settings" render={() => <SettingsPage {...deps} />} />
          <Redirect to="/" />
        </Switch>
      </EuiPageBody>
    </EuiPage>
  </Router>
);
