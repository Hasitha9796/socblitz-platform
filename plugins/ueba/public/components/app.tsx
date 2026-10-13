import React from 'react';
import { Router, Route, Switch, Redirect, useHistory, useLocation } from 'react-router-dom';
import { EuiPage, EuiPageBody, EuiPageHeader, EuiTabs, EuiTab, EuiSpacer, EuiText } from '@elastic/eui';
import type { History } from 'history';
import type { CoreStart } from '../../../../src/core/public';
import type { UebaApi } from '../services/api';
import { OverviewPage } from './overview';
import { EntitiesPage } from './entities';
import { EntityPage } from './entity_detail';
import { AnomaliesPage } from './anomalies';
import { WatchlistPage } from './watchlist';
import { SettingsPage } from './settings';
import { UebaStyles } from './common';

export interface AppDeps { core: CoreStart; api: UebaApi }

const TABS = [
  { id: 'overview', label: 'Overview', path: '/' },
  { id: 'entities', label: 'Entities', path: '/entities' },
  { id: 'anomalies', label: 'Anomalies', path: '/anomalies' },
  { id: 'watchlist', label: 'Watchlist', path: '/watchlist' },
  { id: 'settings', label: 'Settings', path: '/settings' },
];

const Nav = () => {
  const history = useHistory();
  const { pathname } = useLocation();
  const current = pathname === '/' ? 'overview' : TABS.slice(1).find((t) => pathname.startsWith(t.path))?.id ?? 'overview';
  return (
    <EuiTabs>
      {TABS.map((t) => <EuiTab key={t.id} isSelected={current === t.id} onClick={() => history.push(t.path)}>{t.label}</EuiTab>)}
    </EuiTabs>
  );
};

export const UebaApp = ({ history, ...deps }: AppDeps & { history: History }) => (
  <Router history={history}>
    <UebaStyles />
    <EuiPage className="socblitzUebaApp" restrictWidth={false} paddingSize="l">
      <EuiPageBody component="main">
        <EuiPageHeader
          pageTitle="User & Entity Behaviour Analytics"
          description={
            <EuiText size="s" color="subdued">
              Every user, host and external IP seen in the alerts gets a risk score built from what fired against it, how it
              behaves compared with its own history, and where it connects from. Scores decay, so what is red is what is red now.
            </EuiText>
          }
          bottomBorder
        />
        <Nav />
        <EuiSpacer size="m" />
        <Switch>
          <Route exact path="/" render={() => <OverviewPage {...deps} />} />
          <Route exact path="/entities" render={() => <EntitiesPage {...deps} />} />
          <Route path="/entities/:type/:name" render={({ match }) => <EntityPage {...deps} type={match.params.type as any} name={decodeURIComponent(match.params.name)} />} />
          <Route exact path="/anomalies" render={() => <AnomaliesPage {...deps} />} />
          <Route exact path="/watchlist" render={() => <WatchlistPage {...deps} />} />
          <Route exact path="/settings" render={() => <SettingsPage {...deps} />} />
          <Redirect to="/" />
        </Switch>
      </EuiPageBody>
    </EuiPage>
  </Router>
);
