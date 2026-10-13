import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import { AppPluginStartDependencies, BrowserConfig } from './types';
import { ForensicsApp } from './components/app';
import { ForensicsApi } from './services/api';

export const renderApp = (
  core: CoreStart,
  deps: AppPluginStartDependencies,
  { element, history, setHeaderActionMenu }: AppMountParameters,
  browserConfig: BrowserConfig
) => {
  const api = new ForensicsApi(core.http);
  core.chrome.setBreadcrumbs([{ text: 'SocBlitz Forensics' }, { text: 'Forensics' }]);
  ReactDOM.render(
    <ForensicsApp core={core} navigation={deps.navigation} history={history} api={api} config={browserConfig} />,
    element
  );
  return () => ReactDOM.unmountComponentAtNode(element);
};
