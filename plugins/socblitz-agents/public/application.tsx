import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import type { AppPluginStartDependencies } from './types';
import { SocBlitzAgentsApp } from './components/app';
import { WazuhApi } from './services/wazuh_api';
import { PackagesApi } from './services/packages_api';
import { RemoteApi } from './services/remote_api';

export const renderApp = (
  core: CoreStart,
  deps: AppPluginStartDependencies,
  { element, history }: AppMountParameters
) => {
  const wazuh = new WazuhApi(core.http);
  const packages = new PackagesApi(core.http);
  const remote = new RemoteApi(core.http);
  core.chrome.setBreadcrumbs([{ text: 'SocBlitz Agents' }]);
  ReactDOM.render(
    <SocBlitzAgentsApp core={core} history={history} wazuh={wazuh} packages={packages} remote={remote} />,
    element
  );
  return () => ReactDOM.unmountComponentAtNode(element);
};
