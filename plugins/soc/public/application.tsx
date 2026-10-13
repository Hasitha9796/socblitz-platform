import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import type { AppPluginStartDependencies } from './types';
import { SocApp } from './components/app';
import { SocApi } from './services/api';
import { Links } from './services/links';

export const renderApp = (core: CoreStart, _deps: AppPluginStartDependencies, { element }: AppMountParameters) => {
  const api = new SocApi(core.http);
  core.chrome.setBreadcrumbs([{ text: 'SOC Overview' }]);
  ReactDOM.render(<SocApp api={api} links={new Links(core)} />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};
