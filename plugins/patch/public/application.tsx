import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import type { AppPluginStartDependencies } from './types';
import { PatchApp } from './components/app';
import { PatchApi } from './services/api';

export const renderApp = (core: CoreStart, _deps: AppPluginStartDependencies, { element, history }: AppMountParameters) => {
  const api = new PatchApi(core.http);
  core.chrome.setBreadcrumbs([{ text: 'Vulnerability & Patch' }]);
  ReactDOM.render(<PatchApp core={core} history={history} api={api} />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};
