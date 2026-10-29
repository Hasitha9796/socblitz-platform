import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import type { AppPluginStartDependencies } from './types';
import { AnalystApp } from './components/app';
import { AnalystApi } from './services/api';

export const renderApp = (core: CoreStart, _deps: AppPluginStartDependencies, { element, history }: AppMountParameters) => {
  const api = new AnalystApi(core.http);
  core.chrome.setBreadcrumbs([{ text: 'AI Analyst' }]);
  ReactDOM.render(<AnalystApp core={core} history={history} api={api} />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};
