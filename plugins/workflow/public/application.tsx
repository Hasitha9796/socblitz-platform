import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import type { AppPluginStartDependencies } from './types';
import { WorkflowApp } from './components/app';
import { WorkflowApi } from './services/api';

export const renderApp = (core: CoreStart, _deps: AppPluginStartDependencies, { element, history }: AppMountParameters) => {
  const api = new WorkflowApi(core.http);
  core.chrome.setBreadcrumbs([{ text: 'Workflows' }]);
  ReactDOM.render(<WorkflowApp core={core} history={history} api={api} />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};
