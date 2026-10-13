import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import type { AppPluginStartDependencies } from './types';
import { UebaApp } from './components/app';
import { UebaApi } from './services/api';

export const renderApp = (core: CoreStart, _deps: AppPluginStartDependencies, { element, history }: AppMountParameters) => {
  const api = new UebaApi(core.http);
  core.chrome.setBreadcrumbs([{ text: 'UEBA' }]);
  ReactDOM.render(<UebaApp core={core} history={history} api={api} />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};
