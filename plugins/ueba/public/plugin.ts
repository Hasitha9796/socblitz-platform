import { AppMountParameters, CoreSetup, CoreStart, DEFAULT_APP_CATEGORIES, Plugin } from '../../../src/core/public';
import { APP_ID, PLUGIN_NAME } from '../common';
import type { AppPluginStartDependencies } from './types';

export class SocBlitzUebaPlugin implements Plugin {
  public setup(core: CoreSetup) {
    core.application.register({
      id: APP_ID,
      title: PLUGIN_NAME,
      // The dashboard's "Analytics" nav section is core's `explore` category
      // (Discover, Dashboards, Visualize, Maps live there).
      category: DEFAULT_APP_CATEGORIES.explore,
      euiIconType: 'usersRolesApp',
      order: 8000,
      async mount(params: AppMountParameters) {
        const { renderApp } = await import('./application');
        const [coreStart, depsStart] = await core.getStartServices();
        return renderApp(coreStart, depsStart as AppPluginStartDependencies, params);
      },
    });
    return {};
  }
  public start(_core: CoreStart) { return {}; }
  public stop() {}
}
