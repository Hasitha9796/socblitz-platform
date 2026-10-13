import { AppMountParameters, CoreSetup, CoreStart, Plugin } from '../../../src/core/public';
import { APP_ID, PLUGIN_NAME, NAV_CATEGORY } from '../common';
import type { AppPluginStartDependencies } from './types';

export class SocBlitzSocPlugin implements Plugin {
  public setup(core: CoreSetup) {
    core.application.register({
      id: APP_ID,
      title: PLUGIN_NAME,
      // Own "SOC" section at the very top of the nav: this is the screen an
      // analyst opens first.
      category: NAV_CATEGORY,
      euiIconType: 'securityAnalyticsApp',
      order: 1,
      async mount(params: AppMountParameters) {
        const { renderApp } = await import('./application');
        const [coreStart, depsStart] = await core.getStartServices();
        return renderApp(coreStart, depsStart as AppPluginStartDependencies, params);
      },
    });
  }
  public start(_core: CoreStart) {}
  public stop() {}
}
