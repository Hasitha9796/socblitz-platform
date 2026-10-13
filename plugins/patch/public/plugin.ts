import { AppMountParameters, CoreSetup, CoreStart, Plugin } from '../../../src/core/public';
import { APP_ID, PLUGIN_NAME, NAV_CATEGORY } from '../common';
import type { AppPluginStartDependencies } from './types';

export class SocBlitzPatchPlugin implements Plugin {
  public setup(core: CoreSetup): void {
    core.application.register({
      id: APP_ID,
      title: PLUGIN_NAME,
      category: NAV_CATEGORY,
      euiIconType: 'securityApp',
      order: 100,
      async mount(params: AppMountParameters) {
        const { renderApp } = await import('./application');
        const [coreStart, depsStart] = await core.getStartServices();
        return renderApp(coreStart, depsStart as AppPluginStartDependencies, params);
      },
    });
  }
  public start(_core: CoreStart): void {}
  public stop() {}
}
