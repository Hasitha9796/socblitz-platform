import {
  AppMountParameters,
  CoreSetup,
  CoreStart,
  Plugin,
  PluginInitializerContext,
} from '../../../src/core/public';
import { APP_ID, PLUGIN_NAME, NAV_CATEGORY } from '../common';
import { SocBlitzForensicsPluginSetup, SocBlitzForensicsPluginStart, AppPluginStartDependencies, BrowserConfig } from './types';

export class SocBlitzForensicsPlugin implements Plugin<SocBlitzForensicsPluginSetup, SocBlitzForensicsPluginStart> {
  private readonly browserConfig: BrowserConfig;

  constructor(initializerContext: PluginInitializerContext) {
    this.browserConfig = initializerContext.config.get<BrowserConfig>();
  }

  public setup(core: CoreSetup): SocBlitzForensicsPluginSetup {
    const browserConfig = this.browserConfig;
    core.application.register({
      id: APP_ID,
      title: PLUGIN_NAME,
      category: NAV_CATEGORY,
      order: 100,
      async mount(params: AppMountParameters) {
        const { renderApp } = await import('./application');
        const [coreStart, depsStart] = await core.getStartServices();
        return renderApp(coreStart, depsStart as AppPluginStartDependencies, params, browserConfig);
      },
    });
    return {};
  }

  public start(core: CoreStart): SocBlitzForensicsPluginStart {
    return {};
  }

  public stop() {}
}
