import type { NavigationPublicPluginStart } from '../../../src/plugins/navigation/public';

// eslint-disable-next-line @typescript-eslint/no-empty-interface
export interface SocBlitzForensicsPluginSetup {}
// eslint-disable-next-line @typescript-eslint/no-empty-interface
export interface SocBlitzForensicsPluginStart {}

export interface AppPluginStartDependencies {
  navigation: NavigationPublicPluginStart;
}

export interface BrowserConfig {
  allowRawVql: boolean;
}
