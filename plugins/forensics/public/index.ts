import { PluginInitializerContext } from '../../../src/core/public';
import { SocBlitzForensicsPlugin } from './plugin';

export function plugin(initializerContext: PluginInitializerContext) {
  return new SocBlitzForensicsPlugin(initializerContext);
}
export { SocBlitzForensicsPluginSetup, SocBlitzForensicsPluginStart } from './types';
