import { PluginInitializerContext } from '../../../src/core/public';
import { SocBlitzSocPlugin } from './plugin';

export function plugin(_: PluginInitializerContext) {
  return new SocBlitzSocPlugin();
}
