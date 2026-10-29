import { PluginInitializerContext } from '../../../src/core/public';
import { SocBlitzAnalystPlugin } from './plugin';

export function plugin(_: PluginInitializerContext) {
  return new SocBlitzAnalystPlugin();
}
