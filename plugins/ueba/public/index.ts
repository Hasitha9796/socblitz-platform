import { PluginInitializerContext } from '../../../src/core/public';
import { SocBlitzUebaPlugin } from './plugin';

export function plugin(_: PluginInitializerContext) {
  return new SocBlitzUebaPlugin();
}
