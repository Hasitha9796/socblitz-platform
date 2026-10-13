import { PluginInitializerContext } from '../../../src/core/public';
import { SocBlitzPatchPlugin } from './plugin';

export function plugin(_: PluginInitializerContext) {
  return new SocBlitzPatchPlugin();
}
