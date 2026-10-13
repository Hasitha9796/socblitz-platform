import { PluginInitializerContext } from '../../../src/core/public';
import { SocBlitzAgentsPlugin } from './plugin';

export function plugin(_: PluginInitializerContext) {
  return new SocBlitzAgentsPlugin();
}
