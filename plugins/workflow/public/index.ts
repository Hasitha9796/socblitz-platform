import { PluginInitializerContext } from '../../../src/core/public';
import { SocBlitzWorkflowPlugin } from './plugin';

export function plugin(_: PluginInitializerContext) {
  return new SocBlitzWorkflowPlugin();
}
