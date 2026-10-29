import { schema, TypeOf } from '@osd/config-schema';
import type { PluginConfigDescriptor, PluginInitializerContext } from '../../../src/core/server';
import { SocBlitzAnalystPlugin } from './plugin';

// Config keys are `socblitz_analyst.*` in opensearch_dashboards.yml (OSD derives the
// path from snake_case(id)). Don't add a key before the plugin is installed.
export const configSchema = schema.object({
  enabled: schema.boolean({ defaultValue: true }),
  wazuhAppConfigPath: schema.string({ defaultValue: '/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml' }),
  /** Case Management's server-side case service; its smtp/settings services are loaded from the same folder. */
  caseServicePath: schema.string({ defaultValue: '/usr/share/wazuh-dashboard/plugins/wazuhCaseManagement/server/services/case_service.js' }),
  /** Poll alerts and run investigations in this dashboard process (one node only). */
  scheduler: schema.boolean({ defaultValue: true }),
  /** Security-plugin roles allowed to change settings / clients and act on incidents; everyone else is read-only. */
  writeRoles: schema.arrayOf(schema.string(), { defaultValue: ['all_access'] }),
});
export type SocBlitzAnalystConfig = TypeOf<typeof configSchema>;

export const config: PluginConfigDescriptor<SocBlitzAnalystConfig> = { schema: configSchema };
export const plugin = (ctx: PluginInitializerContext) => new SocBlitzAnalystPlugin(ctx);
export type { SocBlitzAnalystPluginSetup, SocBlitzAnalystPluginStart } from './types';
