import { schema, TypeOf } from '@osd/config-schema';
import type { PluginConfigDescriptor, PluginInitializerContext } from '../../../src/core/server';
import { SocBlitzWorkflowPlugin } from './plugin';

// Config keys are `socblitz_workflow.*` in opensearch_dashboards.yml (OSD derives the
// path from snake_case(id)). Don't add a key before the plugin is installed.
export const configSchema = schema.object({
  enabled: schema.boolean({ defaultValue: true }),
  wazuhAppConfigPath: schema.string({ defaultValue: '/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml' }),
  /** Case Management's server-side service module, driven in-process when present. */
  caseServicePath: schema.string({ defaultValue: '/usr/share/wazuh-dashboard/plugins/wazuhCaseManagement/server/services/case_service.js' }),
  /** Poll alerts and run workflows in this dashboard process (one node only). */
  scheduler: schema.boolean({ defaultValue: true }),
  /** Security-plugin roles allowed to edit workflows, approve, run and change settings; everyone else is read-only. */
  writeRoles: schema.arrayOf(schema.string(), { defaultValue: ['all_access'] }),
});
export type SocBlitzWorkflowConfig = TypeOf<typeof configSchema>;

export const config: PluginConfigDescriptor<SocBlitzWorkflowConfig> = { schema: configSchema };
export const plugin = (ctx: PluginInitializerContext) => new SocBlitzWorkflowPlugin(ctx);
export type { SocBlitzWorkflowPluginSetup, SocBlitzWorkflowPluginStart } from './types';
