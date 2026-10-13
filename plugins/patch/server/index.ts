import { schema, TypeOf } from '@osd/config-schema';
import type { PluginConfigDescriptor, PluginInitializerContext } from '../../../src/core/server';
import { SocBlitzPatchPlugin } from './plugin';

// Config keys are `socblitz_patch.*` in opensearch_dashboards.yml (OSD derives the
// path from snake_case(id)). Don't add a key before the plugin is installed.
export const configSchema = schema.object({
  enabled: schema.boolean({ defaultValue: true }),
  /** Where the manager's vulnerability detector writes its state (indexer). */
  vulnPattern: schema.string({ defaultValue: 'wazuh-states-vulnerabilities-*' }),
  wazuhAppConfigPath: schema.string({ defaultValue: '/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml' }),
  /** Run the sync / scan / job scheduler in this dashboard process (one node only). */
  scheduler: schema.boolean({ defaultValue: true }),
  /** Endpoints scanned or patched at the same time. */
  concurrency: schema.number({ defaultValue: 8, min: 1, max: 64 }),
  /** Security-plugin roles allowed to scan, patch, reboot and change settings; everyone else is read-only. */
  writeRoles: schema.arrayOf(schema.string(), { defaultValue: ['all_access'] }),
});
export type SocBlitzPatchConfig = TypeOf<typeof configSchema>;

export const config: PluginConfigDescriptor<SocBlitzPatchConfig> = { schema: configSchema };
export const plugin = (ctx: PluginInitializerContext) => new SocBlitzPatchPlugin(ctx);
export type { SocBlitzPatchPluginSetup, SocBlitzPatchPluginStart } from './types';
