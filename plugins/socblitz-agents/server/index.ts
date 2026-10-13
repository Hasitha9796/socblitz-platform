import { schema, TypeOf } from '@osd/config-schema';
import { PluginInitializerContext, PluginConfigDescriptor } from '../../../src/core/server';
import { SocBlitzAgentsPlugin } from './plugin';

// NOTE: OpenSearch Dashboards derives a plugin's config path as
// snake_case(id), so the keys in opensearch_dashboards.yml are
// `socblitz_agents.*`, not `socblitzAgents.*`.
// Optional settings for /etc/wazuh-dashboard/opensearch_dashboards.yml:
//   socblitz_agents.packagesPath: /var/www/socblitz-agents      # where the built packages live
//   socblitz_agents.downloadBase: https://packages.example.com/socblitz-agents
//   socblitz_agents.wazuhAppConfigPath: /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
//   socblitz_agents.scheduler: true                          # run scheduled jobs + monitor thresholds on this node
export const configSchema = schema.object({
  enabled: schema.boolean({ defaultValue: true }),
  /** Directory holding the output of agent/build-socblitz-agents.sh. */
  packagesPath: schema.string({ defaultValue: '/var/www/socblitz-agents' }),
  /** Public base URL those packages are served from, if any. */
  downloadBase: schema.string({ defaultValue: '' }),
  /** Fallback shown in the deploy wizard when nothing else is known. */
  managerAddress: schema.string({ defaultValue: '' }),
  /**
   * The wazuh plugin's own config file. Its `hosts:` entry (URL, port and the
   * API user the dashboard already uses) is what the server-side pieces —
   * scheduled jobs and monitor→Wazuh alerts — authenticate to the manager
   * with, so no second credential is configured anywhere.
   */
  wazuhAppConfigPath: schema.string({ defaultValue: '/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml' }),
  /**
   * Run the job scheduler and the monitor threshold evaluator in this
   * dashboard process. With several dashboard nodes, leave it on for exactly
   * one of them so jobs don't run twice.
   */
  scheduler: schema.boolean({ defaultValue: true }),
  /** Seconds between scheduler ticks. */
  schedulerIntervalSeconds: schema.number({ defaultValue: 30, min: 10, max: 600 }),
  /** Longest a single "collect and wait" call (directory listing, process list…) blocks. */
  remoteWaitSeconds: schema.number({ defaultValue: 90, min: 10, max: 600 }),
  /**
   * Security-plugin roles (or backend roles) allowed to change things:
   * remote shell, file upload, kill/service control, scripts, jobs, monitor
   * settings. Everyone else gets the app read-only (403 on POST/PUT/DELETE).
   * ["*"] disables the check.
   */
  writeRoles: schema.arrayOf(schema.string(), { defaultValue: ['all_access'] }),
});

export type SocBlitzAgentsConfig = TypeOf<typeof configSchema>;

export const config: PluginConfigDescriptor<SocBlitzAgentsConfig> = { schema: configSchema };

export function plugin(initializerContext: PluginInitializerContext) {
  return new SocBlitzAgentsPlugin(initializerContext);
}
