/*
 * Starter scripts for the Scripts library. They are seeded into
 * wazuh-socblitz-agents-scripts the first time the plugin starts with an indexer
 * available, and any template added in a later release is seeded on upgrade.
 * A template the operator later edits or deletes is left alone: the ids
 * already seeded are remembered in the settings index, so seeding never
 * re-creates or overwrites one.
 *
 * These stand in for the interactive console this version does not ship —
 * pick one under Scripts, "Run now", target the endpoint, and read the
 * output in the run history. Every script runs as root / SYSTEM through the
 * SocBlitz Forensics client, so none of them need sudo or elevation.
 *
 * Windows scripts target Windows PowerShell 5.1 (present on every supported
 * Windows); Linux scripts assume only coreutils + systemd and fall back
 * cleanly when an optional tool is missing.
 */
import type { Script, Shell, TargetOs } from '../../common';
import { Store, INDEX } from './store';
import type { Logger } from '../../../../src/core/server';

export interface ScriptTemplate {
  id: string;
  name: string;
  description: string;
  shell: Shell;
  os: TargetOs;
  timeout_seconds: number;
  content: string;
}

/** created_by / updated_by stamped on seeded scripts, so their origin is clear. */
export const TEMPLATE_AUTHOR = 'socblitz-templates';

/** settings doc that records which template ids have been seeded already. */
const SEED_STATE_ID = 'script-templates-seeded';

export const SCRIPT_TEMPLATES: ScriptTemplate[] = [
  {
    id: 'tpl-any-run-command',
    name: 'Run a command',
    description: 'Blank starter — replace the command. Shell "auto" runs PowerShell on Windows and bash elsewhere.',
    shell: 'auto',
    os: 'any',
    timeout_seconds: 120,
    content: `# Replace the line below with the command(s) to run.
# Windows runs this with PowerShell, Linux/macOS with bash.
# Output and exit code are captured in the run history.
hostname
`,
  },
  {
    id: 'tpl-linux-snapshot',
    name: 'Linux — system snapshot',
    description: 'Host, OS, kernel, uptime, memory, disks and the top CPU processes.',
    shell: 'bash',
    os: 'linux',
    timeout_seconds: 120,
    content: `#!/bin/bash
echo "== Host =="; hostname; . /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"; uname -r
echo "== Uptime =="; uptime
echo "== Memory =="; free -m
echo "== Disks =="; df -hT -x tmpfs -x devtmpfs -x overlay 2>/dev/null || df -h
echo "== Top CPU =="; ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu | head -11
`,
  },
  {
    id: 'tpl-linux-service',
    name: 'Linux — service status (and restart)',
    description: 'Show a systemd unit\'s status. Uncomment the last line to restart it. Edit UNIT.',
    shell: 'bash',
    os: 'linux',
    timeout_seconds: 60,
    content: `#!/bin/bash
UNIT="wazuh-agent.service"
systemctl status "$UNIT" --no-pager -l | head -20
# To restart, uncomment the next line:
# systemctl restart "$UNIT" && echo "restarted $UNIT"
`,
  },
  {
    id: 'tpl-linux-disk-usage',
    name: 'Linux — largest directories under a path',
    description: 'Twenty biggest directories one level under a path (default /var). Handy for "disk full" tickets.',
    shell: 'bash',
    os: 'linux',
    timeout_seconds: 180,
    content: `#!/bin/bash
ROOT="/var"
du -x -h -d1 "$ROOT" 2>/dev/null | sort -rh | head -20
`,
  },
  {
    id: 'tpl-win-snapshot',
    name: 'Windows — system snapshot',
    description: 'Host, OS, uptime, memory, volumes and the top CPU processes.',
    shell: 'powershell',
    os: 'windows',
    timeout_seconds: 120,
    content: `$os = Get-CimInstance Win32_OperatingSystem
"Host: $env:COMPUTERNAME"
"OS:   $($os.Caption) $($os.Version)"
"Up:   $((Get-Date) - $os.LastBootUpTime)"
"Mem:  {0:N0} / {1:N0} MB free" -f ($os.FreePhysicalMemory/1KB), ($os.TotalVisibleMemorySize/1KB)
Get-Volume | Where-Object DriveLetter | Select-Object DriveLetter,
  @{n='FreeGB';e={[math]::Round($_.SizeRemaining/1GB,1)}},
  @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}} | Format-Table -Auto
Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 Name, Id, CPU | Format-Table -Auto
`,
  },
  {
    id: 'tpl-win-service',
    name: 'Windows — service status (and restart)',
    description: 'Show a Windows service\'s status. Uncomment the last line to restart it. Edit the service name.',
    shell: 'powershell',
    os: 'windows',
    timeout_seconds: 60,
    content: `$svc = "WazuhSvc"
Get-Service $svc | Format-List Name, Status, StartType
# To restart, uncomment the next line:
# Restart-Service $svc -Force; "restarted $svc"
`,
  },
];

const toScript = (tpl: ScriptTemplate, now: string): Script => ({
  id: tpl.id,
  name: tpl.name,
  description: tpl.description,
  shell: tpl.shell,
  os: tpl.os,
  content: tpl.content,
  timeout_seconds: tpl.timeout_seconds,
  created_at: now,
  updated_at: now,
  created_by: TEMPLATE_AUTHOR,
  updated_by: TEMPLATE_AUTHOR,
});

/**
 * Seed any template not seeded before. Runs once at start; safe to call
 * repeatedly. Only genuinely new template ids are written, so an operator's
 * edits and deletions survive plugin upgrades.
 */
export async function seedScriptTemplates(store: Store, logger: Logger): Promise<void> {
  const state = (await store.get<{ id: string; ids: string[] }>(INDEX.settings, SEED_STATE_ID)) ?? {
    id: SEED_STATE_ID,
    ids: [],
  };
  const seeded = new Set(state.ids ?? []);
  const missing = SCRIPT_TEMPLATES.filter((tpl) => !seeded.has(tpl.id));
  if (!missing.length) return;

  const now = new Date().toISOString();
  let added = 0;
  for (const tpl of missing) {
    try {
      // Don't clobber a script an operator already created at this id.
      if (await store.get<Script>(INDEX.scripts, tpl.id)) {
        seeded.add(tpl.id);
        continue;
      }
      await store.put(INDEX.scripts, toScript(tpl, now));
      seeded.add(tpl.id);
      added++;
    } catch (e: any) {
      logger.warn(`socblitzAgents: could not seed template ${tpl.id}: ${e?.message ?? e}`);
    }
  }
  await store.put(INDEX.settings, { id: SEED_STATE_ID, ids: [...seeded], updated_at: now });
  if (added) logger.info(`socblitzAgents: seeded ${added} starter script(s) into the library`);
}
