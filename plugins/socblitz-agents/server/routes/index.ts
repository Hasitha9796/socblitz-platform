import * as fs from 'fs';
import * as path from 'path';
import type { IRouter, Logger } from '../../../../src/core/server';
import { API_BASE, AgentPackage, PackagesResponse } from '../../common';
import type { SocBlitzAgentsConfig } from '../index';

interface Deps { router: IRouter; logger: Logger; config: SocBlitzAgentsConfig }

/**
 * Classify one built package file. The names come from
 * agent/build-socblitz-agents.sh, which is the only thing that writes here.
 */
function classify(file: string): { family: string; arch: string } | undefined {
  const m = [
    [/_([a-z0-9]+)\.deb$/, 'deb'],
    [/\.aix\.([a-z0-9]+)\.rpm$/, 'aix'],
    [/\.([a-z0-9_]+)\.rpm$/, 'rpm'],
    [/-windows-([a-z0-9_]+)-setup\.exe$/, 'windows'],
    [/-windows-([a-z0-9_]+)\.msi$/, 'windows'],
    [/\.msi$/, 'windows'],
    [/\.(intel64|arm64)(?:-unsigned)?\.pkg$/, 'macos'],
    [/-(sol1[01]-[a-z0-9]+)\.(?:pkg|p5p)$/, 'solaris'],
    [/-hpux-[0-9a-z]+-([a-z0-9]+)\.tar\.gz$/, 'hpux'],
  ] as Array<[RegExp, string]>;
  for (const [re, family] of m) {
    const hit = file.match(re);
    if (hit) return { family, arch: hit[1] ?? 'x86_64' };
  }
  return undefined;
}

export function defineRoutes({ router, logger, config }: Deps) {
  /**
   * The SocBlitz Agent packages available for download, read from disk together
   * with the MANIFEST.txt the build writes (which is what records whether a
   * given package carries the forensics client).
   */
  router.get({ path: `${API_BASE}/packages`, validate: false }, async (context, request, response) => {
    const dir = config.packagesPath;
    const body: PackagesResponse = {
      version: '',
      packages: [],
      source: dir,
      downloadBase: config.downloadBase || undefined,
    };
    let files: string[] = [];
    try {
      files = fs.readdirSync(dir);
    } catch (e: any) {
      body.error = `No packages directory at ${dir}. Build them with agent/build-socblitz-agents.sh and copy dist/ there (or set socblitzAgents.packagesPath).`;
      return response.ok({ body });
    }

    const forensics = new Set<string>();
    try {
      for (const line of fs.readFileSync(path.join(dir, 'MANIFEST.txt'), 'utf8').split('\n')) {
        const m = line.match(/^(\S+)\s+\d+\s+forensics:(yes|no)/);
        if (m && m[2] === 'yes') forensics.add(m[1]);
      }
    } catch {
      /* no manifest: forensics stays unknown, which the UI renders as "—" */
    }

    for (const file of files.sort()) {
      if (/^(MANIFEST\.txt|SHA256SUMS)$/.test(file)) continue;
      const kind = classify(file);
      if (!kind) continue;
      let size = 0;
      try {
        size = fs.statSync(path.join(dir, file)).size;
      } catch {
        continue;
      }
      const pkg: AgentPackage = {
        file,
        size,
        family: kind.family,
        arch: kind.arch,
        forensics: forensics.has(file),
      };
      if (config.downloadBase) {
        pkg.url = `${config.downloadBase.replace(/\/$/, '')}/${encodeURIComponent(file)}`;
      }
      body.packages.push(pkg);
      const v = file.match(/(\d+\.\d+\.\d+-\d+socblitz\d+)/);
      if (v && !body.version) body.version = v[1];
    }
    logger.debug(`socblitzAgents: ${body.packages.length} package(s) in ${dir}`);
    return response.ok({ body });
  });

  /** The manager address to pre-fill in the deploy wizard. */
  router.get({ path: `${API_BASE}/manager`, validate: false }, async (context, request, response) =>
    response.ok({ body: { address: config.managerAddress || '' } })
  );
}
