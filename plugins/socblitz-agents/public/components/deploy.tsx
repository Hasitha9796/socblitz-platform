import React, { useMemo, useState } from 'react';
import {
  EuiFlexGroup, EuiFlexItem, EuiFormRow, EuiFieldText, EuiSelect, EuiSpacer, EuiText, EuiPanel,
  EuiTitle, EuiCodeBlock, EuiKeyPadMenu, EuiKeyPadMenuItem, EuiCallOut, EuiBadge, EuiComboBox,
  EuiInMemoryTable, EuiLink, EuiSteps, EuiButtonEmpty,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, humanSize } from './common';
import type { AgentPackage } from '../../common';

type OsKey = 'linux-deb' | 'linux-rpm' | 'windows' | 'macos' | 'solaris' | 'aix' | 'hpux';

const OS_OPTIONS: Array<{ id: OsKey; label: string; icon: string; families: string[] }> = [
  { id: 'linux-deb', label: 'Linux (DEB)', icon: 'logoLinux', families: ['deb'] },
  { id: 'linux-rpm', label: 'Linux (RPM)', icon: 'logoLinux', families: ['rpm'] },
  { id: 'windows', label: 'Windows', icon: 'logoWindows', families: ['windows'] },
  { id: 'macos', label: 'macOS', icon: 'logoOSX', families: ['macos'] },
  { id: 'solaris', label: 'Solaris', icon: 'compute', families: ['solaris'] },
  { id: 'aix', label: 'AIX', icon: 'compute', families: ['aix'] },
  { id: 'hpux', label: 'HP-UX', icon: 'compute', families: ['hpux'] },
];

/** The install command for one package, given what the operator filled in. */
function installCommand(os: OsKey, pkg: AgentPackage | undefined, o: {
  manager: string; group: string; name: string; regPass: string; downloadBase?: string;
}): string {
  const file = pkg?.file ?? '<package>';
  const url = pkg?.url ?? (o.downloadBase ? `${o.downloadBase.replace(/\/$/, '')}/${file}` : '');
  // The packages are served by the dashboard's own nginx, which normally has
  // a self-signed certificate, so the download has to skip verification.
  // Windows: curl.exe (Windows 10 1803+ / Server 2019+) when present;
  // otherwise a compiled ICertificatePolicy - a PowerShell scriptblock in
  // ServerCertificateValidationCallback breaks on PS 5.1 ("unexpected error
  // occurred on a send") because it runs on a thread without a runspace.
  const get = url ? `curl -fkLO '${url}'\n` : `# copy ${file} to this host first\n`;
  const psGet = url
    ? `$u = '${url}'; $f = '${file}'\n` +
      `if (Get-Command curl.exe -ErrorAction SilentlyContinue) { curl.exe -fkL -o $f $u } else {\n` +
      `  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'\n` +
      `  Add-Type -TypeDefinition 'using System.Net;using System.Security.Cryptography.X509Certificates;public class SocBlitzTrustAll:ICertificatePolicy{public bool CheckValidationResult(ServicePoint a,X509Certificate b,WebRequest c,int d){return true;}}'\n` +
      `  [Net.ServicePointManager]::CertificatePolicy = New-Object SocBlitzTrustAll\n` +
      `  (New-Object Net.WebClient).DownloadFile($u, "$PWD\\$f")\n` +
      `}\n`
    : `# copy ${file} to this host first\n`;
  const env = [
    o.manager && `WAZUH_MANAGER='${o.manager}'`,
    o.group && `WAZUH_AGENT_GROUP='${o.group}'`,
    o.name && `WAZUH_AGENT_NAME='${o.name}'`,
    o.regPass && `WAZUH_REGISTRATION_PASSWORD='${o.regPass}'`,
  ].filter(Boolean).join(' ');

  switch (os) {
    case 'linux-deb':
      return `${get}sudo ${env} dpkg -i ./${file}\nsudo systemctl enable --now wazuh-agent`;
    case 'linux-rpm':
      return `${get}sudo ${env} rpm -ivh ./${file}\nsudo systemctl enable --now wazuh-agent`;
    case 'windows': {
      const args = [
        o.manager && `WAZUH_MANAGER='${o.manager}'`,
        o.group && `WAZUH_AGENT_GROUP='${o.group}'`,
        o.name && `WAZUH_AGENT_NAME='${o.name}'`,
        o.regPass && `WAZUH_REGISTRATION_PASSWORD='${o.regPass}'`,
      ].filter(Boolean).join(' ');
      if (file.endsWith('.exe')) {
        const sw = [
          o.manager && `/MANAGER=${o.manager}`,
          o.group && `/GROUP=${o.group}`,
          o.name && `/AGENTNAME=${o.name}`,
          o.regPass && `/REGPASS=${o.regPass}`,
        ].filter(Boolean).join(' ');
        return `# PowerShell, as Administrator\n${psGet}.\\${file} /S ${sw}`;
      }
      return `# PowerShell, as Administrator\n${psGet}msiexec.exe /i ${file} /q ${args}`;
    }
    case 'macos':
      return `${get}sudo launchctl setenv ${env.replace(/'/g, '"')}\nsudo installer -pkg ./${file} -target /`;
    case 'solaris':
      return file.endsWith('.p5p')
        ? `${get}sudo pkg install -g ./${file} wazuh-agent\nsudo /var/ossec/bin/wazuh-control start`
        : `${get}sudo pkgadd -d ./${file} all\nsudo /var/ossec/bin/wazuh-control start`;
    case 'aix':
      return `${get}sudo rpm -ivh --ignoreos ./${file}\nsudo /var/ossec/bin/wazuh-control start`;
    case 'hpux':
      return `${get}sudo gunzip -c ./${file} | sudo tar -xvf - -C /\nsudo /var/ossec/bin/wazuh-control start`;
    default:
      return '';
  }
}

/** For every OS but Windows/macOS the manager address is set through the
 *  installer's environment, so it must be on the same command line. */
export const Deploy = ({ wazuh, packages, core }: AppDeps) => {
  const pkgs = useAsync(() => packages.packages(), []);
  const mgr = useAsync(() => packages.manager(), []);
  const groups = useAsync(() => wazuh.groups(), []);

  const [os, setOs] = useState<OsKey>('linux-deb');
  const [arch, setArch] = useState('');
  const [manager, setManager] = useState('');
  const [group, setGroup] = useState<Array<{ label: string }>>([]);
  const [name, setName] = useState('');
  const [regPass, setRegPass] = useState('');

  const managerValue = manager || mgr.data?.address || '';
  const forOs = useMemo(() => {
    const fams = OS_OPTIONS.find((o) => o.id === os)!.families;
    return (pkgs.data?.packages ?? []).filter((p) => fams.includes(p.family));
  }, [pkgs.data, os]);

  const selected = forOs.find((p) => p.file === arch) ?? forOs[0];
  const command = installCommand(os, selected, {
    manager: managerValue,
    group: group.map((g) => g.label).join(','),
    name,
    regPass,
    downloadBase: pkgs.data?.downloadBase,
  });

  if (pkgs.loading && !pkgs.data) return <Loading text="Looking for SocBlitz Agent packages…" />;

  return (
    <>
      <ErrorCallout error={pkgs.error} title="Could not list the SocBlitz Agent packages" />
      {pkgs.data?.error ? (
        <EuiCallOut color="warning" iconType="wrench" title="No packages published yet" size="s">
          <p>{pkgs.data.error}</p>
          <p>
            The commands below still show the exact install steps — copy the package to the endpoint by
            hand, or publish the build output and set <code>socblitzAgents.downloadBase</code>.
          </p>
        </EuiCallOut>
      ) : null}
      <EuiSpacer size="m" />
      <EuiSteps
        steps={[
          {
            title: 'Choose the endpoint platform',
            children: (
              <>
                <EuiKeyPadMenu>
                  {OS_OPTIONS.map((o) => (
                    <EuiKeyPadMenuItem key={o.id} label={o.label} isSelected={os === o.id}
                      onClick={() => { setOs(o.id); setArch(''); }}>
                      <EuiText size="xs">{o.label.replace(/ \(.*\)/, '')}</EuiText>
                    </EuiKeyPadMenuItem>
                  ))}
                </EuiKeyPadMenu>
                <EuiSpacer size="s" />
                {forOs.length ? (
                  <EuiFormRow label="Package" helpText={selected?.forensics
                    ? 'This package installs the forensics client too, so the endpoint appears under SocBlitz Forensics as well.'
                    : 'No forensics client is available for this platform; the agent installs on its own.'}>
                    <EuiSelect
                      options={forOs.map((p) => ({ value: p.file, text: `${p.arch} — ${p.file} (${humanSize(p.size)})` }))}
                      value={selected?.file}
                      onChange={(e) => setArch(e.target.value)}
                    />
                  </EuiFormRow>
                ) : (
                  <EuiText size="s" color="subdued">No package built for this platform yet.</EuiText>
                )}
              </>
            ),
          },
          {
            title: 'Tell the agent where to report',
            children: (
              <EuiFlexGroup>
                <EuiFlexItem>
                  <EuiFormRow label="Manager address" helpText="IP or DNS name the endpoint can reach.">
                    <EuiFieldText value={managerValue} onChange={(e) => setManager(e.target.value)} placeholder="siem.example.com" />
                  </EuiFormRow>
                </EuiFlexItem>
                <EuiFlexItem>
                  <EuiFormRow label="Agent group" helpText="Applies that group's configuration on enrolment.">
                    <EuiComboBox
                      singleSelection={{ asPlainText: true }}
                      options={(groups.data ?? []).map((g) => ({ label: g.name }))}
                      selectedOptions={group}
                      onChange={(s) => setGroup(s as any)}
                      isLoading={groups.loading}
                      placeholder="default"
                    />
                  </EuiFormRow>
                </EuiFlexItem>
                <EuiFlexItem>
                  <EuiFormRow label="Agent name" helpText="Optional; the hostname is used when empty.">
                    <EuiFieldText value={name} onChange={(e) => setName(e.target.value)} placeholder="hostname" />
                  </EuiFormRow>
                </EuiFlexItem>
                <EuiFlexItem>
                  <EuiFormRow label="Registration password" helpText="Only if the manager requires one.">
                    <EuiFieldText type="password" value={regPass} onChange={(e) => setRegPass(e.target.value)} />
                  </EuiFormRow>
                </EuiFlexItem>
              </EuiFlexGroup>
            ),
          },
          {
            title: 'Run this on the endpoint',
            children: (
              <>
                <EuiCodeBlock language="bash" fontSize="m" paddingSize="m" isCopyable overflowHeight={260}>
                  {command}
                </EuiCodeBlock>
                {!managerValue ? (
                  <>
                    <EuiSpacer size="s" />
                    <EuiCallOut size="s" color="warning" title="Set the manager address above, or the agent will not know where to report." />
                  </>
                ) : null}
                {os === 'macos' && selected?.file.includes('unsigned') ? (
                  <>
                    <EuiSpacer size="s" />
                    <EuiCallOut size="s" color="warning" iconType="alert" title="This macOS package is unsigned">
                      Rebranding invalidates Apple's signature. Sign it with your own Developer ID Installer certificate
                      (see <code>agent/README.md</code>) before handing it to end users, or deploy it through your MDM.
                    </EuiCallOut>
                  </>
                ) : null}
              </>
            ),
          },
        ]}
      />
      <EuiSpacer size="l" />
      <EuiPanel hasBorder hasShadow={false}>
        <EuiTitle size="xs"><h3>All SocBlitz Agent packages{pkgs.data?.version ? ` (${pkgs.data.version})` : ''}</h3></EuiTitle>
        <EuiSpacer size="s" />
        <EuiInMemoryTable<AgentPackage>
          items={pkgs.data?.packages ?? []}
          itemId="file"
          search={{ box: { incremental: true } }}
          pagination={{ initialPageSize: 10 }}
          sorting={{ sort: { field: 'file', direction: 'asc' } }}
          columns={[
            { field: 'file', name: 'Package', sortable: true,
              render: (f: string, p) => (p.url ? <EuiLink href={p.url} download>{f}</EuiLink> : <span>{f}</span>) },
            { field: 'family', name: 'Platform', sortable: true, render: (f: string) => <EuiBadge color="hollow">{f}</EuiBadge> },
            { field: 'arch', name: 'Arch', sortable: true },
            { field: 'size', name: 'Size', sortable: true, align: 'right', render: humanSize },
            { field: 'forensics', name: 'Forensics', render: (b: boolean) => (b ? <EuiBadge color="success">included</EuiBadge> : <EuiText size="xs" color="subdued">—</EuiText>) },
          ]}
          noItemsMessage={pkgs.data?.error ? 'No packages directory configured.' : 'No packages found.'}
        />
        <EuiSpacer size="s" />
        <EuiText size="xs" color="subdued">
          Read from <code>{pkgs.data?.source}</code>. Build them with <code>agent/build-socblitz-agents.sh</code>.
        </EuiText>
      </EuiPanel>
    </>
  );
};
