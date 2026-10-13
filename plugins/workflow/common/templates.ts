/*
 * Ready-made MDR playbooks wired to the rules that exist on a SocBlitz install
 * (stock ruleset + tuning/*.xml + the PhishGuard demo pack). Every template
 * starts DISABLED with containment in SIMULATE mode: enabling it is one click,
 * going live is a second, deliberate one.
 *
 * Attacker IP / account live in different fields per source, hence the
 * `a || b` fallbacks:  sshd/GeoIP -> data.srcip / data.dstuser,
 * Windows correlation -> data.win.eventdata.ipAddress / targetUserName.
 */
import type { Template } from './index';

const IP = '{{alert.data.srcip || alert.data.win.eventdata.ipAddress}}';
const USER = '{{alert.data.dstuser || alert.data.win.eventdata.targetUserName || alert.data.srcuser}}';

export const TEMPLATES: Template[] = [
  // ------------------------------------------------------------------ 1
  {
    id: 'phishing-response',
    name: 'Phishing email response',
    summary: 'Triage gateway phishing verdicts, open one case per targeted mailbox, extract IOCs, and contain malware or campaigns after approval.',
    scenario: 'A mail gateway quarantines a phishing email. Low-risk lures are logged on the case automatically; a malicious attachment or a campaign against one user escalates to P1, asks an analyst to approve blocking the sending infrastructure everywhere, and pages the team.',
    mitre: ['T1566', 'T1566.001', 'T1566.002'],
    icon: 'email',
    needs: ['Case Management API key'],
    workflow: {
      name: 'Phishing email response',
      description: 'PhishGuard / mail gateway phishing verdicts (rules 100302-100305).',
      enabled: false,
      containment: 'simulate',
      manual_minutes: 25,
      tags: ['phishing', 'email'],
      template_id: 'phishing-response',
      trigger: { rule_ids: ['100302', '100303', '100304', '100305'], groups: [], min_level: 7, query: '', throttle_key: '{{alert.data.recipient}}:{{alert.rule.id}}', throttle_min: 10 },
      steps: [
        { id: 'history', type: 'enrich.alert_history', name: 'Sender history', params: { field: 'data.sender', value: '{{alert.data.sender}}', window: '7d' } },
        { id: 'intel', type: 'enrich.threat_intel', name: 'URL reputation', params: { indicator_type: 'url', indicator: '{{alert.data.url}}' }, continue_on_error: true },
        {
          id: 'case', type: 'case.create', name: 'Open phishing case',
          params: {
            title: 'Phishing against {{alert.data.recipient}}: "{{alert.data.phish.subject}}"',
            description: 'Gateway verdict {{alert.data.phish.verdict}} (score {{alert.data.phish.score}}) from {{alert.data.sender}} via {{alert.data.srcip}}.\nSPF {{alert.data.phish.spf}} / DKIM {{alert.data.phish.dkim}}. Sender seen {{steps.history.count}} times in 7 days.\n\nRule {{alert.rule.id}}: {{alert.rule.description}}',
            severity: 'medium', priority: 'P3', category: 'phishing', tags: 'phishing,workflow', assignee: '', dedupe_key: 'phish:{{alert.data.recipient}}',
          },
        },
        {
          id: 'iocs', type: 'case.observables', name: 'Extract IOCs',
          params: { case_id: '{{case.id}}', is_ioc: true, items: 'email: {{alert.data.sender}}\nurl: {{alert.data.url}}\nip: {{alert.data.srcip}}\nfilename: {{alert.data.phish.attachment}}\nemail: {{alert.data.recipient}}' },
          continue_on_error: true,
        },
        {
          id: 'severe', type: 'condition', name: 'Malware, credential harvest or campaign?',
          params: { match: 'any', rules: [{ left: '{{alert.rule.id}}', op: 'in_list', right: '100303,100304,100305' }, { left: '{{steps.intel.malicious}}', op: 'equals', right: 'true' }] },
          then: [
            { id: 'escalate', type: 'case.status', name: 'Escalate case', params: { case_id: '{{case.id}}', status: 'in_progress' } },
            { id: 'page', type: 'notify.slack', name: 'Page the SOC', params: { message: ':rotating_light: *P1 phishing* — {{alert.rule.description}}\nTarget: {{alert.data.recipient}} · sender {{alert.data.sender}} · case {{case.case_number}}', url: '' } },
            {
              id: 'approve', type: 'approval', name: 'Approve blocking sender infrastructure',
              params: { message: 'Block {{alert.data.srcip}} (sender {{alert.data.sender}}) on every agent for 24h?', timeout_min: 30, on_timeout: 'reject' },
              then: [
                { id: 'block', type: 'contain.block_ip', name: 'Block sending IP fleet-wide', params: { ip: '{{alert.data.srcip}}', scope: 'all', agents: '', timeout_s: 86400 } },
                { id: 'note_block', type: 'case.comment', name: 'Record containment', params: { case_id: '{{case.id}}', content: 'Containment approved by {{steps.approve.decided_by}}: 24h block of sending IP {{alert.data.srcip}} on {{steps.block.agents}} → {{steps.block.status}} ({{run.mode}} mode). Next: purge the message from all mailboxes and reset credentials if the link was clicked.' } },
              ],
              else: [
                { id: 'note_noblock', type: 'case.comment', name: 'Record decision', params: { case_id: '{{case.id}}', content: 'Containment not approved ({{steps.approve.decision}}). Message stays quarantined at the gateway.' } },
              ],
            },
            { id: 'event', type: 'wazuh.event', name: 'Raise incident alert', params: { kind: 'incident', message: 'Phishing incident for {{alert.data.recipient}} from {{alert.data.sender}} (case {{case.case_number}})', level_hint: 'high' } },
          ],
          else: [
            { id: 'note_low', type: 'case.comment', name: 'Log low-risk lure', params: { case_id: '{{case.id}}', content: 'Quarantined lure, no attachment payload and score {{alert.data.phish.score}} < 90. No user action needed; tracked for campaign correlation.' } },
          ],
        },
      ],
    },
  },
  // ------------------------------------------------------------------ 2
  {
    id: 'bruteforce-autoblock',
    name: 'Brute force → auto-block attacker',
    summary: 'Enrich the attacking IP (GeoIP, UEBA, history), block it at the targeted host for an hour, and keep one case per attacker.',
    scenario: 'An internet bot hammers SSH or RDP. The correlation rule fires once per attacker; the workflow checks it is a public, unprotected address, blocks it on the attacked server with Wazuh active response (auto-expires), watchlists it, and records everything on a single case per IP.',
    mitre: ['T1110', 'T1110.001'],
    icon: 'lock',
    needs: ['Wazuh active response (firewall-drop / netsh) on agents'],
    workflow: {
      name: 'Brute force → auto-block attacker',
      description: 'SSH (5712, 100010, 100011) and Windows (60204, 100110) brute-force correlations.',
      enabled: false,
      containment: 'simulate',
      manual_minutes: 15,
      tags: ['brute-force', 'network'],
      template_id: 'bruteforce-autoblock',
      trigger: { rule_ids: ['5712', '5763', '100010', '100011', '60204', '100110'], groups: [], min_level: 10, query: '', throttle_key: IP, throttle_min: 60 },
      steps: [
        { id: 'geo', type: 'enrich.geoip', name: 'Where is it from?', params: { ip: IP } },
        { id: 'risk', type: 'enrich.ueba', name: 'UEBA risk of the IP', params: { entity_type: 'ip', entity: IP } },
        { id: 'history', type: 'enrich.alert_history', name: '24h activity', params: { field: 'data.srcip', value: IP, window: '24h' } },
        {
          id: 'public', type: 'condition', name: 'Public attacker IP?',
          params: { match: 'all', rules: [{ left: IP, op: 'public_ip', right: '' }] },
          then: [
            { id: 'block', type: 'contain.block_ip', name: 'Block on the attacked host (1h)', params: { ip: IP, scope: 'alert_agent', agents: '', timeout_s: 3600 } },
            { id: 'watch', type: 'ueba.watchlist', name: 'Watchlist the IP', params: { entity_type: 'ip', entity: IP, note: 'Brute force against {{alert.agent.name}} — auto-blocked by workflow' } },
            {
              id: 'case', type: 'case.create', name: 'Case per attacker',
              params: {
                title: 'Brute force from {{steps.geo.country || "unknown country"}} ({{steps.geo.org}}) — ' + IP,
                description: '{{alert.rule.description}}\n\nTarget: {{alert.agent.name}}. Source {{steps.geo.country}} / AS {{steps.geo.asn}} {{steps.geo.org}}; UEBA {{steps.risk.band}} ({{steps.risk.score}}); {{steps.history.count}} alerts in 24h.\nBlocked for 1h by Wazuh active response.',
                severity: 'medium', priority: 'P3', category: 'intrusion_attempt', tags: 'brute-force,auto-blocked,workflow', assignee: '', dedupe_key: 'bf:' + IP,
              },
            },
            { id: 'ioc', type: 'case.observables', name: 'IOC', params: { case_id: '{{case.id}}', is_ioc: true, items: 'ip: ' + IP + '\nhostname: {{alert.agent.name}}' }, continue_on_error: true },
          ],
          else: [
            { id: 'internal', type: 'case.create', name: 'Internal source — investigate', params: { title: 'Internal brute force from ' + IP + ' against {{alert.agent.name}}', description: '{{alert.rule.description}}\nInternal address: not auto-blocked. Check for a compromised host or misconfigured service.', severity: 'high', priority: 'P2', category: 'unauthorized_access', tags: 'brute-force,internal,workflow', assignee: '', dedupe_key: 'bf-int:' + IP } },
          ],
        },
      ],
    },
  },
  // ------------------------------------------------------------------ 3
  {
    id: 'credential-compromise',
    name: 'Brute force succeeded → contain account & host',
    summary: 'A login succeeded from an IP that was brute-forcing: P1 case, evidence first, then (approved) disable the account, isolate the host and block the IP.',
    scenario: 'The attacker finally guessed a password. Collect volatile evidence before anything changes, open a P1, page the on-call analyst, and on approval disable the account, network-isolate the endpoint through Velociraptor and block the source. If nobody answers in 15 minutes the containment proceeds — the MDR default for confirmed compromise.',
    mitre: ['T1110', 'T1078'],
    icon: 'alert',
    needs: ['SocBlitz Forensics (Velociraptor) for evidence + isolation', 'Case Management API key'],
    workflow: {
      name: 'Brute force succeeded → contain account & host',
      description: 'Successful login after brute force (100012, 100113, 100650-100652).',
      enabled: false,
      containment: 'simulate',
      manual_minutes: 60,
      tags: ['compromise', 'identity', 'endpoint'],
      template_id: 'credential-compromise',
      trigger: { rule_ids: ['100012', '100113', '100650', '100651', '100652'], groups: [], min_level: 12, query: '', throttle_key: '{{alert.agent.id}}:' + USER, throttle_min: 60 },
      steps: [
        { id: 'endpoint', type: 'enrich.agent', name: 'Endpoint details', params: { agent: '{{alert.agent.id}}' } },
        { id: 'geo', type: 'enrich.geoip', name: 'Source location', params: { ip: IP } },
        {
          id: 'case', type: 'case.create', name: 'Open P1 case',
          params: {
            title: 'Account compromise: ' + USER + ' on {{alert.agent.name}} from ' + IP,
            description: '{{alert.rule.description}}\n\nEndpoint {{steps.endpoint.name}} ({{steps.endpoint.os}}, {{steps.endpoint.ip}}). Source {{steps.geo.country}} / {{steps.geo.org}}.',
            severity: 'critical', priority: 'P1', category: 'unauthorized_access', tags: 'compromise,workflow', assignee: '', dedupe_key: 'comp:{{alert.agent.id}}:' + USER,
          },
        },
        { id: 'ioc', type: 'case.observables', name: 'IOCs', params: { case_id: '{{case.id}}', is_ioc: true, items: 'ip: ' + IP + '\nuser_account: ' + USER + '\nhostname: {{alert.agent.name}}' }, continue_on_error: true },
        { id: 'evidence', type: 'contain.collect_triage', name: 'Collect volatile evidence first', params: { agent: '{{alert.agent.id}}', preset: 'triage', artifacts: '' }, continue_on_error: true },
        { id: 'page', type: 'notify.slack', name: 'Page on-call', params: { message: ':fire: *P1 account compromise* {{alert.agent.name}} — ' + USER + ' from ' + IP + ' ({{steps.geo.country}}). Approve containment in Workflows › Approvals. Case {{case.case_number}}', url: '' } },
        {
          id: 'approve', type: 'approval', name: 'Approve containment',
          params: { message: 'Disable ' + USER + ', isolate {{alert.agent.name}} and block ' + IP + '? Proceeds automatically after 15 min.', timeout_min: 15, on_timeout: 'approve' },
          then: [
            { id: 'block', type: 'contain.block_ip', name: 'Block source IP', params: { ip: IP, scope: 'all', agents: '', timeout_s: 86400 }, continue_on_error: true },
            { id: 'disable', type: 'contain.disable_account', name: 'Disable account', params: { user: USER, agent: '{{alert.agent.id}}', timeout_s: 0 }, continue_on_error: true },
            { id: 'isolate', type: 'contain.isolate_host', name: 'Isolate endpoint', params: { agent: '{{alert.agent.id}}', message: 'This device was isolated by the SOC after a suspected account compromise. Please contact IT.' }, continue_on_error: true },
            { id: 'contained', type: 'case.comment', name: 'Record containment', params: { case_id: '{{case.id}}', content: 'Containment ({{steps.approve.decision}} by {{steps.approve.decided_by}}, {{run.mode}} mode): IP block {{steps.block.status}}, account disable {{steps.disable.status}}, isolation {{steps.isolate.status}}. Evidence: {{steps.evidence.summary}}.' } },
            { id: 'event', type: 'wazuh.event', name: 'Incident alert', params: { kind: 'incident', message: 'Account compromise contained on {{alert.agent.name}} (' + USER + ', ' + IP + ')', level_hint: 'critical' } },
          ],
          else: [
            { id: 'declined', type: 'case.comment', name: 'Containment declined', params: { case_id: '{{case.id}}', content: 'Analyst {{steps.approve.decided_by}} declined automatic containment: {{steps.approve.comment}}' } },
          ],
        },
      ],
    },
  },
  // ------------------------------------------------------------------ 4
  {
    id: 'suspicious-login',
    name: 'Impossible travel / risky login',
    summary: 'Score the user with UEBA; high-risk or blocked-country logins ask to disable the account, the rest open a verification case.',
    scenario: 'A user logs in from two continents an hour apart, or from a sanctioned country. The workflow checks the user\'s UEBA risk: if it is high (or the country is blocked) the account is disabled after approval; otherwise the SOC asks the user to confirm the travel and tracks it on a low-priority case.',
    mitre: ['T1078', 'T1078.004'],
    icon: 'globe',
    needs: ['GeoIP enrichment pack', 'SocBlitz UEBA'],
    workflow: {
      name: 'Impossible travel / risky login',
      description: 'GeoIP login anomalies (100610, 100611, 100612, 100617, 100620).',
      enabled: false,
      containment: 'simulate',
      manual_minutes: 20,
      tags: ['identity', 'geoip'],
      template_id: 'suspicious-login',
      trigger: { rule_ids: ['100610', '100611', '100612', '100617', '100620'], groups: [], min_level: 10, query: '', throttle_key: '{{alert.data.dstuser}}', throttle_min: 120 },
      steps: [
        { id: 'user_risk', type: 'enrich.ueba', name: 'UEBA risk of the user', params: { entity_type: 'user', entity: '{{alert.data.dstuser}}' } },
        { id: 'history', type: 'enrich.alert_history', name: 'User activity 7d', params: { field: 'data.dstuser', value: '{{alert.data.dstuser}}', window: '7d' } },
        {
          id: 'risky', type: 'condition', name: 'High risk or blocked country?',
          params: { match: 'any', rules: [{ left: '{{steps.user_risk.band}}', op: 'in_list', right: 'high,critical' }, { left: '{{alert.rule.id}}', op: 'in_list', right: '100611,100612' }] },
          then: [
            { id: 'case', type: 'case.create', name: 'P2 case', params: { title: 'Risky login: {{alert.data.dstuser}} from {{alert.data.geo.country_name}} ({{alert.data.srcip}})', description: '{{alert.rule.description}}\nUEBA {{steps.user_risk.band}} ({{steps.user_risk.score}}/100), {{steps.history.count}} alerts in 7 days.', severity: 'high', priority: 'P2', category: 'unauthorized_access', tags: 'identity,workflow', assignee: '', dedupe_key: 'login:{{alert.data.dstuser}}' } },
            {
              id: 'approve', type: 'approval', name: 'Disable the account?',
              params: { message: 'Disable {{alert.data.dstuser}} on {{alert.agent.name}} until the user is verified?', timeout_min: 30, on_timeout: 'reject' },
              then: [
                { id: 'disable', type: 'contain.disable_account', name: 'Disable account', params: { user: '{{alert.data.dstuser}}', agent: '{{alert.agent.id}}', timeout_s: 0 } },
                { id: 'note', type: 'case.comment', name: 'Record', params: { case_id: '{{case.id}}', content: 'Account disabled ({{steps.disable.summary}}). Re-enable after identity verification + password reset + MFA re-registration.' } },
              ],
              else: [{ id: 'note2', type: 'case.comment', name: 'Record', params: { case_id: '{{case.id}}', content: 'Not disabled ({{steps.approve.decision}}). Verify with the user.' } }],
            },
          ],
          else: [
            { id: 'verify', type: 'case.create', name: 'Verification case', params: { title: 'Verify travel: {{alert.data.dstuser}} from {{alert.data.geo.country_name}}', description: '{{alert.rule.description}}\nUEBA {{steps.user_risk.band}} ({{steps.user_risk.score}}/100). Ask the user to confirm; close as benign if confirmed.', severity: 'low', priority: 'P4', category: 'unauthorized_access', tags: 'identity,verify,workflow', assignee: '', dedupe_key: 'verify:{{alert.data.dstuser}}' } },
            { id: 'tell', type: 'notify.slack', name: 'Ask service desk to verify', params: { message: 'Please verify with *{{alert.data.dstuser}}* that they logged in from {{alert.data.geo.country_name}} ({{alert.data.srcip}}). Case {{case.case_number}}.', url: '' } },
          ],
        },
      ],
    },
  },
  // ------------------------------------------------------------------ 5
  {
    id: 'malware-endpoint',
    name: 'Malware on endpoint → evidence & isolate',
    summary: 'Collect evidence, then isolate the endpoint (auto after 10 min without an answer), with a P1 case and IOCs.',
    scenario: 'AV, VirusTotal-FIM or a SocBlitz detection (malicious PowerShell, suspicious service) fires on a workstation. Evidence comes first — processes, connections and persistence are captured before isolation changes them — then the host is network-isolated through Velociraptor unless an analyst says no.',
    mitre: ['T1204', 'T1059.001', 'T1543.003'],
    icon: 'bug',
    needs: ['SocBlitz Forensics (Velociraptor)'],
    workflow: {
      name: 'Malware on endpoint → evidence & isolate',
      description: 'Malware / execution detections (groups virus, virustotal; rules 100116, 100119).',
      enabled: false,
      containment: 'simulate',
      manual_minutes: 45,
      tags: ['malware', 'endpoint'],
      template_id: 'malware-endpoint',
      trigger: { rule_ids: ['100116', '100119'], groups: ['virus', 'virustotal'], min_level: 10, query: '', throttle_key: '{{alert.agent.id}}', throttle_min: 60 },
      steps: [
        { id: 'endpoint', type: 'enrich.agent', name: 'Endpoint details', params: { agent: '{{alert.agent.id}}' } },
        { id: 'case', type: 'case.create', name: 'P1 malware case', params: { title: 'Malware on {{alert.agent.name}}: {{alert.rule.description}}', description: 'Rule {{alert.rule.id}} (level {{alert.rule.level}}).\nEndpoint {{steps.endpoint.os}} {{steps.endpoint.ip}}, forensics online: {{steps.endpoint.forensics_online}}.\n\n{{alert.full_log}}', severity: 'critical', priority: 'P1', category: 'malware', tags: 'malware,workflow', assignee: '', dedupe_key: 'mal:{{alert.agent.id}}' } },
        { id: 'ioc', type: 'case.observables', name: 'IOCs', params: { case_id: '{{case.id}}', is_ioc: true, items: 'hostname: {{alert.agent.name}}\nhash_sha256: {{alert.syscheck.sha256_after || alert.data.virustotal.source.sha1}}\nfilename: {{alert.syscheck.path || alert.data.win.eventdata.imagePath}}' }, continue_on_error: true },
        { id: 'triage', type: 'contain.collect_triage', name: 'Live triage', params: { agent: '{{alert.agent.id}}', preset: 'triage', artifacts: '' }, continue_on_error: true },
        { id: 'persist', type: 'contain.collect_triage', name: 'Persistence sweep', params: { agent: '{{alert.agent.id}}', preset: 'persistence', artifacts: '' }, continue_on_error: true },
        {
          id: 'approve', type: 'approval', name: 'Isolate the endpoint?',
          params: { message: 'Isolate {{alert.agent.name}} from the network? Proceeds automatically after 10 min.', timeout_min: 10, on_timeout: 'approve' },
          then: [
            { id: 'isolate', type: 'contain.isolate_host', name: 'Network-isolate', params: { agent: '{{alert.agent.id}}', message: 'Malware was detected on this device. It has been isolated by the SOC — please do not power it off.' } },
            { id: 'note', type: 'case.comment', name: 'Record', params: { case_id: '{{case.id}}', content: 'Isolated ({{steps.isolate.summary}}). Evidence flows: triage {{steps.triage.flow_id}}, persistence {{steps.persist.flow_id}}.' } },
          ],
          else: [{ id: 'note2', type: 'case.comment', name: 'Record', params: { case_id: '{{case.id}}', content: 'Isolation declined by {{steps.approve.decided_by}}: {{steps.approve.comment}}' } }],
        },
        { id: 'page', type: 'notify.teams', name: 'Notify SOC channel', params: { title: 'Malware on {{alert.agent.name}}', message: '{{alert.rule.description}} — case {{case.case_number}}, isolation: {{steps.approve.decision}}', url: '' } },
      ],
    },
  },
  // ------------------------------------------------------------------ 6
  {
    id: 'password-spray',
    name: 'Password spraying / distributed brute force',
    summary: 'Many IPs, many accounts: no single IP to block, so protect the identities — watchlist targeted accounts, open a case, alert the identity team.',
    scenario: 'A botnet tries one or two passwords per account from hundreds of IPs. Blocking IPs is whack-a-mole; the right MDR response is identity-centric: watchlist the targeted privileged accounts, check whether any of them logged in successfully, and push the identity team to enforce MFA / lockout policy.',
    mitre: ['T1110.003', 'T1110.004'],
    icon: 'users',
    needs: ['GeoIP enrichment pack'],
    workflow: {
      name: 'Password spraying / distributed brute force',
      description: 'Spraying correlations (100111, 100112, 100631, 100632).',
      enabled: false,
      containment: 'simulate',
      manual_minutes: 30,
      tags: ['identity', 'brute-force'],
      template_id: 'password-spray',
      trigger: { rule_ids: ['100111', '100112', '100631', '100632'], groups: [], min_level: 9, query: '', throttle_key: '{{alert.rule.id}}:{{alert.data.geo.country_iso_code || alert.agent.name}}', throttle_min: 120 },
      steps: [
        { id: 'user_risk', type: 'enrich.ueba', name: 'Targeted account risk', params: { entity_type: 'user', entity: USER } },
        { id: 'watch', type: 'ueba.watchlist', name: 'Watchlist targeted account', params: { entity_type: 'user', entity: USER, note: 'Targeted by password spraying ({{alert.rule.id}})' }, continue_on_error: true },
        { id: 'case', type: 'case.create', name: 'Identity case', params: { title: 'Password spraying against {{alert.agent.name}} ({{alert.data.geo.country_name || "multiple sources"}})', description: '{{alert.rule.description}}\n\nTargeted account {{alert.data.dstuser || alert.data.win.eventdata.targetUserName}} — UEBA {{steps.user_risk.band}}.\nRecommended: confirm MFA on every exposed account, account-lockout policy, geo-restrict RDP/SSH exposure.', severity: 'high', priority: 'P2', category: 'intrusion_attempt', tags: 'spraying,identity,workflow', assignee: '', dedupe_key: 'spray:{{alert.agent.id}}' } },
        { id: 'tell', type: 'notify.teams', name: 'Identity team', params: { title: 'Password spraying in progress', message: '{{alert.rule.description}} — case {{case.case_number}}. Please verify MFA coverage for targeted accounts.', url: '' } },
      ],
    },
  },
  // ------------------------------------------------------------------ 7
  {
    id: 'ueba-critical',
    name: 'UEBA critical-risk entity',
    summary: 'When UEBA rates a user/host/IP critical, open a case with the evidence and notify — the analyst picks it up with context already gathered.',
    scenario: 'No single alert was severe, but together they are: UEBA pushed an entity to critical risk. The workflow assembles its recent alert history into a case so the analyst starts from a narrative, not a query.',
    mitre: ['TA0001', 'TA0006'],
    icon: 'user',
    needs: ['SocBlitz UEBA'],
    workflow: {
      name: 'UEBA critical-risk entity',
      description: 'UEBA band escalations to critical (100701) and watchlist activity (100705).',
      enabled: false,
      containment: 'simulate',
      manual_minutes: 20,
      tags: ['ueba'],
      template_id: 'ueba-critical',
      trigger: { rule_ids: ['100701', '100705'], groups: [], min_level: 12, query: '', throttle_key: '{{alert.data.socblitz_ueba.entity_type}}:{{alert.data.socblitz_ueba.entity}}', throttle_min: 360 },
      steps: [
        { id: 'risk', type: 'enrich.ueba', name: 'Current risk', params: { entity_type: '{{alert.data.socblitz_ueba.entity_type}}', entity: '{{alert.data.socblitz_ueba.entity}}' } },
        { id: 'case', type: 'case.create', name: 'Risk case', params: { title: 'UEBA critical risk: {{alert.data.socblitz_ueba.entity_type}} {{alert.data.socblitz_ueba.entity}}', description: '{{alert.rule.description}}\n\nScore {{steps.risk.score}}/100 ({{steps.risk.band}}), {{steps.risk.alerts}} alerts, countries {{steps.risk.countries}}.', severity: 'high', priority: 'P2', category: 'insider_threat', tags: 'ueba,workflow', assignee: '', dedupe_key: 'ueba:{{alert.data.socblitz_ueba.entity_type}}:{{alert.data.socblitz_ueba.entity}}' } },
        { id: 'tell', type: 'notify.slack', name: 'Notify', params: { message: ':bar_chart: UEBA critical: {{alert.data.socblitz_ueba.entity_type}} *{{alert.data.socblitz_ueba.entity}}* ({{steps.risk.score}}/100) — case {{case.case_number}}', url: '' } },
      ],
    },
  },
  // ------------------------------------------------------------------ 8
  {
    id: 'patch-sla-breach',
    name: 'Critical vulnerability SLA breach',
    summary: 'Turn a patch-SLA breach into an owned vulnerability case with a deadline, and nudge the system owner.',
    scenario: 'Critical CVEs on a server passed their patch deadline. MDR clients want this tracked like an incident: a case per host with the evidence, assigned to the system owner, and a reminder in their channel.',
    mitre: ['T1190'],
    icon: 'securitySignalDetected',
    needs: ['SocBlitz Vulnerability & Patch'],
    workflow: {
      name: 'Critical vulnerability SLA breach',
      description: 'socblitzPatch SLA breaches (100805, 100806) and non-compliance (100807).',
      enabled: false,
      containment: 'simulate',
      manual_minutes: 15,
      tags: ['vulnerability'],
      template_id: 'patch-sla-breach',
      trigger: { rule_ids: ['100805', '100806', '100807'], groups: [], min_level: 7, query: '', throttle_key: '{{alert.data.socblitz_patch.agent_name}}:{{alert.rule.id}}', throttle_min: 1440 },
      steps: [
        { id: 'case', type: 'case.create', name: 'Vulnerability case', params: { title: 'Patch SLA breach on {{alert.data.socblitz_patch.agent_name}}', description: '{{alert.rule.description}}\n\n{{alert.data.socblitz_patch.message}}', severity: 'high', priority: 'P2', category: 'vulnerability', tags: 'vulnerability,sla,workflow', assignee: '', dedupe_key: 'sla:{{alert.data.socblitz_patch.agent_name}}' } },
        { id: 'tell', type: 'notify.teams', name: 'Remind the owner', params: { title: 'Patch SLA breach — {{alert.data.socblitz_patch.agent_name}}', message: '{{alert.data.socblitz_patch.message}} · case {{case.case_number}} · patch from SocBlitz Vulnerability › Hosts.', url: '' } },
      ],
    },
  },
];
