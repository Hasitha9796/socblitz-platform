/*
 * The email a client receives when the analyst escalates an incident on one
 * of their endpoints. Written for the client, not the SOC: the AI's
 * client_summary and recommended actions, the affected asset, the case
 * reference to quote back — no rule ids, no internal reasoning.
 */
import type { AnalystSettings, Client, Incident, Verdict } from '../../common';

const SEV_COLOR: Record<string, string> = { critical: '#BD271E', high: '#E7664C', medium: '#D6BF57', low: '#6092C0', informational: '#98A2B3' };
const esc = (s: string) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string));
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

export function clientEmail(inc: Incident, v: Verdict, client: Client | undefined, s: AnalystSettings): { subject: string; text: string; html: string } {
  const ref = inc.case?.case_number ?? inc.id;
  const sev = cap(v.severity);
  const subject = `[${sev}] Security incident ${ref}: ${v.title}`;
  const when = `${new Date(inc.first_seen).toUTCString()}${inc.last_seen !== inc.first_seen ? ` – ${new Date(inc.last_seen).toUTCString()}` : ''}`;
  const status = v.classification === 'true_positive' ? 'Confirmed malicious activity' : 'Suspicious activity — please confirm';
  const summary = v.client_summary || v.summary;
  const actions = v.recommended_actions.length ? v.recommended_actions : ['No action is needed from you at this time; the SOC is monitoring.'];
  const iocs = v.iocs.filter((i) => ['ip', 'domain', 'url', 'hash_sha256', 'hash_md5', 'email', 'filename'].includes(i.type)).slice(0, 10);
  const greeting = client ? `Hello ${client.name} team,` : 'Hello,';

  const text = [
    greeting, '',
    `Our Security Operations Centre has detected a security incident affecting your environment.`, '',
    `Reference:   ${ref}`,
    `Severity:    ${sev}`,
    `Assessment:  ${status}`,
    `Asset:       ${inc.agent.name}${inc.agent.ip ? ` (${inc.agent.ip})` : ''}`,
    `When:        ${when}`, '',
    'What happened', '-------------', summary, '',
    'Recommended actions', '-------------------', ...actions.map((a, i) => `${i + 1}. ${a}`), '',
    ...(iocs.length ? ['Indicators', '----------', ...iocs.map((i) => `${i.type}: ${i.value}`), ''] : []),
    `Please reply to this email quoting ${ref} if this activity was expected or if you need help.`, '',
    s.email_signature,
  ].join('\n');

  const row = (k: string, val: string) => `<tr><td style="padding:4px 12px 4px 0;color:#69707D;white-space:nowrap">${esc(k)}</td><td style="padding:4px 0">${val}</td></tr>`;
  const html = `<!doctype html><html><body style="margin:0;background:#f4f5f7;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1a1c21">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7;padding:24px 0"><tr><td align="center">
<table width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#ffffff;border-radius:8px;overflow:hidden;border:1px solid #e3e6eb">
<tr><td style="background:#14151a;color:#2f7bff;padding:16px 24px;font-size:18px;font-weight:600">Security incident ${esc(ref)}</td></tr>
<tr><td style="padding:20px 24px 4px">
<span style="display:inline-block;background:${SEV_COLOR[v.severity] ?? '#6092C0'};color:#fff;border-radius:4px;padding:2px 10px;font-size:12px;font-weight:600;text-transform:uppercase">${esc(sev)}</span>
<h2 style="font-size:18px;margin:12px 0 4px">${esc(v.title)}</h2>
<p style="margin:0 0 12px;color:#343741">${esc(greeting)} our Security Operations Centre has detected a security incident affecting your environment.</p>
<table cellpadding="0" cellspacing="0" style="font-size:14px">
${row('Assessment', esc(status))}${row('Asset', esc(`${inc.agent.name}${inc.agent.ip ? ` (${inc.agent.ip})` : ''}`))}${row('When', esc(when))}${row('Reference', `<b>${esc(ref)}</b>`)}
</table></td></tr>
<tr><td style="padding:12px 24px"><h3 style="font-size:15px;margin:8px 0">What happened</h3><p style="margin:0;line-height:1.5">${esc(summary)}</p></td></tr>
<tr><td style="padding:4px 24px 12px"><h3 style="font-size:15px;margin:8px 0">Recommended actions</h3><ol style="margin:0;padding-left:20px;line-height:1.6">${actions.map((a) => `<li>${esc(a)}</li>`).join('')}</ol></td></tr>
${iocs.length ? `<tr><td style="padding:4px 24px 12px"><h3 style="font-size:15px;margin:8px 0">Indicators</h3><table cellpadding="0" cellspacing="0" style="font-size:13px;font-family:Menlo,Consolas,monospace">${iocs.map((i) => row(i.type, esc(i.value))).join('')}</table></td></tr>` : ''}
<tr><td style="padding:12px 24px 20px;border-top:1px solid #e3e6eb;font-size:13px;color:#69707D">Please reply quoting <b>${esc(ref)}</b> if this activity was expected or if you need help.<br><br>${esc(s.email_signature).replace(/\n/g, '<br>')}</td></tr>
</table></td></tr></table></body></html>`;
  return { subject, text, html };
}
