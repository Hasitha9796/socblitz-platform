#!/usr/bin/env python3
"""End-to-end tests for the GeoIP pack (tuning/geoip + socblitz-geoip-tuning.xml)
against the RUNNING manager.

Each scenario writes a synthetic *source alert* (what integratord would hand
over), runs /var/ossec/integrations/custom-geoip on it as the wazuh user -
so the real MaxMind lookup, account baseline and travel maths are exercised -
and then checks which GeoIP rule alerted in alerts.json. Accounts are
suffixed with the run id so scenarios never see each other's baseline.

    sudo ./run-geoip-tests.py          # ~1 minute
    sudo ./run-geoip-tests.py --fast   # skips the frequency scenarios

Assumes the default lists: allowed contains US/GB/AU, blocked contains RU/CN,
anonymizer-asn contains 16276 (OVH) / 15169 (Google). The IPs below are
public addresses whose country/ASN in the 2019 GeoLite2 that ships with the
indexer is known; a newer database may move one of them - fix the table, not
the rule.
"""
import json, os, re, subprocess, sys, time, uuid

OSSEC = '/var/ossec'
ALERTS = f'{OSSEC}/logs/alerts/alerts.json'
SCRIPT = f'{OSSEC}/integrations/custom-geoip'
TMP = f'{OSSEC}/tmp'
FAST = '--fast' in sys.argv
RUN = uuid.uuid4().hex[:6]
PASS = FAIL = 0

# ip -> (country, asn) as resolved by the installed database (verified once
# with `custom-geoip ... debug`; adjust after a database refresh).
IP = {
    'us_google': '8.8.8.8',          # US (37.75,-97.82)  AS15169 Google      -> hosting flag + ASN list
    'us_isp':    '73.162.1.1',       # US Salinas CA      AS7922 Comcast
    'gb_isp':    '81.2.69.142',      # GB Abingdon        AS20712 Andrews & Arnold
    'fr_ovh':    '51.38.10.10',      # FR Paris           AS16276 OVH          -> ASN list
    'de_netcup': '5.45.100.1',       # DE                 AS197540 netcup      (5.45.100-110.x all DE)
    'ru_yandex': '77.88.8.8',        # RU Moscow          AS13238 Yandex
    'ru_vk':     '95.213.1.1',       # RU Moscow          AS47541 VKontakte
    'cn_isp':    '1.12.0.1',         # CN Beijing         (1.12.x.x all CN)
    'au_isp':    '1.128.0.1',        # AU                 AS1221 Telstra
    'br_isp':    '177.0.0.1',        # BR Cuiabá          AS8167   (failures only - see note)
    'br_2':      '177.0.0.5',        # BR                 for successes that must not see prior failures
    'br_3':      '189.1.1.1',        # BR                 AS28661
    'br_4':      '200.160.2.3',      # BR                 AS22548
}
# Correlation rules use global_frequency + same_srcip over the last 15 min, so a
# success from an IP that failed in a PREVIOUS run would (correctly) become
# "brute force succeeded". Successes and failures therefore use different IPs.
STATE = f'{OSSEC}/etc/geoip/state/baseline.json'


def forget_country(cc):
    """Remove a country from the org/user baseline so 'first login ever' can be
    tested on every run (the country the scenario uses is otherwise learned by
    the previous run)."""
    try:
        with open(STATE) as f:
            st = json.load(f)
    except (OSError, ValueError):
        return
    st.get('org', {}).get('countries', {}).pop(cc, None)
    for u_ in st.get('users', {}).values():
        u_.get('countries', {}).pop(cc, None)
    with open(STATE, 'w') as f:
        json.dump(st, f)


def end_org_learning():
    """new_country_org is suppressed for org_learning_days after the baseline
    is created; tests need it active, so back-date 'created' (only ever
    makes the learning period shorter)."""
    try:
        with open(STATE) as f:
            st = json.load(f)
    except (OSError, ValueError):
        return
    st.setdefault('org', {})['created'] = min(st['org'].get('created', time.time()), time.time() - 30 * 86400)
    with open(STATE, 'w') as f:
        json.dump(st, f)

if FAST:
    print('fast mode: skipping frequency scenarios')


def src_alert(ip, user, kind, channel='ssh', ts=None, rule_id=None, groups=None, extra=None):
    """A believable source alert of the given kind."""
    ts = ts or time.strftime('%Y-%m-%dT%H:%M:%S.000+0000', time.gmtime())
    if kind == 'success':
        rule = {'id': rule_id or '5715', 'level': 3, 'description': 'sshd: authentication success.',
                'groups': groups or ['syslog', 'sshd', 'authentication_success']}
        data = {'srcip': ip, 'dstuser': user, 'srcport': '5555'}
    elif kind == 'failure':
        rule = {'id': rule_id or '5716', 'level': 5, 'description': 'sshd: authentication failed.',
                'groups': groups or ['syslog', 'sshd', 'authentication_failed']}
        data = {'srcip': ip, 'dstuser': user, 'srcport': '5555'}
    else:
        rule = {'id': rule_id or '31106', 'level': 6, 'description': 'A web attack returned code 200 (success).',
                'groups': groups or ['web', 'accesslog', 'attack']}
        data = {'srcip': ip, 'url': '/etc/passwd', 'id': '200', 'protocol': 'GET'}
    if channel == 'windows':
        rule['groups'] = ['windows', 'windows_security'] + [g for g in rule['groups'] if g.startswith('authentication')]
        data = {'win': {'eventdata': {'ipAddress': ip, 'targetUserName': user, 'logonType': '10'}}}
    if extra:
        data.update(extra)
    return {'timestamp': ts, 'rule': rule, 'agent': {'id': '000', 'name': 'geoip-test'},
            'manager': {'name': 'geoip-test'}, 'id': f'geoip-test-{RUN}-{uuid.uuid4().hex[:8]}',
            'decoder': {'name': 'sshd'}, 'data': data, 'location': '/var/log/auth.log'}


def run(alert):
    """Feed one source alert through the integration; returns its alert id."""
    path = f'{TMP}/geoip-test-{RUN}-{alert["id"]}.json'
    with open(path, 'w') as f:
        json.dump(alert, f)
    os.chmod(path, 0o644)
    r = subprocess.run(['sudo', '-u', 'wazuh', SCRIPT, path, 'x', 'x'], capture_output=True, text=True)
    os.unlink(path)
    if r.returncode != 0:
        print(f'  integration failed: {r.stderr.strip()[-300:]}')
    return alert['id']


def fired(alert_id, wait=3.0):
    """Rule ids (with level) of the GeoIP alerts produced for a source alert id."""
    deadline = time.time() + wait
    got = []
    while time.time() < deadline:
        time.sleep(0.5)
        with open(ALERTS, errors='replace') as f:
            for line in f:
                if f'"alert_id":"{alert_id}"' in line:
                    try:
                        a = json.loads(line)
                    except ValueError:
                        continue
                    got.append(f"{a['rule']['id']}(L{a['rule']['level']})")
        if got:
            break
    return ' '.join(got) if got else 'none'


def expect(label, alert_id, want):
    """alert_id may be a list: the rule is expected on ANY of those events
    (a frequency rule fires once when the threshold is crossed, and the events
    after that fall back to the leaf rule until the timeframe expires)."""
    global PASS, FAIL
    if isinstance(alert_id, list):
        got = ' '.join(sorted({r for aid in alert_id for r in fired(aid, wait=0.5).split() if r != 'none'})) or 'none'
    else:
        got = fired(alert_id)
    ok = (want == 'none' and got == 'none') or (want != 'none' and re.search(want, got))
    if ok:
        PASS += 1; print(f'  PASS  {label:<62} {got}')
    else:
        FAIL += 1; print(f'  FAIL  {label:<62} got: {got}  wanted: {want}')


u = lambda name: f'{name}_{RUN}'  # noqa: E731
print(f'run {RUN}')

# --- base classification -------------------------------------------------
print('base')
expect('successful login, allowed country, first ever -> baseline learns',
       run(src_alert(IP['us_isp'], u('alice'), 'success')), r'^100602\(L3\)$')
expect('same again -> plain geo login (nothing new)',
       run(src_alert(IP['us_isp'], u('alice'), 'success')), r'^100602\(L3\)$')
expect('failed login, allowed country', run(src_alert(IP['us_isp'], u('alice'), 'failure')), r'^100603\(L3\)$')
expect('web attack, allowed country', run(src_alert(IP['us_isp'], u('alice'), 'other')), r'^100601\(L3\)$')
end_org_learning()
expect('private source IP -> not enriched', run(src_alert('10.1.2.3', u('alice'), 'success')), 'none')
expect('own geoip event -> loop guard',
       run(src_alert(IP['us_isp'], u('alice'), 'success', extra={'integration': 'geoip'})), 'none')

# --- policy ----------------------------------------------------------------
print('policy')
# BR/RU/DE... are new to the org at this point -> 100617 (L10) outranks
# 100610 (L10, same level, later in file); seed them first so the policy
# rules are what we test.
for ip in ('br_2', 'ru_yandex', 'fr_ovh', 'de_netcup', 'au_isp', 'gb_isp'):
    run(src_alert(IP[ip], u('seed'), 'success'))
time.sleep(1)
expect('login outside allowed countries (BR)', run(src_alert(IP['br_2'], u('bob'), 'success')), r'100610\(L10\)')
expect('login from BLOCKED country (RU)', run(src_alert(IP['ru_yandex'], u('carol'), 'success')), r'100611\(L12\)')
expect('PRIVILEGED login outside allowed (admin from BR)', run(src_alert(IP['br_3'], u('admin'), 'success')), r'100612\(L13\)')
expect('privileged login inside allowed (admin2 from US) -> plain', run(src_alert(IP['us_isp'], u('admin2'), 'success')), r'100602\(L3\)')
expect('failed login from BLOCKED country', run(src_alert(IP['cn_isp'], u('dave'), 'failure')), r'100630\(L7\)')
expect('web attack from BLOCKED country', run(src_alert(IP['ru_yandex'], u('dave'), 'other')), r'100640\(L8\)')
expect('Windows RDP logon from BLOCKED country (win channel)',
       run(src_alert(IP['ru_vk'], u('winuser'), 'success', channel='windows', rule_id='92651',
                     groups=['windows', 'windows_security', 'authentication_success'])), r'100611\(L12\)')

# --- anonymisers ------------------------------------------------------------
print('anonymisers')
expect('login via OVH (anonymizer ASN, FR not allowed -> policy outranks)',
       run(src_alert(IP['fr_ovh'], u('erin'), 'success')), r'100610\(L10\)')
expect('login from hosting ASN inside allowed country (Google, US)',
       run(src_alert(IP['us_google'], u('frank'), 'success')), r'10061[34]\(L9\)')

# --- baseline / travel --------------------------------------------------------
print('baseline / travel')
t0 = time.time() - 7200
ts = lambda t: time.strftime('%Y-%m-%dT%H:%M:%S.000+0000', time.gmtime(t))  # noqa: E731
expect('grace: first login learns (US)', run(src_alert(IP['us_isp'], u('grace'), 'success', ts=ts(t0))), r'^100602\(L3\)$')
expect('grace: 2h later from GB (allowed, ~6000 km, ~3000 km/h) -> impossible travel',
       run(src_alert(IP['gb_isp'], u('grace'), 'success', ts=ts(t0 + 7200))), r'100620\(L12\)')
expect('grace: 3 days later from AU (allowed) -> new country for user, plausible travel',
       run(src_alert(IP['au_isp'], u('grace'), 'success', ts=ts(t0 + 3 * 86400))), r'100615\(L8\)')
forget_country('SE')
expect('org: first login ever from SE (learning period over) -> new country for org',
       run(src_alert('89.160.20.112', u('grace'), 'success', ts=ts(t0 + 6 * 86400))), r'100617\(L10\)')
expect('heidi: first login US', run(src_alert(IP['us_isp'], u('heidi'), 'success', ts=ts(t0))), r'^100602\(L3\)$')
expect('heidi: 2 days later from GB -> first time this country (allowed)',
       run(src_alert(IP['gb_isp'], u('heidi'), 'success', ts=ts(t0 + 2 * 86400))), r'100615\(L8\)')
expect('heidi: a day later, same country, new ASN (Comcast->Google) -> hosting outranks new network',
       run(src_alert(IP['us_google'], u('heidi'), 'success', ts=ts(t0 + 3 * 86400))), r'10061[34]\(L9\)')
expect('ivy: first login US/Comcast', run(src_alert(IP['us_isp'], u('ivy'), 'success', ts=ts(t0))), r'^100602\(L3\)$')
expect('ivy: a day later, US, residential ASN change -> new network for user',
       run(src_alert('4.2.2.2', u('ivy'), 'success', ts=ts(t0 + 86400))), r'100616\(L6\)')

# --- frequency ------------------------------------------------------------------
if not FAST:
    print('frequency (takes ~40 s)')
    # distributed brute force: 10+ different DE IPs (not blocked -> leaf 100603)
    ids = [run(src_alert(f'5.45.{100 + i}.{i + 1}', u('svc'), 'failure')) for i in range(11)]
    time.sleep(2)
    expect('10+ failures from different DE IPs -> distributed brute force', ids, r'100631\(L10\)')
    # same from a BLOCKED country (leaf is 100630 - proves if_matched_group covers children)
    ids = [run(src_alert(f'5.255.255.{i + 1}', u('svc2'), 'failure')) for i in range(11)]
    time.sleep(2)
    expect('10+ failures from different RU IPs -> distributed brute force (blocked leaf)', ids, r'100631\(L10\)')
    # privileged account hammered from outside allowed
    ids = [run(src_alert(IP['br_isp'], u('admin3'), 'failure')) for i in range(6)]
    time.sleep(2)
    expect('5+ failures on admin3 from BR -> privileged account targeted', ids, r'100632\(L9\)')
    # brute force that eventually works, from a blocked country
    for i in range(3):
        run(src_alert(IP['ru_vk'], u('ivan'), 'failure')); time.sleep(0.2)
    expect('success after 3 failures from same RU IP -> compromise',
           run(src_alert(IP['ru_vk'], u('ivan'), 'success')), r'100650\(L13\)')
    # ... and from a merely non-allowed country
    for i in range(5):
        run(src_alert(IP['br_4'], u('joao'), 'failure')); time.sleep(0.2)
    expect('success after 5 failures from same BR IP -> compromise (outside allowed)',
           run(src_alert(IP['br_4'], u('joao'), 'success')), r'100651\(L12\)')
    # coordinated web attacks from one country
    ids = [run(src_alert(f'1.12.{i}.9', u('x'), 'other')) for i in range(21)]
    time.sleep(2)
    expect('20+ web attacks from different CN IPs -> coordinated activity', ids, r'100641\(L10\)')

print(f'\n{PASS} passed, {FAIL} failed  (run {RUN}; test alerts carry "alert_id":"geoip-test-{RUN}-…")')
sys.exit(1 if FAIL else 0)
