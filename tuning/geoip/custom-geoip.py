#!/usr/bin/env python3
# SocBlitz GeoIP enrichment integration for Wazuh 4.x (wazuh-integratord).
#
# Wazuh 4.x only geolocates IPs in the indexer ingest pipeline, after the rules
# have already run, so no rule can say "login from country X". This script
# closes that gap at the manager: integratord hands it every alert matching the
# <integration> filter in ossec.conf; it resolves the source (and, when present,
# destination) IP against the MaxMind GeoLite2 City/ASN databases, computes the
# things analysisd cannot (per-account baseline, travel speed, hosting ASN...)
# and injects a second event back into analysisd through the local queue,
# tagged "integration": "geoip". socblitz-geoip-tuning.xml (rules 100600-100699)
# matches on that event.
#
# Injected event (field names follow what the Wazuh 5 engine produces):
#   integration   "geoip"
#   srcip/dstip   the looked-up addresses (JSON_Decoder maps them to the static
#                 srcip/dstip, so <same_srcip/> and $(srcip) work)
#   dstuser       account being logged into (what <same_user/> compares)
#   geo.*         country_iso_code, country_name, continent_*, region_*,
#                 city_name, postal_code, timezone, location.lat/lon
#   geo.flags     space-separated: privileged hosting new_country_user
#                 new_asn_user new_country_org impossible_travel
#   geo.travel.*  km, hours, speed_kmh, from_country, from_ip (when a previous
#                 successful login for the account is known)
#   as.*          number, organization.name
#   source.*      kind (login_success|login_failure|other), channel
#                 (windows|ssh|vpn|cloud|web|network|other), alert_id,
#                 timestamp, location, rule.{id,level,description,groups}
#
# Called by integratord as:  custom-geoip <alert_file> <api_key> <hook_url> [debug]
# (api_key / hook_url are unused but positional). integratord runs one script
# at a time, so the state file needs no cross-process coordination beyond the
# advisory lock used below.

import fcntl
import ipaddress
import json
import math
import os
import re
import sys
import time
from datetime import datetime
from socket import AF_UNIX, SOCK_DGRAM, socket

try:
    import maxminddb
except ImportError:  # pip install maxminddb into /var/ossec/framework/python
    maxminddb = None

WAZUH_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
SOCKET_ADDR = f'{WAZUH_PATH}/queue/sockets/queue'
LOG_FILE = f'{WAZUH_PATH}/logs/integrations.log'
GEO_DIR = f'{WAZUH_PATH}/etc/geoip'
CONFIG_FILE = f'{GEO_DIR}/config.json'

DEFAULTS = {
    'city_db': f'{GEO_DIR}/GeoLite2-City.mmdb',
    'asn_db': f'{GEO_DIR}/GeoLite2-ASN.mmdb',
    # Per-account baseline (countries/ASNs seen, last successful login). The
    # directory must be writable by the wazuh user; install-geoip.sh creates it.
    'state_file': f'{GEO_DIR}/state/baseline.json',
    'state_days': 90,          # forget countries/ASNs not seen for this long
    'state_max_users': 5000,
    # new_country_org is meaningless until the baseline has seen normal
    # traffic: suppress it for this many days after the state file is created.
    'org_learning_days': 7,
    # Dot-paths under "data" tried in order for the source / destination IP.
    'src_fields': [
        'srcip', 'src_ip', 'source_ip', 'remip', 'client_ip', 'clientip', 'remote_ip',
        'win.eventdata.ipAddress', 'win.eventdata.sourceIp', 'win.eventdata.workstationName',
        'aws.sourceIPAddress', 'office365.ClientIP', 'gcp.protoPayload.requestMetadata.callerIp',
        'github.actor_ip', 'okta.client.ipAddress', 'azure.callerIpAddress',
        'sonicwall.src', 'vpn.srcip', 'tunnelip', 'src', 'source.ip', 'client.ip',
    ],
    'dst_fields': ['dstip', 'dst_ip', 'destination_ip', 'dst', 'destination.ip', 'server.ip'],
    # Enrich private/reserved addresses (country "--") instead of dropping them.
    'keep_private': False,
    # Accounts whose logins deserve more scrutiny (case-insensitive regex).
    'privileged_users_regex': r'^(root|administrator|administrador|admin|sa|sysadmin|superuser|ubuntu|ec2-user|azureuser|.*admin.*|.*_adm|.*-adm)$',
    # ASN organisation names typical of datacenters / VPN providers. A login
    # from one of these is a person on a VPN, a bot, or a stolen cloud box.
    'hosting_org_regex': r'(hosting|hostinger|cloud|server|datacent|data center|vps|vpn|proxy|colo|dedicated|'
                         r'digitalocean|ovh|hetzner|linode|akamai|vultr|choopa|m247|leaseweb|contabo|scaleway|'
                         r'amazon|google|microsoft|oracle|alibaba|tencent|godaddy|namecheap|ionos|datacamp|cdn77|'
                         r'worldstream|clouvider|private layer|global layer|ip volume|hostkey|hostwinds|nocix|'
                         r'kamatera|upcloud|fly\.io|packet|equinix|ipxo|ipax|hostpapa|racknerd|colocrossing)',
    # Impossible-travel thresholds between two successful logins of one account.
    'travel_min_km': 500,
    'travel_max_kmh': 900,
    # Successful-login groups -> kind login_success; these -> login_failure.
    'failure_groups_regex': r'(authentication_failed|authentication_failures|invalid_login|win_authentication_failed|login_denied|access_denied)',
    'success_groups_regex': r'(authentication_success)',
}

debug_enabled = False


def debug(msg):
    if debug_enabled:
        print(msg)
        with open(LOG_FILE, 'a') as f:
            f.write(f'{datetime.now().strftime("%a %b %d %H:%M:%S %Z %Y")} {msg}\n')


def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_FILE) as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    except Exception as e:
        debug(f'# Warning: could not read {CONFIG_FILE}: {e}')
    return cfg


def dig(obj, dotpath):
    for key in dotpath.split('.'):
        if not isinstance(obj, dict) or key not in obj:
            return None
        obj = obj[key]
    return obj


def first_ip(data, fields):
    """First usable IP among the candidate fields. Returns (field, ip) or (None, None)."""
    for field in fields:
        v = dig(data, field)
        if not v or not isinstance(v, str):
            continue
        v = v.strip()
        if v.startswith('::ffff:'):
            v = v[7:]
        try:
            ipaddress.ip_address(v)
            return field, v
        except ValueError:
            continue
    return None, None


def is_public(ip):
    a = ipaddress.ip_address(ip)
    return a.is_global and not a.is_multicast


def lookup(city_reader, asn_reader, ip):
    """MaxMind record -> flat ECS-style geo/as objects (same names Wazuh 5 uses)."""
    geo = {}
    asn = {}
    rec = city_reader.get(ip) if city_reader else None
    if rec:
        names = lambda k: (rec.get(k) or {}).get('names', {}).get('en')  # noqa: E731
        geo['country_iso_code'] = (rec.get('country') or {}).get('iso_code') or \
            (rec.get('registered_country') or {}).get('iso_code') or '--'
        geo['country_name'] = names('country') or names('registered_country') or 'unknown'
        geo['continent_code'] = (rec.get('continent') or {}).get('code') or '--'
        geo['continent_name'] = names('continent') or 'unknown'
        geo['city_name'] = names('city') or 'unknown'
        subs = rec.get('subdivisions') or [{}]
        geo['region_iso_code'] = subs[0].get('iso_code') or '--'
        geo['region_name'] = (subs[0].get('names') or {}).get('en') or 'unknown'
        geo['postal_code'] = (rec.get('postal') or {}).get('code') or '-'
        loc = rec.get('location') or {}
        geo['timezone'] = loc.get('time_zone') or 'unknown'
        if 'latitude' in loc and 'longitude' in loc:
            geo['location'] = {'lat': loc['latitude'], 'lon': loc['longitude']}
    else:
        geo = {'country_iso_code': '--', 'country_name': 'unknown', 'continent_code': '--',
               'continent_name': 'unknown', 'city_name': 'unknown', 'region_iso_code': '--',
               'region_name': 'unknown', 'postal_code': '-', 'timezone': 'unknown'}
    arec = asn_reader.get(ip) if asn_reader else None
    if arec:
        asn['number'] = arec.get('autonomous_system_number', 0)
        asn['organization'] = {'name': arec.get('autonomous_system_organization') or 'unknown'}
    else:
        asn = {'number': 0, 'organization': {'name': 'unknown'}}
    return geo, asn


def classify(rule, cfg):
    """(kind, channel) of the original alert from its groups / decoder hints."""
    groups = ','.join(rule.get('groups') or [])
    if re.search(cfg['success_groups_regex'], groups):
        kind = 'login_success'
    elif re.search(cfg['failure_groups_regex'], groups):
        kind = 'login_failure'
    else:
        kind = 'other'
    g = groups.lower()
    if 'windows' in g or 'win_' in g:
        channel = 'windows'
    elif 'sshd' in g or 'ssh' in g:
        channel = 'ssh'
    elif 'vpn' in g:
        channel = 'vpn'
    elif re.search(r'(office365|azure|aws|gcp|okta|github|google_workspace|cloud)', g):
        channel = 'cloud'
    elif re.search(r'(web|apache|nginx|iis|waf|modsecurity)', g):
        channel = 'web'
    elif re.search(r'(firewall|fortigate|ids|attack|recon|pfsense|sonicwall|cisco)', g):
        channel = 'network'
    else:
        channel = 'other'
    return kind, channel


def parse_ts(ts):
    """Wazuh alert timestamp -> epoch seconds (falls back to now)."""
    if ts:
        for fmt in ('%Y-%m-%dT%H:%M:%S.%f%z', '%Y-%m-%dT%H:%M:%S%z'):
            try:
                return datetime.strptime(ts, fmt).timestamp()
            except ValueError:
                pass
    return time.time()


def haversine_km(lat1, lon1, lat2, lon2):
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


class Baseline:
    """Per-account history in a small JSON file, held under an advisory lock."""

    def __init__(self, cfg):
        self.path = cfg['state_file']
        self.days = cfg['state_days']
        self.max_users = cfg['state_max_users']
        self.fh = None
        self.data = {'users': {}, 'org': {'countries': {}}}

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fh = open(self.path, 'a+')
        fcntl.flock(self.fh, fcntl.LOCK_EX)
        self.fh.seek(0)
        raw = self.fh.read()
        if raw.strip():
            try:
                self.data = json.loads(raw)
            except ValueError:
                debug('# Warning: baseline file corrupt, starting fresh')
        self.data.setdefault('users', {})
        self.data.setdefault('org', {}).setdefault('countries', {})
        self.data['org'].setdefault('created', time.time())
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.fh, fcntl.LOCK_UN)
        self.fh.close()

    def save(self, now):
        cutoff = now - self.days * 86400
        users = self.data['users']
        for u in list(users):
            users[u]['countries'] = {k: v for k, v in users[u].get('countries', {}).items() if v >= cutoff}
            users[u]['asns'] = {k: v for k, v in users[u].get('asns', {}).items() if v >= cutoff}
            if not users[u]['countries'] and not users[u]['asns']:
                del users[u]
        if len(users) > self.max_users:
            for u in sorted(users, key=lambda u: users[u].get('last', {}).get('ts', 0))[:len(users) - self.max_users]:
                del users[u]
        tmp = self.path + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)

    def assess(self, user, cc, asn, lat, lon, ip, now, cfg):
        """Flags for a successful login and, as a side effect, learn it."""
        flags = []
        travel = None
        u = self.data['users'].setdefault(user.lower(), {'countries': {}, 'asns': {}})
        seen_cc = u['countries']
        if cc != '--':
            if seen_cc and cc not in seen_cc:
                flags.append('new_country_user')
            org = self.data['org']
            learned = now - org['created'] >= cfg['org_learning_days'] * 86400
            if learned and org['countries'] and cc not in org['countries']:
                flags.append('new_country_org')
        if asn and u['asns'] and str(asn) not in u['asns']:
            flags.append('new_asn_user')
        last = u.get('last')
        if last and lat is not None and last.get('lat') is not None and last.get('ip') != ip:
            km = haversine_km(last['lat'], last['lon'], lat, lon)
            hours = max((now - last['ts']) / 3600.0, 1 / 3600.0)
            speed = km / hours
            travel = {'km': round(km), 'hours': round(hours, 2), 'speed_kmh': round(speed),
                      'from_country': last.get('cc', '--'), 'from_ip': last.get('ip', '')}
            if km >= cfg['travel_min_km'] and speed >= cfg['travel_max_kmh']:
                flags.append('impossible_travel')
        # learn
        if cc != '--':
            seen_cc[cc] = now
            self.data['org']['countries'].setdefault(cc, now)
        if asn:
            u['asns'][str(asn)] = now
        if lat is not None:
            u['last'] = {'ts': now, 'lat': lat, 'lon': lon, 'cc': cc, 'ip': ip}
        return flags, travel


def send_msg(msg, agent=None):
    # Same location convention as the stock integrations, so the enriched alert
    # is attributed to the originating agent.
    if not agent or agent.get('id') == '000':
        string = '1:geoip:{0}'.format(json.dumps(msg))
    else:
        location = '[{0}] ({1}) {2}'.format(agent['id'], agent['name'], agent.get('ip', 'any'))
        location = location.replace('|', '||').replace(':', '|:')
        string = '1:{0}->geoip:{1}'.format(location, json.dumps(msg))
    debug(f'# Injecting: {string}')
    # analysisd's socket is briefly gone during a manager restart; a few
    # retries keep the alerts from that window instead of dropping them.
    for attempt in range(5):
        try:
            sock = socket(AF_UNIX, SOCK_DGRAM)
            sock.connect(SOCKET_ADDR)
            sock.send(string.encode())
            sock.close()
            return
        except OSError as e:
            if attempt == 4:
                raise
            debug(f'# queue socket unavailable ({e}); retrying')
            time.sleep(2)


def main(args):
    global debug_enabled
    if len(args) < 4:
        with open(LOG_FILE, 'a') as f:
            f.write(f'{datetime.now()} # Error: custom-geoip: wrong arguments: {args}\n')
        sys.exit(2)
    debug_enabled = len(args) > 4 and args[4] == 'debug'
    cfg = load_config()

    with open(args[1]) as f:
        alert = json.loads(f.read())
    data = alert.get('data') or {}

    # Loop guard: never enrich our own injected events.
    if data.get('integration') == 'geoip':
        debug('# Skipping geoip event')
        return

    src_field, srcip = first_ip(data, cfg['src_fields'])
    dst_field, dstip = first_ip(data, cfg['dst_fields'])
    if not srcip and not dstip:
        debug('# No IP field in alert; nothing to do')
        return
    if not cfg['keep_private']:
        if srcip and not is_public(srcip):
            debug(f'# {srcip} is not a public address; skipping source')
            srcip = None
        if dstip and not is_public(dstip):
            dstip = None
        if not srcip and not dstip:
            return

    if maxminddb is None:
        raise SystemExit('# Error: python module maxminddb is not installed in the Wazuh framework python')
    city = maxminddb.open_database(cfg['city_db']) if os.path.exists(cfg['city_db']) else None
    asn = maxminddb.open_database(cfg['asn_db']) if os.path.exists(cfg['asn_db']) else None
    if city is None:
        raise SystemExit(f'# Error: GeoIP city database not found at {cfg["city_db"]}')

    rule = alert.get('rule') or {}
    kind, channel = classify(rule, cfg)
    now = parse_ts(alert.get('timestamp'))
    out = {
        'integration': 'geoip',
        'source': {
            'kind': kind,
            'channel': channel,
            'alert_id': alert.get('id'),
            'timestamp': alert.get('timestamp'),
            'location': alert.get('location'),
            'rule': {
                'id': rule.get('id'),
                'level': rule.get('level'),
                'description': rule.get('description'),
                'groups': ','.join(rule.get('groups') or []),
            },
        },
    }
    # Carry the account through. Wazuh convention: the account being logged
    # into is dstuser (that is what <same_user/> compares), srcuser is the
    # originating account when there is one.
    account = data.get('dstuser') or dig(data, 'win.eventdata.targetUserName') or data.get('user') \
        or dig(data, 'aws.userIdentity.userName') or dig(data, 'office365.UserId') \
        or dig(data, 'okta.actor.alternateId') or data.get('srcuser')
    if account:
        out['dstuser'] = account
    if data.get('srcuser'):
        out['srcuser'] = data['srcuser']

    flags = []
    if account and re.search(cfg['privileged_users_regex'], account, re.IGNORECASE):
        flags.append('privileged')

    if srcip:
        geo, as_ = lookup(city, asn, srcip)
        out['srcip'] = srcip
        out['srcip_field'] = src_field
        out['geo'] = geo
        out['as'] = as_
        if re.search(cfg['hosting_org_regex'], as_['organization']['name'], re.IGNORECASE):
            flags.append('hosting')
        if kind == 'login_success' and account:
            loc = geo.get('location') or {}
            try:
                with Baseline(cfg) as bl:
                    bflags, travel = bl.assess(account, geo['country_iso_code'], as_['number'] or None,
                                               loc.get('lat'), loc.get('lon'), srcip, now, cfg)
                    bl.save(now)
                flags.extend(bflags)
                if travel:
                    out['geo']['travel'] = travel
            except OSError as e:
                debug(f'# Warning: baseline unavailable ({e}); skipping account history flags')
        out['geo']['flags'] = ' '.join(flags) if flags else 'none'
    if dstip:
        geo, as_ = lookup(city, asn, dstip)
        out['dstip'] = dstip
        out['dst_geo'] = geo
        out['dst_as'] = as_

    send_msg(out, alert.get('agent'))


if __name__ == '__main__':
    try:
        main(sys.argv)
    except Exception as e:
        debug(f'# Error: {e}')
        with open(LOG_FILE, 'a') as f:
            f.write(f'{datetime.now()} # Error: custom-geoip: {e}\n')
        raise
