# Distributed install — Ubuntu/Debian (indexer / server / dashboard on separate hosts)

Non-Docker, official packages, per the step-by-step / assisted method in the
Wazuh docs. The indexer gets **zero** customization. The server node(s) get
the detection tuning + GeoIP enrichment (everything under `/var/ossec/etc`,
which package upgrades preserve), and the dashboard host gets the branding
and the bundled SocBlitz apps.

Copy this whole `socblitz/` folder to `/root/` on the server and
dashboard hosts — the scripts find each other by relative path (the branding
step installs `../plugins/*.zip`, `install-geoip.sh` runs `../apply-tuning.sh`).

This example uses 3 hosts. Scale the indexer/server sections to more nodes
the same way if you're building a cluster.

| Host | Role | Example name in config.yml |
|---|---|---|
| 10.0.0.10 | Wazuh indexer | `node-1` |
| 10.0.0.11 | Wazuh server | `wazuh-1` |
| 10.0.0.12 | Wazuh dashboard | `dashboard` |

## 0. On any one machine: generate the config + certificates

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
curl -sO https://packages.wazuh.com/4.14/config.yml
```

Edit `config.yml` (see `config.yml.example` in this folder) with your real
hostnames/IPs for the indexer, server, and dashboard nodes, then:

```bash
bash wazuh-install.sh --generate-config-file
bash wazuh-install.sh --generate-certificates
```

This produces `wazuh-install-files.tar`. Copy it to **every** host below
before running that host's step.

## 1. Indexer host(s) — stock, no changes

```bash
scp wazuh-install-files.tar wazuh-install.sh root@10.0.0.10:/root/
ssh root@10.0.0.10
bash wazuh-install.sh --wazuh-indexer node-1
```

Repeat per indexer node if you're running a multi-node indexer cluster.
Once all indexer nodes are up:

```bash
# from the machine holding wazuh-install-files.tar
bash wazuh-install.sh --start-cluster
```

## 2. Server (manager) host(s) — stock install + alerts index

```bash
scp wazuh-install-files.tar wazuh-install.sh root@10.0.0.11:/root/
scp -r ../../socblitz root@10.0.0.11:/root/
ssh root@10.0.0.11
bash wazuh-install.sh --wazuh-server wazuh-1
INDEXER_URL=https://10.0.0.10:9200 \
  bash /root/socblitz/install/configure-alerts-index.sh   # custom alerts index name + shards/replicas
```

`INDEXER_URL` matters here: the script defaults to `https://127.0.0.1:9200`,
which is only right on the all-in-one install.

Repeat per server node for a server cluster — every server node's Filebeat
must ship to the same index name, so answer the prompts identically (or pass
`INDEX_PREFIX`/`INDEX_SHARDS`/`INDEX_REPLICAS` as env vars). The script only
needs to push the template to the indexer once; on the other nodes you can
skip the password prompt. Replicas > 0 only make sense with 2+ indexer nodes.

## 2b. Server host(s) — detection tuning + GeoIP enrichment

The rule packs (`tuning/*-tuning.xml`: Linux/SSH, Windows, FortiGate,
monitor, noise re-levels, Workflows 100400-100422, AI Analyst 100500-100511,
GeoIP 100600-100699, UEBA 100700-100719, patch 100800-100819) and CDB lists, plus the `custom-geoip` integration the GeoIP rules and the UEBA
geo signals depend on. A manager-only host has no wazuh-indexer package, so
the GeoLite2 databases aren't on it — copy them over from the indexer host:

```bash
# on the server host
scp root@10.0.0.10:/usr/share/wazuh-indexer/modules/ingest-geoip/GeoLite2-{City,ASN}.mmdb /root/
bash /root/socblitz/tuning/geoip/install-geoip.sh \
  --city /root/GeoLite2-City.mmdb --asn /root/GeoLite2-ASN.mmdb
```

(or pass `https://` URLs to your own, newer MaxMind downloads — the
indexer's copies are old.) `install-geoip.sh` pip-installs `maxminddb` into
the manager's framework python (needs internet, or install the wheel by
hand), registers the integration in `ossec.conf`, then runs
`tuning/apply-tuning.sh`, which validates the ruleset before restarting the
manager. If you don't want GeoIP at all, run only `tuning/apply-tuning.sh`.

Then register the active-response commands the Workflows app sends through
the manager API (block IP / disable account, timed). The blocks hang off a
never-matching rule, so nothing fires on its own; the script validates
`ossec.conf` and restarts the manager:

```bash
bash /root/socblitz/tuning/workflow/install-workflow-ar.sh
```

Optional, recommended: keep the high-volume per-attempt atoms (5710, 60122,
67023, ...) that feed correlation and GeoIP out of the indexer. It patches the
Filebeat alerts pipeline on this host and in the indexer, so it needs the
indexer admin certificate from `wazuh-install-files.tar`:

```bash
mkdir -p /root/admin-certs && tar -xf /root/wazuh-install-files.tar -C /root/admin-certs --strip-components=1 \
  wazuh-install-files/root-ca.pem wazuh-install-files/admin.pem wazuh-install-files/admin-key.pem
INDEXER_URL=https://10.0.0.10:9200 CERTS_DIR=/root/admin-certs \
  bash /root/socblitz/tuning/index-filter/apply-index-filter.sh
rm -rf /root/admin-certs   # the admin cert has full indexer rights; don't leave it here
```

Re-run it after a Filebeat wazuh-module reinstall (that replaces
`pipeline.json`). `--remove` takes the filter out.

**Server cluster:** run all of this on **every** server node, not just the master.
The cluster syncs `etc/rules`, `etc/decoders` and `etc/lists` from the
master, but not `ossec.conf`, `/var/ossec/integrations`, the GeoIP databases
the python module or the Workflows AR blocks (both live in `ossec.conf`),
nor the Filebeat pipeline — and each node's integratord enriches the alerts of the
agents connected to it. The per-account travel/new-country baseline
(`/var/ossec/etc/geoip/state/`) is kept per node, so an agent that fails over
to another node starts a fresh baseline there.

## 3. Dashboard host — stock install, alerts index pattern, branding + SocBlitz apps

```bash
scp wazuh-install-files.tar wazuh-install.sh root@10.0.0.12:/root/
scp -r ../../socblitz root@10.0.0.12:/root/
ssh root@10.0.0.12
bash wazuh-install.sh --wazuh-dashboard dashboard
INDEXER_URL=https://10.0.0.10:9200 \
  bash /root/socblitz/install/configure-alerts-index.sh   # same prefix as on the server node(s)
bash /root/socblitz/branding/apply-socblitz-branding.sh
bash /root/socblitz/branding/install-modern-theme-proxy.sh   # optional: modern theme
```

The branding step also installs every `plugins/*.zip` (case management,
Digital Forensics, SocBlitz Agents, UEBA, Vulnerability & Patch, SOC Overview,
Workflows, AI Analyst — see `plugins/README.md`) and makes the SOC Overview (`/app/socblitz-soc`) the page
users land on after login. It stages itself and the zips in
`/opt/socblitz/` for the apt hook, so after building a new plugin zip,
re-run it from the repo (not from `/opt`) to re-stage.

The modern-theme proxy's nginx config also sends `Cache-Control: no-cache`
for the SocBlitz plugin bundles, so browsers pick up a rebuilt plugin without a
hard refresh. Without the proxy (or behind a CDN that ignores origin headers)
users keep the old plugin JS until their cache expires — purge the CDN after
upgrading a plugin.

On the dashboard host `configure-alerts-index.sh` skips the Filebeat part
(there is no Filebeat here), points the Wazuh app at `<prefix>-alerts-*`,
creates that index pattern and makes it the default index. It needs the
indexer `admin` password for the last two — from `wazuh-passwords.txt`
inside `wazuh-install-files.tar`.

If you run multiple dashboard replicas behind a load balancer, repeat the
`--wazuh-dashboard` + `apply-socblitz-branding.sh` pair on every replica —
a user must never land on an unbranded node.

## 3a. Indexer host — let the dashboard read a custom alerts index (UEBA)

The UEBA engine reads alerts as the dashboard's internal user `kibanaserver`,
which the stock security config only lets read `wazuh-*`. On all-in-one
installs `install-plugins.sh` adds a role for it, but that needs the indexer
admin certificate, which only exists on the **indexer host** — on a split
install the dashboard host prints a warning and skips it. If you chose a
custom alerts prefix in `configure-alerts-index.sh`, run this once on an
indexer node (replace `socblitz` with your prefix):

```bash
C="--cert /etc/wazuh-indexer/certs/admin.pem --key /etc/wazuh-indexer/certs/admin-key.pem"
curl -sk $C -H 'Content-Type: application/json' -X PUT \
  https://127.0.0.1:9200/_plugins/_security/api/roles/socblitz_dashboard_alerts_reader -d '{
  "cluster_permissions": ["cluster_composite_ops_ro"],
  "index_permissions": [{"index_patterns": ["socblitz-alerts-*", "wazuh-alerts-*"],
                         "allowed_actions": ["read", "indices:admin/mappings/get"]}]}'
curl -sk $C -H 'Content-Type: application/json' -X PUT \
  https://127.0.0.1:9200/_plugins/_security/api/rolesmapping/socblitz_dashboard_alerts_reader \
  -d '{"users": ["kibanaserver"]}'
```

With the default `wazuh-alerts-*` index this step isn't needed.

## 3b. Forensics (optional): Digital Forensics server + dashboard link

On the **server (manager) host** — endpoints already reach it, so `:8000` is
the only new port:

```bash
VELOCIRAPTOR_API_BIND=0.0.0.0 bash /root/socblitz/forensics-server/install-forensics-server.sh
# firewall 8001/tcp to the dashboard host only
```

Then copy `/etc/socblitz/forensics/api.config.yaml` to the same path
on the **dashboard host**, set `api_connection_string: <manager-host>:8001`
in it, `chown root:wazuh-dashboard` + `chmod 640`, and restart
`wazuh-dashboard`. Build the endpoint bundle on the manager host with
`forensics-server/build-agent-bundle.sh` (details in `forensics-server/README.md`).

The Vulnerability & Patch app uses the same Digital Forensics API connection for
endpoint update scans and patch jobs (it registers its `SocBlitz.Patch.Exec`
artifact on start), so it needs this step too.

## 3b2. Workflows + AI Analyst (dashboard host)

Both run inside the dashboard and reach the manager through the Wazuh app's
API connection (`wazuh.yml`), so there's nothing extra to install. They load
Case Management in-process for cases and email.

- **Workflows** needs the AR blocks from step 2b on every server node, and
  the Digital Forensics connection (3b) for evidence collection and isolation
  actions.
- **AI Analyst** ships **disabled**. Switch it on from the dashboard host
  (it needs outbound HTTPS to `api.anthropic.com`):

  ```bash
  WAZUH_DASHBOARD_PASSWORD='<indexer admin password>' \
    bash /root/socblitz/install/configure-ai-analyst.sh   # asks for the Anthropic key
  ```

  It tests the key first and saves nothing if that fails, then enables the
  analyst in **shadow** mode (decisions recorded, nothing closed or emailed;
  `ANALYST_MODE=active`, `ANALYST_MODEL=claude-sonnet-5-5` etc. to change).
  Or do the same in *AI Analyst → Settings*. Either way, map agents to
  clients in *Clients* and set SMTP in *Case Management → Settings* before
  going active, so client emails have somewhere to go. With several dashboard
  replicas run it on one, then restart `wazuh-dashboard` on the others: the
  settings live in the indexer but each replica reads them at start.

## 3c. SOC analyst users (optional)

`install/create-soc-user.sh <name>` (edit cases, use forensics, read-only
elsewhere) needs both the indexer admin certificate and the dashboard's
`wazuh.yml`, which no single host has on a split install, and it talks to the
indexer at `127.0.0.1`. Run it on an indexer node with the dashboard's
`/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml` copied over and
pointed to with `WAZUH_YML=/root/wazuh.yml` (needs `python3-yaml` there), and make sure that file's
`hosts:` URL to the manager API is reachable from the indexer node.

## 3d. SocBlitz Agent packages for the Deploy tab (optional)

The **SocBlitz Agents → Deploy new agent** tab lists and serves packages published
by `agent/publish-packages.sh`. Build them where the Digital Forensics server
config lives (the **server host**, after 3b), then publish on the
**dashboard host**, which runs the nginx that serves them:

```bash
# on the server host
bash /root/socblitz/forensics-server/build-agent-bundle.sh
bash /root/socblitz/agent/build-socblitz-agents.sh   # needs dpkg-dev fakeroot rpm msitools nsis cpio
scp -r /root/socblitz/agent/dist root@10.0.0.12:/root/socblitz/agent/

# on the dashboard host (after install-modern-theme-proxy.sh, so the nginx site exists)
SOCBLITZ_MANAGER_ADDRESS=10.0.0.11 \
  bash /root/socblitz/agent/publish-packages.sh --base-url https://<dashboard-name>/socblitz-agents
```

Set `SOCBLITZ_MANAGER_ADDRESS`: it defaults to the local host's IP, which on a
split install is the dashboard — the install commands the tab hands out would
point new agents at a host with no manager on it.

## 4. Lock the repo (recommended)

On every host, once its role is installed:

```bash
sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list
apt-get update
```

This stops an accidental `apt upgrade` from moving Wazuh versions on its own.
When you *do* want to upgrade, re-enable the repo, upgrade, and — on the
dashboard host(s) only — the apt hook installed by
`apply-socblitz-branding.sh` re-applies SocBlitz branding and the
staged SocBlitz plugins automatically as part of that upgrade. On the server
host(s), re-run `tuning/geoip/install-geoip.sh` after a `wazuh-manager`
upgrade — the package may replace the framework python and drop `maxminddb`.
