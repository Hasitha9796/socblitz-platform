# Digital Forensics for SocBlitz Forensics

[Digital Forensics](https://docs.velociraptor.app/) is the DFIR engine behind the
**Forensics** app in the SocBlitz dashboard (`plugins/forensics`). It has
two halves:

| Half | Where | Set up by |
|---|---|---|
| **Server** — enrols endpoints, stores what they collect, exposes the API the dashboard uses | the SocBlitz server (next to the Wazuh manager) | `install-forensics-server.sh` |
| **Client** — a small agent on every endpoint that runs collections on request | every endpoint, shipped inside the rebuilt Wazuh agent | `build-agent-bundle.sh` → your agent rebuild |

The dashboard never talks to endpoints directly: it sends VQL to the server
over Digital Forensics's gRPC API (mutual TLS, an `administrator` API identity
created just for the dashboard), and the server tasks the clients.

## 1. Server

```bash
sudo ./install-forensics-server.sh
# optional overrides:
#   VELOCIRAPTOR_PUBLIC_HOST=siem.example.com   # what endpoints connect to (default: this host's IP)
#   VELOCIRAPTOR_API_BIND=0.0.0.0               # distributed install: dashboard on another host
```

It is idempotent. First run:

- downloads the release pinned in `velociraptor-version.env`
- generates `/etc/velociraptor/server.config.yaml` — **this holds the CA that
  every endpoint trusts; back it up and never regenerate it**, or the whole
  fleet has to be re-enrolled
- packages and installs the server as `velociraptor_server.service` (user
  `velociraptor`, datastore `/var/lib/velociraptor`, logs `/var/log/velociraptor`)
- creates GUI user `admin` (password in `/etc/velociraptor/admin-password`)
- writes the dashboard's API identity to
  `/etc/socblitz/forensics/api.config.yaml` (readable by
  `wazuh-dashboard`). That path is the plugin's default, so nothing has to be
  added to `opensearch_dashboards.yml`
- opens `8000/tcp` in ufw if ufw is active, restarts `wazuh-dashboard`

Ports: `8000` endpoints (public), `8889` native GUI and `8001` API (both
loopback only). The native GUI is optional — everything day-to-day is in the
dashboard — reach it with `ssh -L 8889:127.0.0.1:8889 <server>` →
https://127.0.0.1:8889/.

Later runs only upgrade the binary (if `velociraptor-version.env` moved) and
re-derive `client.config.yaml`.

### Distributed install (dashboard on a different host)

1. Run the installer with `VELOCIRAPTOR_API_BIND=0.0.0.0` and firewall
   `8001/tcp` to the dashboard host only.
2. Copy `/etc/socblitz/forensics/api.config.yaml` to the same path on
   the dashboard host, set `api_connection_string: <velociraptor-host>:8001`
   inside it, `chown root:wazuh-dashboard` + `chmod 640`, restart
   `wazuh-dashboard`.

## 2. Endpoint bundle

```bash
sudo ./build-agent-bundle.sh      # -> ./agent-bundle/
```

Downloads the official client binaries for the pinned version and embeds
this server's `client.config.yaml` into each (`velociraptor config repack`),
so an endpoint needs nothing but the binary:

| File | Use |
|---|---|
| `velociraptor-client-windows-amd64.exe` / `-386.exe` | `velociraptor-client-windows-amd64.exe service install` (service **SocBlitzForensics**, binary copied to `%ProgramFiles%\SocBlitz Agent\socblitz-forensics.exe`) |
| `velociraptor_client_<ver>_amd64.deb` / `_arm64.deb` | `dpkg -i` → `velociraptor_client.service` |
| `velociraptor_client_<ver>_x86_64.rpm` / `_aarch64.rpm` | `rpm -Uvh` → `velociraptor_client.service` |
| `velociraptor-client-darwin-amd64` / `-arm64` | `sudo ./velociraptor-client-darwin-arm64 service install` (launchd `com.socblitz.socblitz-forensics`, binary at `/Library/Ossec/socblitz/socblitz-forensics`) |
| `install-windows.ps1`, `install-linux.sh`, `install-macos.sh` | one-shot wrappers doing exactly the above — call these from the agent installer |
| `client.config.yaml` | the embedded config: the server's, merged with `socblitz-client-overrides.yaml` (SocBlitz service names, install paths, writeback/buffer files) |

Rebuild the bundle whenever `server_urls` changes or the pinned version
moves. Existing endpoints keep working across a version bump (the server is
backward compatible with older clients); redeploy at your pace.

## 3. Rebuilding the Wazuh agent with the forensics client

**This is done: `../agent/build-socblitz-agents.sh` produces the SocBlitz Agent
packages with this bundle inside** (see `../agent/README.md`). The notes
below explain the packaging approach it implements, for reference.

The Wazuh agent and the Digital Forensics client are independent services that
happen to be installed together; nothing in either needs to know about the
other. So the rebuild is packaging, not code:

**Windows (MSI)** — in the `wazuh` repo, `src/win32/wazuh-installer.wxs`:
add a `<Component>` that installs `velociraptor-client-windows-amd64.exe`
(and the 386 build under a `NOT VersionNT64` condition) and a
`<CustomAction>` running `"[INSTALLDIR]velociraptor.exe" service install`
after `InstallFiles`, plus `service remove` on uninstall. Bump the product
version so upgrades replace both. Alternatively keep the stock MSI and wrap
it: `msiexec /i wazuh-agent.msi /q ... ; .\install-windows.ps1`.

**Linux (deb/rpm)** — either add the `velociraptor_client` package as a
`Depends:`/`Requires:` of your rebuilt `wazuh-agent` package and publish both
in the same repo, or copy the binary + `client.config.yaml` into the agent
package and ship the `velociraptor_client.service` unit yourself
(`ExecStart=/usr/local/bin/velociraptor_client --config /etc/velociraptor/client.config.yaml client -v`).
The stock Wazuh packaging lives in `wazuh-packages` (`debs/SPECS`,
`rpms/SPECS`); a `postinst`/`%post` that runs `install-linux.sh` is the
smallest change.

**macOS (pkg)** — add the darwin binaries to the payload and run
`install-macos.sh` from the `postinstall` script.

**Enrolment** — the client authenticates to the server with the CA baked
into its config and enrols on first contact; there is no per-host key to
manage. Within about a minute of the service starting, the host appears
under **Forensics → Endpoints** next to its Wazuh agent (matched by
hostname, then FQDN, then IP).

**Wazuh-side niceties (optional)** — collect the client's own log with a
`<localfile>` in `ossec.conf` (`%ProgramFiles%\Digital Forensics\Digital Forensics.log`
on Windows, journald unit `velociraptor_client` on Linux), and add the
service to your SCA/rootcheck baselines so a stopped forensics client raises
an alert.

## Upgrading

1. Change `VELOCIRAPTOR_VERSION` in `velociraptor-version.env`.
2. `sudo ./install-forensics-server.sh` (keeps config, certs, users, data).
3. `sudo ./build-agent-bundle.sh` and roll the new bundle into the next agent
   release.

The dashboard plugin only uses stable server-side VQL plugins (`clients`,
`flows`, `hunts`, `artifact_definitions`, `source`, `collect_client`,
`hunt`, `label`) and speaks a minimal, field-number-exact subset of the API
proto, so minor Digital Forensics releases don't need a plugin rebuild.
