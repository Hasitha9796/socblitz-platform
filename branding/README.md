# SocBlitz dashboard branding

Run `apply-socblitz-branding.sh` once on any host running `wazuh-dashboard`
(the same script for single-node or a distributed dashboard node — it never
touches the indexer or server).

```bash
sudo ./apply-socblitz-branding.sh
```

It will ask for the dashboard's admin username/password once, to set the
in-app logo and PDF report branding. If you'd rather it never ask (e.g. so
the apt hook can fully re-apply branding unattended after upgrades), create:

```bash
sudo tee /opt/socblitz/branding/credentials.env >/dev/null <<'EOF'
WAZUH_DASHBOARD_USER=admin
WAZUH_DASHBOARD_PASSWORD=your-admin-password
EOF
sudo chmod 600 /opt/socblitz/branding/credentials.env
```

## What happens on the first run

1. This folder is copied to `/opt/socblitz/branding` — a stable location
   outside the `wazuh-dashboard` package tree, so it survives `apt remove`,
   `apt upgrade`, and reinstalls.
2. Your SocBlitz SVGs/favicon are copied into the dashboard's own served
   asset folder.
3. `opensearch_dashboards.yml` gets a managed block: the
   `opensearchDashboards.branding` settings (app title, header mark, loading
   logo) **and `uiSettings.overrides.theme:darkMode: true`**, which forces
   OpenSearch Dashboards' native dark theme for every user, login page
   included. The modern theme CSS is a brand layer on top of that dark theme
   — it is not designed to work over light mode.
4. The Wazuh app's own "Custom branding" advanced settings (app logo, sidebar
   logo, health check logo, PDF report logo/header/footer) are set via the
   dashboard API — these are stored **in the indexer**, not in any dashboard
   file.
5. A best-effort attempt is made to replace the login screen background.
6. The stock favicon package (`/ui/favicons/*` — the browser tab icon, PWA
   manifest and Windows tiles, which ignore `branding.faviconUrl`), the
   built-in `ui/logos/wazuh_*.svg` fallbacks and the Wazuh plugin's theme
   logos are overwritten in place, each with a one-time `.socblitz.bak`.
7. The left nav is trimmed: the stock OpenSearch apps SocBlitz doesn't
   ship — **Reporting, Alerting, Anomaly Detection, Maps, Notifications** —
   are uninstalled with `opensearch-dashboards-plugin remove`, and the nav
   categories are renamed: **Explore** → **Analytics** (it still holds
   Discover, Dashboards and Visualize), **Agents management** →
   **SocBlitz agents**, **Server management** → **SocBlitz Server**,
   **Indexer management** → **SocBlitz Indexer**,
   **Dashboard management** → **SocBlitz dashboard**. The labels are compiled
   into the browser bundles, not read from config — OSD core's category list
   is inlined into every plugin bundle that imports it, and the Wazuh plugin
   carries its own copies — so every bundle is patched in place with a
   one-time `.socblitz.bak` and a syntax check that rolls back on
   failure. To change a name, edit `NAV_RENAMES` in the script (delete a
   line to keep the stock name); to keep an app, delete it from
   `UNSHIPPED_PLUGINS` (a re-run won't reinstall it — reinstall the
   `wazuh-dashboard` package for that).
   The Wazuh **Threat intelligence** (Threat Hunting, Vulnerability
   Detection, MITRE ATT&CK), **Cloud security** (Docker, AWS, Google
   Cloud, GitHub, Office 365, Microsoft Graph API) and **Security
   operations** (IT Hygiene, PCI DSS, GDPR, HIPAA, NIST 800-53, TSC)
   categories are hidden from the side nav too, as are the stock **Agents
   management** (replaced by SocBlitz Agents) and **Home → Overview** (replaced
   by SOC → SOC Overview, the landing page after login). Those aren't
   plugins — the one `wazuh` plugin registers them from a static list — so
   the script patches its single `core.application.register()` call to mark
   every app in a listed category `navLinkStatus: hidden`, and OSD drops the
   empty category. The apps stay reachable by URL (`/app/wz-home` included,
   so Wazuh's own breadcrumbs and links still work). Edit `HIDDEN_NAV_CATEGORIES` to change the list; empty it and
   re-run to put the category back.
8. The apt hook (`99-socblitz-dashboard-branding`) is installed so future
   `wazuh-dashboard` upgrades reapply steps 2, 3, 5, 6 and 7 automatically.

All brand assets — the transparent header/menu marks (`mark-light.svg`,
`mark-dark.svg`), the "SocBlitz" wordmarks and loading logos, the PDF report
logo and the whole `favicons/` set (a deep-navy rounded tile with a blue ring,
so the browser tab icon matches the UI) — are generated from one vector
definition of the SocBlitz mark (shield, lightning bolt, speed lines) by
`assets/build-icons.py` (needs only Pillow). The outputs are committed, so the
deploy script itself needs no image tools. To change the artwork:

```bash
$EDITOR assets/build-icons.py              # SHIELD / BOLT / SPEED geometry, colours
python3 assets/build-icons.py
sudo ./apply-socblitz-branding.sh
```

## The modern theme (separate step)

Logo/text branding above uses Wazuh's own supported customization hooks.
The visual redesign — rounded panels, dark/blue palette, modern buttons and
tables — is a different kind of change: OpenSearch Dashboards has no
supported "custom CSS" setting, so it's applied via an nginx reverse proxy
that injects `assets/socblitz-theme.css` into every page as it passes
through, rather than by editing any Wazuh file.

```bash
sudo ./install-modern-theme-proxy.sh
```

This is the most upgrade-proof piece of the whole project: nginx sits in
front of the dashboard and never touches its files, so a `wazuh-dashboard`
version bump can't undo it. See `nginx/socblitz-dashboard.conf` for the
full config and comments. To tweak the look, just edit
`assets/socblitz-theme.css` — changes apply on next page load, no
restart needed.

## The product rename (part of the proxy)

The app *is* the Wazuh plugin, so the word "Wazuh" is compiled into its JS
bundles (menu labels, module titles, help text, RBAC descriptions) and comes
back in API JSON (rule descriptions, `"Wazuh v4.x"` agent versions). The same
nginx config rewrites every standalone, visible "Wazuh" to "SocBlitz" in
HTML, JS and JSON responses on the way through. It uses boundary-safe
literal patterns so code identifiers (`WazuhConfig`), IDs (`"wazuh"`,
`wazuh-alerts-*`, `Wazuh-App-Overview-…` visualisation ids) and doc URLs
(`documentation.wazuh.com`) are never touched, and the Windows agent service
command (`NET START Wazuh`) is explicitly preserved because that really is
the service name.

Verified on 4.14.7: every served bundle still passes `node --check`. After a
**major** Wazuh upgrade, re-run the lowercase-collision check in the config
comments before trusting it, and if a screen misbehaves, remove
`application/json` from `sub_filter_types` first.

What this does **not** rename, by design:
- lowercase `wazuh` anywhere (index patterns, API paths, package names in
  agent install commands such as `wazuh-agent`, `systemctl start wazuh-agent`);
- documentation links, which still point at Wazuh's docs.

## Why this survives Wazuh version upgrades

| Step | Where it lives | Touched by `apt upgrade wazuh-dashboard`? | Recovery |
|---|---|---|---|
| 2. `opensearch_dashboards.yml` | dpkg **conffile** | No — dpkg preserves local edits by default | n/a, but hook re-verifies anyway |
| 3. app title/logo/loading via YAML | same conffile | No | n/a |
| 4. `customization.*` advanced settings | **OpenSearch index**, not a file | No — package upgrades never touch indexer data | n/a |
| 1. static asset copies | inside the package's `public/assets/` tree | **Yes** — upgrade reinstalls package files | apt hook reapplies automatically |
| 5. login background | inside the package tree, unofficial hook | **Yes** | apt hook reapplies automatically, or skips with a warning if the file moved |
| 6. favicons + built-in logo fallbacks | inside the package tree, unofficial | **Yes** | apt hook reapplies automatically; each file is skipped with a warning if it no longer exists |
| 7. nav trim + category renames + hidden "Threat intelligence" / "Cloud security" / "Security operations" / "Agents management" / "Home" | plugin dirs + prebuilt bundles inside the package tree | **Yes** — upgrade reinstalls the stock plugins and bundles | apt hook re-removes the plugins and re-patches the labels and the hidden category; a bundle that fails its syntax check is restored and a warning is logged |

The one genuinely fragile piece is the **login background**, because Wazuh
doesn't expose it through the documented customization API — we're editing
a file that Wazuh's own developers could rename or relocate in any future
release. The script handles that safely: it only overwrites when it finds
exactly one unambiguous match, always keeps a `.socblitz.bak` backup, and
logs a clear warning (`/var/log/socblitz-branding.log`) instead of
guessing if it can't find (or finds too many) candidates after a Wazuh
version bump. Check that log after any Wazuh dashboard upgrade.

## Verifying it worked

```bash
tail -50 /var/log/socblitz-branding.log
```

Then open the dashboard in a private/incognito window (to avoid cached
assets) and confirm:
- Browser tab shows "SocBlitz" and the new favicon.
- Top nav shows the SocBlitz mark + wordmark.
- Loading/splash screen and health-check screen show SocBlitz art.
- Settings > light/dark mode both look right (the dark variants are separate
  files — if one looks wrong, check `mark-dark.svg` / `loading-dark.svg` in
  `assets/`).
- Generate a PDF report and check the header/footer text.

If a logo doesn't appear, open browser devtools → Network tab, reload, and
look for a 404 against `/plugins/wazuh/assets/custom/images/...` — that means
this dashboard has `server.basePath` set, and the URLs in
`opensearch_dashboards.yml` need that basePath prefixed. Edit the managed
block between the `>>> SocBlitz branding` markers and restart
`wazuh-dashboard`.
