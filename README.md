# HA Guardian — Security Center

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)
![Release](https://img.shields.io/github/v/release/dfalzone815/HA-Guardian?include_prereleases)
![Home Assistant](https://img.shields.io/badge/Home%20Assistant-2026.12.2-blue)
![Downloads](https://img.shields.io/github/downloads/dfalzone815/HA-Guardian/total)
![Status](https://img.shields.io/badge/Status-Public%20Preview-orange)

![HA Guardian Security Center](docs/HA_Guardian_Info_Sheet.png)

## Quick Links

- [Download HA Guardian](https://github.com/dfalzone815/HA-Guardian/releases)
- [Installation and User Guide](docs/HA_Guardian_Installation_and_Use.pdf)
- [Report an Issue](https://github.com/dfalzone815/HA-Guardian/issues)
- [Security Policy](SECURITY.md)


![HA Guardian icon](www/ha_guardian/icon.svg)

**Version: 1.0.0-rc.6 · Public preview / release candidate**

HA Guardian adds IP-based threat intelligence and pre-authentication blocking to Home Assistant's existing authentication and IP-ban protection. It runs locally as a custom integration. No separate proxy, VPN, cloud subscription, HACS installation or Python virtual environment is required.

**Release status:** derived from RC.5 FIX1, reported operational on Home Assistant OS with Core 2026.12.2 (December 11, 2026). That installation also ran the separate DTP-B development module. This public RC6 build removes experimental user-facing actions and includes a newly written dashboard. RC6 has passed offline checks, not a live clean-install or browser qualification. Treat it as a prerelease until the checklist in [RELEASE_TESTS.md](RELEASE_TESTS.md) is completed. It is not an official Home Assistant integration or a replacement for prompt security updates, MFA or network-layer security.

## Features

- Native failed-login detection, bounded event history and runtime exact-IP bans.
- Proactive HTTP request filtering by country, configured public IP/CIDR rules and enabled threat feeds; no failed login required when PreAuth is active.
- Manual allowlist and ban list with expiration and descriptions; Guardian allow rules override Guardian policy, not Home Assistant's independent native bans.
- Spamhaus DROP IPv4/IPv6, FireHOL Level 1, optional Blocklist.de, Emerging Threats, Feodo Tracker and DShield. Optional AbuseIPDB reputation checks.
- Per-provider policies, automatic temporary/permanent ban handling, saved bans and startup activation.
- Administrator dashboard: security status, policy controls, feed health and search, recent activity, ban inventory, geographic database status and audit history. Includes a local shield icon and a shortcut to native HTTP settings.
- No Device Trust Provisioning, client certificates, synthetic-test actions or selectable simulation mode. Inactive mode is a recovery/installation state, not a test mode.

## Compatibility and prerequisites

| Requirement | Details |
|---|---|
| Core | Recommended minimum for this public preview: **2026.12.2**. Stay on a patched supported release. The inherited adapter admits stable 2026.12.x and legacy 2026.11.3; other monthly releases are refused pending qualification. Later patch releases are eligible, not guaranteed. Do not downgrade to an insecure version to use Guardian. |
| Installation | Home Assistant OS is the reported working baseline. Container installations may work with the same Core interfaces and a writable config mount; not yet verified. No Supervisor dependency in the integration itself. |
| Access | Administrator account, local recovery access and ability to copy files into the HA config directory. File editor, Samba or SSH add-on is optional; use whichever access method is already available. |
| Native security | In Settings → System → Network → HTTP server → IP banning, enable IP banning, turn off Unlimited login attempts, choose a positive login limit. Save and let HA restart. See [HTTP docs](https://www.home-assistant.io/integrations/http/). |
| Event delivery | Configure `system_log: fire_event: true` as shown below for IDS history. The reactive native log adapter is independent of that event stream. |
| Internet | Outbound HTTPS/DNS to enabled threat providers. No inbound port forwarding needed for Guardian. Existing remote access remains independently configured. |
| Geo-IP | Download DB-IP Country Lite CSV gzip separately if using geographic blocking. |
| AbuseIPDB | Optional account/API key. All other listed feeds require no API key in this integration. |
| Dashboard | Standard Lovelace custom-card JavaScript resource; no third-party card libraries. |

Guardian relies on **private** native HTTP ban interfaces and checks both release eligibility and manager/middleware compatibility. On unsupported/incompatible Core, do not bypass the gate. Native HA security stays independent; Guardian may fall back to IDS-only and require manual reactivation. Nabu Casa/Home Assistant Link may independently suspend vulnerable Core versions. Keep Core updated and perform post-update checks.

## Installation (fresh installation)

1. Back up Home Assistant, and keep a local administrative session available. Download and extract the release ZIP. Do not install over a development/DTP build without a separate migration and rollback plan.
2. Copy the entire `custom_components/ha_guardian` directory into your Home Assistant configuration directory, preserving the path. Copy `www/ha_guardian` into the config directory as well. On HAOS the result should be `/config/custom_components/ha_guardian/manifest.json` and `/config/www/ha_guardian/guardian-card.js`. For Container use your mounted configuration directory. Do not put the backend or secrets in `www`.
3. In `configuration.yaml`, enable the system-log event stream. Merge with an existing `system_log:` section; do not duplicate it:

   ```yaml
   system_log:
     fire_event: true
   ```

4. Enable native IP banning as described above. Choose a positive threshold suitable for your household; 5 is the author's tested value, not a universal recommendation. Be aware shared carrier NAT/proxy IPs can affect multiple users. Configure trusted proxies only if actually needed for your reverse proxy and only for its real addresses. Never trust arbitrary forwarded headers.
5. Restart Home Assistant (Settings → System → Restart, or `ha core check && ha core restart` on HAOS with CLI). Go to Settings → Devices & services → Add integration → **HA Guardian**. Confirm the setup. In integration options you may enable feeds and enter an optional AbuseIPDB key.
6. Add the dashboard using the following section, then configure protection. Fresh installs start with enforcement disabled. Native IP banning continues to operate.

### Dashboard installation

In your HA user profile, enable Advanced Mode if needed. Open Settings → Dashboards → menu → Resources. Add a **JavaScript module** resource:

```
/local/ha_guardian/guardian-card.js?v=1.0.0-rc.6
```

Create a new dashboard named HA Guardian with icon `mdi:shield-check`, preferably mark it administrator-only. Add a manual card using the following YAML (or use the supplied `dashboard.yaml` as the raw configuration of a new dashboard):

```yaml
type: custom:ha-guardian-card
```

If the resource is not loaded, refresh the browser and check that `/local/ha_guardian/guardian-card.js` is accessible. The card uses the signed-in administrator's existing HA WebSocket connection. It does not contain an API key or external scripts. A non-admin cannot call the backend admin services. The static JavaScript and icon contain no private data and may be accessible without authentication. The dashboard refreshes on request and after successful actions; no background polling. The integration tile in the HA brand catalog uses HA's generic icon until a separate brands contribution is accepted.

## Geographic database (optional, required for geographic blocking)

1. Download the current **IP to Country Lite CSV** gzip archive from [DB-IP](https://db-ip.com/db/download/ip-to-country-lite). It must include both IPv4 and IPv6, in the original sorted, headerless start-IP,end-IP,country-code format. Do not use the MMDB edition or extract the gzip.
2. Copy/rename it to `/config/ha_guardian_country.csv.gz` (the root of your config directory). Do not place it in `www`.
3. Click **Reload geographic database** in the dashboard or call `ha_guardian.geo_reload`. Confirm `geo_status: Ready` and a nonzero range count. A failed reload retains the previous in-memory database, if available.
4. Update the dataset periodically (monthly recommended). No automatic database download is provided. IP Geolocation by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). No database is redistributed in this package.

## Enable protection safely

Do this locally, with a backup. Verify your local browser works before enabling remote filtering. The UI deliberately does not auto-arm on installation.

1. Open the dashboard and verify Native security is Ready. If not, check IP banning is enabled with a positive threshold and the Core release is eligible. Enable optional feeds using the buttons and click Synchronize feeds; verify their statuses. A five-minute per-feed cooldown applies even to manual refresh.
2. Under Protection policies enable Pre-authentication filtering, Restore bans and Proactive manual blocking. Set per-provider modes; start with `listed` for the desired feeds and `monitor` for the others. Start with geographic mode `off` until the database is loaded and you understand your access patterns. For country allow mode enter the actual permitted country codes (e.g. US); deny mode blocks the listed countries. Unknown locations are allowed by default. Country classifications are imperfect and a VPN or mobile carrier may cause unexpected results.
3. Save policies. Enable Guardian enforcement. Confirm Active, Native security Ready, and PreAuth Active. Test access from another trusted device and normal remote connection. Confirm feed and audit data appear.
4. When satisfied, click **Enable automatic startup**. This is intentionally separate from enabling enforcement. Verify persistence after restart.

Equivalent first-time Developer Tools → Actions example (one action at a time):

```yaml
action: ha_guardian.production_config
data:
  restore_bans: true
  preauth_enabled: true
  proactive_manual: true
  behavioral: true
  ban_policy: temporary
  provider_modes:
    spamhaus_v4: listed
    spamhaus_v6: listed
    firehol_level1: listed
    blocklist_de: listed
    emerging_threats: listed
    feodo: listed
    dshield: monitor
```

Optional providers must also be enabled via `ha_guardian.feed_option` before their data can enforce. The above does not enable country filtering. After loading the DB, optionally set `geo_mode: allow` and `countries: [US]` (replace with your own countries) using the same action.

```yaml
action: ha_guardian.automatic_mode
data:
  mode: active
```

```yaml
action: ha_guardian.production_config
data:
  startup_active: true
```

For changes that enable PreAuth on an already-active system, disable Guardian enforcement first, configure, re-enable, then restore startup authorization. Native HA protection remains on.

## How protection works

- **Native HA:** the configured failed-login threshold belongs to Core. The dashboard displays it and links to network settings; Guardian does not write that setting. Native bans may persist in `ip_bans.yaml`. Native HA can block IPs independently of Guardian.
- **PreAuth:** applies public IP policies at the native ban middleware, before normal authentication. Non-global/private, reserved, link-local and multicast addresses are excluded by Guardian's eligibility policy. Globally routed IPv6 and remote/proxy paths may be filtered even for a device physically at home. It is not an SSID-based or device identity policy. It cannot prevent network floods upstream of HA.
- **Provider modes:** monitor = no blocking for that provider; reactive = use matching reputation/feed after native login-failure observations; listed = reject matching requests while feed data is valid; temporary/permanent = also remember exact IP bans under the relevant policy. A global ban policy can strengthen the provider choice. Use temporary/listed first. Native login threshold and Guardian reactive behavior are distinct.
- **Feed freshness:** valid cached feed data is retained after a failed refresh, but matching excludes feeds older than 72 hours. A displayed cached count is not proof of active enforcement. Feed sizes, malformed entries and anomalous changes are bounded; Blocklist.de has a 100,000-network ceiling, other providers 25,000, and downloads 2 MiB each. Feed availability and formats may change. A feed hit is not proof of malicious behavior.
- **Manual rules:** add a public IP or canonical CIDR with description and lifetime. Exact manual bans can be installed proactively; CIDRs are evaluated against incoming requests by PreAuth, not expanded into millions of exact IP bans. A Guardian allowlist takes precedence for Guardian decisions, but does not exempt an IP from native HA bans. Existing runtime records may take up to the reconciliation interval to release. Do not whitelist an entire public cloud or carrier range indiscriminately.
- **Audit:** counters are request counts, not unique attacks. Historical records may reflect earlier policies. Dashboard shows bounded recent data. Guardian does not establish that every request reaches its middleware, and cannot guarantee absence of attacks.

## Routine use and recovery

- Review security health, feed status, last sync times, geographic policy, and recent audit entries. `ha_guardian.dashboard_status`, `ha_guardian.automatic_status`, and `ha_guardian.ban_inventory` return administrator diagnostics. The dashboard uses the same services.
- To remove a Guardian exact-IP ban, use Forget Guardian ban. A still-matching feed or CIDR can block it again; use a narrow allow rule if justified. Native bans are separately managed by Home Assistant.
- To pause Guardian, use Disable Guardian enforcement or `ha_guardian.automatic_mode` with `mode: disabled`. This removes Guardian-owned runtime bans and clears auto-start authorization. Native IP banning remains active. Check status and re-enable manually when safe.
- If remote access fails, use a local browser, compare audit changes, inspect native bans, remote service status, and the Companion app's URL selection. Do not assume every failure is a Guardian block. Do not disable native protection globally to fix a single false positive.
- If the integration cannot load, use local file access to restore the backup or remove the integration files after stopping Core, then restart. Native HTTP settings are not modified by this package.
- To uninstall normally, disable Guardian enforcement, remove the integration in Devices & services, remove the dashboard/resource, then remove the copied files and restart. Do not manually edit `.storage` while HA runs. Remove the country data only if no other local workflow uses it.
- After each Core update verify Native security Ready, Automatic mode active, PreAuth attached and fault false, expected bans and policies retained, current feeds and actual local/remote access. Later monthly releases may need a new compatibility update. Never delay critical Core security updates merely to preserve Guardian.

## Privacy and third-party services

IP addresses, limited endpoint labels, timestamps and bounded audit information are stored in local HA storage and can be included in HA backups. Treat this data as sensitive. The optional AbuseIPDB lookup sends public source IP addresses to AbuseIPDB and uses your API key; it is not an abuse-reporting service. Keep keys private. Enabled feeds are fetched over HTTPS from their publishers. No threat feeds, Geo-IP databases, private registry or user data are included in the release. Check each provider's terms before using or redistributing its data.

Feed sources: [Spamhaus](https://www.spamhaus.org/), [FireHOL](https://github.com/firehol/blocklist-ipsets), [Blocklist.de](https://www.blocklist.de/), [Emerging Threats](https://rules.emergingthreats.net/), [Feodo Tracker](https://feodotracker.abuse.ch/), [DShield](https://isc.sans.edu/), and optional [AbuseIPDB](https://www.abuseipdb.com/).

## Release notes and support

See [RELEASE_TESTS.md](RELEASE_TESTS.md) for the verification boundary and [CHANGELOG.md](CHANGELOG.md) for changes. When opening an issue, include Core version, install type, sanitized health output, and whether the affected path is local or remote. Do not publish tokens, URLs, public/private IP inventories, keys, or raw `.storage` files. This repository candidate contains original project code and no third-party feed datasets. Licensed under [Apache License 2.0](LICENSE). See [NOTICE](NOTICE), [SECURITY.md](SECURITY.md), [DISCLAIMER.md](DISCLAIMER.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
