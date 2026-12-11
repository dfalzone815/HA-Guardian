# HA Guardian | Security Center

![HA Guardian shield](www/ha_guardian/icon.svg)

**Proactive IP-based protection for Home Assistant**  
Public preview · v1.0.0-rc.6 · Apache 2.0

HA Guardian adds a local security management layer to Home Assistant. Evaluate incoming public IP addresses before authentication, apply geographic and threat intelligence policies, and manage bans from an administrator dashboard.

## Protection at a glance

| Capability | What it does |
|---|---|
| Geographic access control | Allow or deny countries using a local IPv4/IPv6 country database. |
| Threat intelligence | Seven selectable feeds plus optional AbuseIPDB reputation lookups. |
| Proactive enforcement | Reject matching public-IP requests before normal login when enabled. |
| Manual controls | IP/CIDR allow and deny rules, temporary and permanent bans. |
| Security dashboard | Policy controls, feed health, ban inventory and audit history. |
| Restart persistence | Explicit startup authorization and restoration of eligible bans. |

## Get started

1. Back up Home Assistant and retain local administrator access.
2. Install the integration and dashboard files using [the README](README.md).
3. Enable native IP banning and configure a positive failed-login limit in Home Assistant's HTTP settings.
4. Configure feeds and optional Geo-IP database; explicitly activate Guardian.
5. Verify local and remote access before enabling automatic startup.

**Requirements:** patched Core 2026.12.2 recommended; native IP banning, administrator access, writable config directory, outbound HTTPS/DNS. System log events for IDS history. DB-IP Country Lite required for geo filtering. AbuseIPDB key optional. No HACS, extra proxy, VPN or cloud subscription required by Guardian.

## Release status

The predecessor backend was reported operational on HAOS Core 2026.12.2. RC.6 passes offline tests; clean installation, live browser rendering and live HTTP rejection tests remain pending. Stable 2026.12.x patches are eligible for compatibility checks; later monthly releases require qualification. This is not a guarantee of future compatibility.

Guardian complements native authentication and MFA; it is not a network firewall or a substitute for security updates. Fresh installations start with enforcement disabled. Experimental device provisioning and simulation controls are not included.

[Installation and usage](README.md) · [Verification](RELEASE_TESTS.md) · [Security reporting](SECURITY.md) · [License](LICENSE)
