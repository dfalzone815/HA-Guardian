# Release verification

## Evidence and boundaries

Baseline source SHA-256: `33cb5a7338e4bf0f8d4402cc1af543cfa7b1b12e26a6d5ba84c987b01a14bb3f` (the author's DTP-A export, containing RC.5 FIX1 without provisioning). The author's existing HAOS installation reported successful native runtime operation, startup restoration and preserved configuration on Core 2026.12.2. PreAuth and feeds were verified on 2026.12.1 before this upgrade; the 2026.12.2 status output did not independently demonstrate live PreAuth rejection. New release code and UI are not yet tested on a live HA instance.

## Executed offline tests

Run `python3 tests/test_release.py` from the extracted release root. Python standard library only. Seven tests passed in the packaging environment:

- Python syntax/JSON syntax.
- Core stable release compatibility eligibility and rejection.
- Blocklist.de parser 30,000-entry acceptance; other provider limit; invalid input rejection.
- Feed lookup membership.
- Modeled native manager and middleware attachment, geo filtering, manual CIDR, allowlist precedence, private IP exclusion, feed blocking, disabling and detach.
- IPv4/IPv6 country CSV lookup.
- Removed testing service registrations and absence of DTP wiring.

JavaScript syntax: `node --check www/ha_guardian/guardian-card.js` passed. YAML parsed in packaging environment. These checks do not prove actual Home Assistant middleware semantics, integration startup, browser rendering, services or external network blocking. No live attacks or production addresses were targeted by tests.

## Required before marking stable / recommended GitHub prerelease smoke test

Use a separate clean HAOS test installation on patched Core 2026.12.2 or a qualified later patch. Do not overwrite the owner's DTP-B production installation.

- [ ] Fresh file copy, core configuration check, restart and UI integration setup; no unexpected errors.
- [ ] Native IP banning enabled and positive threshold; dashboard displays native threshold correctly; change via HTTP settings and verify after restart.
- [ ] System-log event delivery and normal local authentication; check no secrets appear in logs or dashboard.
- [ ] Dashboard renders in desktop/mobile browsers; admin actions return responses and non-admin service calls are rejected.
- [ ] Fresh defaults are inactive, no simulation/commissioning service exposed, DTP absent.
- [ ] Enable feeds and verify refresh, optional provider toggles and feed browser; stale/error conditions are visible.
- [ ] Load real DB-IP CSV gzip and verify both address families and country mode; confirm protected local requests still work.
- [ ] Enable PreAuth, Restore bans, proactive manual rules; explicitly activate. Confirm native manager Ready and PreAuth attached, no fault.
- [ ] Use a consenting controlled remote client with known public IP, separate local recovery session and short-duration manual rule. Verify actual HTTP rejection, audit increase, then removal and restored access. Do not test with shared production egress or third parties. Confirm allowlist precedence over Guardian and native bans remain separate.
- [ ] Test a controlled country restriction and feed-policy hit with a controlled public source; confirm expected remote access and audit. Restore intended policies afterward.
- [ ] Enable startup authorization, restart, verify live blocking and expected ban restoration, local and remote access.
- [ ] Disable Guardian and confirm Guardian-owned bans released; native bans remain independent. Remove and reinstall integration on disposable host.
- [ ] Repeat on each installation type / Core series advertised as verified. Do not claim blanket future-version support.

Until these pass, publish as a prerelease rather than a stable verified package.
