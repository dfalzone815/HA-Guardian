# Changelog

## 1.0.0-rc.6 — public preview candidate

- Derived from the author's RC.5 FIX1 operational backend; excludes DTP-B entirely.
- Removed user-facing simulation and commissioning actions and legacy unused HTTP adapter. Retained historical test-event filtering to avoid counting old test data as attacks.
- Fresh install defaults to disabled enforcement; explicit administrator activation and startup authorization retained.
- Added pre-authentication and geographic health sensors; corrected commissioning status label; expanded feed browser offset to match Blocklist.de capacity.
- Replacement administrator Lovelace dashboard with shield icon and native failed-login settings link.
- Installation, prerequisites, recovery, privacy and verification documentation.
- Release candidate has offline checks only. No live qualification of these new modifications or replacement dashboard yet.
