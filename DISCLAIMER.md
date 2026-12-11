# Security limitations

HA Guardian is an independent, experimental security integration, not an official Home Assistant product. RC.6 has passed offline checks but has not completed live clean-install, browser or live blocking qualification. See RELEASE_TESTS.md.

IP reputation and geographic data can be inaccurate; shared addresses can cause false positives. Filtering occurs within Home Assistant, not at the upstream network perimeter. The integration does not guarantee prevention of unauthorized access, denial of service or data loss. Keep Core patched, use MFA, maintain backups and local recovery access. Private Core interfaces can change; unknown monthly versions are rejected pending qualification. Do not bypass compatibility safeguards.

The software is supplied under Apache License 2.0, including its warranty and liability provisions, subject to applicable law. Third-party services and data are subject to their own terms. No third-party datasets are included.
