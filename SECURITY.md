# Security policy

Guardian Firewall is defensive software. It must never retaliate, exploit, scan third-party systems, or hide activity.

## Reporting
Do not publish exploitable details in public issues. Open a private security advisory in GitHub where available, or contact the maintainers through the repository owner.

## Current status
This repository is an early development foundation, not a production security product. Do not rely on it as your only protection. Builds are not security certification.

## Design requirements
- Explicit user consent for traffic filtering.
- Least privilege; no stealth, backdoors, or remote command execution.
- No collection of browsing history or payload contents by default.
- Fail safely and provide a clear stop/uninstall path.
- Review dependencies and pin build actions before release.
- Test IPv4, IPv6, DNS, VPN conflicts, network transitions, and battery impact before claiming Android filtering is complete.
- Windows enforcement must use documented Windows Firewall/WFP interfaces and must support rollback.
