# Guardian Firewall architecture

## Product goals
One open-source project for Android and Windows, with a shared policy format and separate platform enforcement engines.

## Android
A future Android enforcement engine will use Android's user-consented `VpnService` API. It must correctly handle IPv4 and IPv6, DNS, packet boundaries, network changes, VPN conflicts, and lifecycle recovery. A DNS-only prototype is not equivalent to a complete firewall. No packet forwarding or filtering is claimed by the current UI shell.

## Windows
Windows enforcement must use supported Windows Defender Firewall or Windows Filtering Platform interfaces. A UI alone is not a firewall. Any privileged service must be minimal, signed for release, and offer safe rollback. This initial Windows project is a management shell only.

## Shared policy
Policies should be human-readable, versioned, validated, and fail closed only when the user explicitly chooses that behavior. Domain lists must not be treated as IP address lists; DNS/CDN behavior makes that mapping unreliable.

## Security boundaries
- No attack-back behavior.
- No stealth or persistence outside normal user-authorized startup settings.
- No remote administration or arbitrary command execution.
- Minimal metadata only; no browsing-history collection by default.
- User can pause and uninstall protection.
