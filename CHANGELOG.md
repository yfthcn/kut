# Changelog

All notable changes to Kut are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.18.0] - 2026-12-23

The About page lists every command and every file Kut uses, and uninstalling now checks its own work. No data format change.

### Added

- About page: a "Commands" section with every `kut` command, what it does and its options, plus the systemd commands for the service.
- About page: a "Files" section with every path Kut uses on the server, what it is for, whether it exists and what happens to it on uninstall.
- `kut uninstall` checks the result: services, the WireGuard interface, firewall rules (IPv4 and IPv6), its ufw rule and its files. Anything that remains or cannot be checked is listed and the exit code is 1. What is left on purpose is listed too: the data directory without `-purge`, backups and device files with private keys in `/root`, a ufw rule Kut has no record of adding, and the packages.

### Changed

- `kut` without a command prints each command with its description on its own line; the text comes from the same list as the About page.

## [0.17.2] - 2026-12-23

The panel is closed from outside the VPN by Kut's own firewall rule, with or without ufw. No data format change.

### Security

- Panel guard: a new Kut rule in `INPUT` (`kut:skel:in-panel`) drops TCP connections to the panel's VPN address and port that come in on any interface other than the WireGuard one, unless they come from the server itself. Before, with ufw off or missing, a machine on the server's local network with a route to the VPN address, or a container on the server, could open the panel's login page. The rule is verified and repaired like the other fixed rules, follows a changed port or VPN network, is shown on the Server page, and is not written when the panel listens on another address. Updating adds it without touching the other rules or restarting the interface.
- An administrator could replace their own password through account editing without giving the current one. This is now refused; use the "Panel password" form, which asks for it. Resetting another account's password works as before.

### Changed

- **A reverse proxy or tunnel that runs in a container on its own network can no longer reach the panel through the server's VPN address.** Run it on the server itself or with host networking; see "Before exposing the panel to the internet" in the README.
- Rolling back to 0.17.1 or older needs one more cleanup step (the new rule's hooks in the WireGuard config); see "Rolling back" in the README.
- Status report: the text for ufw missing or off no longer says that the panel may be reachable; the warning stays because the server's other ports are not filtered.
- The installer says that `/root/<device>.conf` contains the device's private key and should be deleted after scanning.
- Tables that scroll sideways show a shadow on the side that has more content. On touch devices, tapping a cell of the access matrix shows its details.

### Fixed

- Temporary files (`.tmp-*`) left in the data directory or its `backups/` folder by an interrupted write are removed when the service starts, unless they are less than a minute old.
- Keyboard focus stays on the tick box after a device is selected and when the device list refreshes.
- The dashboard's six counters are laid out as 6, 3+3 or 2+2+2; at about 1024 px the last one no longer stands alone.

## [0.17.1] - 2026-12-23

Fixes from the audits done before the public release. No data format change.

### Security

- A panel session is bound to the client IP it was opened from. Browsers send a cookie to every port of the same address, so another web service on the server's VPN address could see the panel's cookie and replay it. From another IP the session now gets 401; the real session stays open.
- A device in listed mode with internet exit could reach a published (Docker) service through another address of the server when the private-network block was off. `KUT-INET` now drops DNATed traffic for such devices before the internet accept (`kut:inet-dnat-drop`, IPv4 and IPv6). Devices in host mode or without a profile are not affected.

### Changed

- New device names and renames are limited to 24 characters. Existing names of up to 32 characters keep working and can stay when the device is edited.
- Status report: ufw missing or off is now a warning, because the panel address may then be reachable from the local network. The entry for devices without a profile now says that services published by Docker are open to them and that ufw does not see that traffic.
- The conversion to data schema 3, at start and on restore, names the devices without a profile, which can now reach published services.
- The status report computes the access matrix once per report instead of once per cell, so it stays fast with many devices.
- CI also runs the iptables tests as root and fails if any of them is skipped.

### Fixed

- An interrupted conversion to data schema 3 could lose a group's default profile on its members when it ran again. The files are now written in a safe order and a rerun gives the same result.
- "Effective access" no longer lists devices that are off, frozen, expired or outside their access hours, and says so when the device itself is one of them.
- The dashboard counts only the checks that passed, not informational ones.
- The interface no longer scrolls sideways or overlaps with long unbroken names, form fields are at least 16 px on touch devices (smaller ones make iOS zoom in), the main touch targets are larger, and the light theme's bottom bar and report tick have enough contrast.
- On screens up to 860 px each activity entry takes two lines (time, address and account above, event below), so words are no longer split. On wider screens the time stays on one line.
- The rollback steps left an empty `KUT-SVC` chain behind; see the corrected order under 0.17.0.

## [0.17.0] - 2026-12-21

Access model v3. Access rules can now target selected devices and groups, a device can have several access profiles, a profile chooses how the server side is handled (host or listed), services published by Docker on the server can be reached over the VPN, and the device card shows its effective access. The data is converted to schema 3 automatically on the first start, after a backup; read the rollback order under Changed before you update.

### Added

- Access rules can target selected devices and groups: one rule lists any number of devices and groups, and a selected group covers devices that join it later. "Reciprocal" works for selected targets.
- A device can have several access profiles. Its effective profiles are the ones assigned to it plus the defaults of its group, and their permissions add up. Several profiles can share a default group.
- Server mode per profile: **host** (the default for new profiles) leaves the server side as for a device without a profile (panel and published services open, ufw decides for the server's own ports); **listed** opens only the server ports in the profile's "Server" rules. A device is in host mode if any of its effective profiles is.
- Services published on the server (for example `docker run -p`) can now be reached over the VPN through the server's VPN address. A new `KUT-SVC` chain, jumped from `FORWARD` for DNATed traffic whose original destination is the server's VPN address, opens every published port in host mode and for devices without a profile, and only the listed ports (by the published port) in listed mode. It is verified, repaired and removed like the other `KUT-*` chains.
- "Effective access" on the device card, backed by `GET /api/peers/{id}/access`: what the device can reach (server and devices) and who can reach it, including reverse grants of reciprocal rules.
- Bulk actions add, remove or replace profiles on the selected devices.
- Changing a device's group (single or bulk) or creating a device in a group is logged as its own access event (`peer_group`) with the resulting effective profiles, and shows under the access-profile filter of the activity log and export.
- Status report: an assigned profile that no longer exists is a warning when the device has other profiles and a failure when it has none.

### Changed

- **Data schema 3.** On the first start after the update, Kut copies `server.json`, `peers.json` and `policies.json` unchanged into `backup-schema2-<UTC time>/` in the data directory, then converts them so that every device keeps the access it had, with one exception: services published on the server (Docker). Before, a VPN device reached them only if it had internet exit and the private-network block was off. Now they are open to devices without a profile, and a device with a profile reaches only the published ports in its "Server" rules. Kut's rules come before Docker's `DOCKER-USER` chain, so restrictions written there do not apply to this traffic; give such a device a profile in listed mode to close them. In detail: a device's single profile becomes a one-item profile list; rules for one device become selected-device rules; every existing profile gets listed server mode; rules pointing at a device that no longer exists (which had no effect) are dropped. Before, a group's default profile applied only to members without a profile of their own, while now it adds to them. So when a group has a member with its own profile, that group is removed from the profile's default groups and the profile is assigned directly to the members that had none. Devices that join the group later no longer get it automatically. Groups without such a member keep their default. Every change is logged. A schema 2 backup is converted the same way when it is restored: `kut restore` prints the conversion and each change, and a restore from the panel logs them. Data older than schema 2 is still refused.
- **Rolling back to 0.16.x** needs the interface taken down first. 0.16 does not know the `KUT-SVC` chain and its `FORWARD` jump: the interface's `PostDown` removes them, but the hooks in the config file would create them again. Follow this order:
  1. `sudo systemctl stop kut`.
  2. `sudo wg-quick down <iface>` (or `sudo systemctl stop wg-quick@<iface>`).
  3. `sudo sed -i '/KUT-SVC/d' /etc/wireguard/<iface>.conf` (each hook is on its own line).
  4. Put the old binary back.
  5. Restore the pre-upgrade data: copy the files from `backup-schema2-<time>/` (the oldest one if there are several) back into the data directory, or run `kut restore -force` with a backup taken before the upgrade. 0.16 refuses schema 3 data.
  6. `sudo systemctl start wg-quick@<iface> kut`.
- API: `Peer.policy` is replaced by `policies` (a list); the device view has `profiles`, `missing` and `server_mode` instead of `policy`, `policy_name` and `policy_src`; a rule's `device` is replaced by `devices` and `groups` with target `select`; a profile requires `server` (`host` or `listed`); the bulk action `policy` is replaced by `policies_add`, `policies_remove` and `policies_set`. `kut add -policy NAME` assigns one profile.
- A profile with no rules is reported only when it is the sole profile of a device in listed mode.
- Deleting a device removes it from selected-device rules; a rule left with no selection is dropped.

## [0.16.0] - 2026-12-21

### Added

- GitHub Actions: a CI workflow (tests and checks on every push) and a release workflow that builds the binaries and `SHA256SUMS` as a draft release when a `v*` tag is pushed.

### Changed

- **Upgrading from versions before 0.15.4 is no longer supported.** Installations that have run 0.15.4 or later are not affected; a 0.15.x installation that was never started is refused until `"schema": 2` is added to its `server.json`. Removed: the installer's migration from v0.3 (wireguard-gui, `/var/lib/wireguard-gui`); the automatic data schema upgrade from v0.3 and its `backup-schema1-…` copy; the cleanup of v0.3 `WGUI-*` chains and of untagged v0.14 firewall rules at startup, in `PostDown`, on IPv6 teardown and in `kut uninstall`; the `WGUI_PASSWORD` variable of `kut passwd` (use `KUT_PASSWORD`); the README upgrade notes for v0.3 and v0.13.
- Built with the Go 1.27.5 toolchain.
- `kut init` writes the current data schema and an empty `policies.json`. A data directory or backup with an older schema (v0.3) is refused with a clear error (`store.old_schema`) instead of being upgraded.
- The web panel targets current evergreen browsers (Safari 18 or newer); the fallbacks for browsers without `EventSource`, `ResizeObserver` or `Element.animate` are gone.
- Development: `make screenshots` reads personal privacy patterns (names, host names, IP prefixes) from the git-ignored `tools/screenshots/privacy.local.json` and uses a fresh temporary demo directory on every run.

### Fixed

- Restore from file: the file picker now shows encrypted backups (`*.tar.gz.enc`).
- Bulk freeze reports and logs only the devices it actually froze; disabled devices are skipped and no longer counted, and nothing is logged when no device changed.
- "Not seen for 24 h" is no longer reported for devices that are off, frozen, expired or outside their access hours; once the cut-off ends, the 24 h count starts from that moment.
- Regenerating a device's keys no longer fires the "first connection" event and notification again.
- The "first connection" event is no longer repeated every 15 s while a firewall apply keeps failing.
- 2FA events from the web panel record the account; the 2FA-off notification shows the account, not just the IP.
- An admin resetting another account's password now sends a security notification. Password and 2FA resets from the server (`kut passwd`, `kut 2fa-off`) name the affected account.
- The freeze dialog's custom minutes field is capped at the server's 90-day limit.
- README: activity export and activity view limits corrected; the Turkish summary lists `kut install` and `kut uninstall`.

### Removed

- Unused API response fields: `/api/login-info` `users`; `/api/status` per-device `allowed_ips` and server `public_key`, `panel_port`, `version`, `time`; `/api/settings` `listen`, `conf_path`; `/api/maint` `dry`; `/api/report` `matrix_devices[].active`.
- Unreachable code: firewall rule display helpers and the Blob body branch of the web API helper, and unused frontend styles, exports and state.

## [0.15.4] - 2026-10-17

First public release. This section covers 0.15.4 and all earlier, unpublished
versions; their detailed history is not available.

### Added

- Every firewall rule Kut creates carries a `kut:` comment tag (`sudo iptables -S | grep kut:`).
- Server tab: rules shown per chain with device, target, port, action and live packet/byte counters.
- `kut install` / `kut uninstall`: the installer is embedded in the binary; a release is just the binary and `SHA256SUMS`.
- `PostDown` hooks remove Kut's firewall rules when the interface goes down.
- Unknown CLI commands suggest the closest match; permission errors tell you to use sudo.
- `-lang tr|en` works on every CLI command.

### Changed

- Upgrading from 0.14 migrates the old untagged firewall rules without leaving duplicates.
- Since 0.14, a device without an access profile reaches only the server (and the internet if allowed); device-to-device access is opened with a profile. The setting "Devices without a profile can reach each other" (off by default) restores the 0.13 behaviour.
- Upgrading from 0.3 (wireguard-gui) moves data from `/var/lib/wireguard-gui` to `/var/lib/kut` and replaces the `WGUI-*` firewall chains with `KUT-*` chains; devices need no change.

[Unreleased]: https://github.com/yfthcn/kut/compare/v0.18.0...HEAD
[0.18.0]: https://github.com/yfthcn/kut/compare/v0.17.2...v0.18.0
[0.17.2]: https://github.com/yfthcn/kut/releases/tag/v0.17.2
