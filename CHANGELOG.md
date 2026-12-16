# Changelog

## Unreleased

### Added

- Route selected apps through local or remote SOCKS5 and HTTP CONNECT servers. Enter an IPv4 address, IPv6 address or hostname in the GUI or CLI.
- Check remote proxies and save a separate login for each proxy type, host and port. Existing loopback settings and saved credentials carry over.

### Upgrade

- If you installed the optional Windows service with v0.1.1 or earlier, uninstall and reinstall it in **Settings** to enable remote proxies.

## [0.1.1] - 2026-12-17

### Changed

- New profiles start in English. Existing profiles keep their saved language.
- Dialogs now fade out with the background when closed. A top-right **×** replaces the **Close** button.
- The **Application** dialog shows rule details and traffic counters, with **Remove from list** in the bottom-right corner. To change a name, path or matching method, remove the rule and add it again.

### Fixed

- Vertically centered placeholders, typed text and cursors in the process search, executable name, username and password fields. All four fields now use the same horizontal padding.
- Removed the duplicate filename from the details of rules that match by process name.
- The startup message for unreadable settings now uses the default interface language.

### Documentation and tests

- Added a README with light and dark screenshots, setup instructions, a proxy comparison, routing limits, Windows startup options and build instructions. The download link always opens the latest release.
- Added regression tests for language preferences, dialog dismissal, removing the last application and text field alignment.

## [0.1.0] - 2026-12-17

First release of easyproxy for Windows 11 x64. Choose which applications use a local proxy while other applications keep their normal route.

### Added

- Route TCP and UDP through SOCKS5, or TCP through HTTP CONNECT.
- Select a running process, an executable path, or a filename such as `Discord.exe`. Filename rules continue to work when an update moves the executable.
- Add, remove, or toggle application rules while routing is active.
- Check the local proxy and optionally save credentials using Windows Data Protection.
- See which applications are running and track session totals and live upload and download speeds.
- Start or stop routing from the system tray. Closing the window keeps easyproxy running. Choose **Exit** from the tray menu to quit.
- Launch at Windows sign-in, optionally in the tray. Install the optional Windows service to start routing automatically without a UAC prompt at each sign-in.
- Choose English or Russian, adjust the interface scale, and use the light, dark, or system theme.

### Routing limits

- SOCKS5 requires `UDP ASSOCIATE` support. HTTP CONNECT blocks UDP for selected applications, which can affect voice calls and QUIC.
- Rules apply to new TCP connections and outgoing UDP packets. Existing direct TCP connections keep their route.
- Loopback traffic, unsupported packets, and traffic whose owner cannot be identified follow the normal route.

[0.1.1]: https://github.com/atomskz/easyproxy/releases/tag/v0.1.1
[0.1.0]: https://github.com/atomskz/easyproxy/releases/tag/v0.1.0
