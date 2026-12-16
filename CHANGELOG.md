# Changelog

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

[0.1.0]: https://github.com/atomskz/easyproxy/releases/tag/v0.1.0
