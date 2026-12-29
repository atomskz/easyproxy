# Changelog

## [0.3.1] - 2026-12-29

### Fixed

- When an existing folder blocks Windows service installation (error 183), Settings now shows the full path and explains how to rename the folder and retry. The instructions are available in English and Russian. The installer leaves the folder and its contents untouched.

### Upgrade from 0.3.0

- If you use the optional Windows service, select **Settings → Windows service → Update** before routing. The service version must match the app even though both releases use IPC 15.

## [0.3.0] - 2026-12-18

### Upgrade from 0.2.2

- Stop routing, choose **Exit** from the tray menu and extract the complete ZIP into a new folder. Existing application rules, filters, ports and saved logins carry over.
- Update the optional Windows service from **Settings** before routing. IPC 15 carries the proxy hostname and TLS diagnostic counters. A 0.2.2 service requires an update.

### Added

- Select **HTTPS** in the desktop app or run `.\bin\easyproxy.exe route https --proxy proxy.example.com:443 chrome.exe` with your own proxy address. easyproxy sends HTTP/1.1 CONNECT over TLS 1.2 or TLS 1.3 and keeps the proxy connection encrypted throughout the tunnel.
- Verify the proxy certificate against Windows trust roots and the configured hostname or IP before sending optional Basic credentials. The app reports certificate, handshake and timeout failures without falling back to HTTP.
- Save a separate HTTPS port and login. The default HTTPS port is 443. HTTP and HTTPS block UDP for proxied destinations and preserve direct exceptions.

### Changed

- The shared TCP relay handles both plain and encrypted streams. Traffic counters continue to measure application payload. Routing filters, owner checks, limits and idle timeouts are unchanged.

### Tests

- Added local TLS proxy tests with temporary certificates, concurrent transfers, authentication failures, connection shutdown, payload accounting and profile migration. The optional WinDivert load test now covers HTTPS.

## [0.2.2] - 2026-12-18

### Upgrade from 0.2.1

- Stop routing, choose **Exit** from the tray menu and extract the entire ZIP into a new folder. Open `bin\easyproxy-gui.exe`. Existing settings and saved logins carry over.
- If you use the optional Windows service, select **Settings → Windows service → Update** and wait for **Running**. The desktop app and service use IPC version 14 for the new session statistics.

### Added

- Open **Details → Statistics** to review TCP tunnel attempts, UDP sessions, packet counts, error causes and owner lookup results. **Copy report** includes totals and up to 48 hours of session activity. It omits application names, process IDs, addresses, paths, credentials and packet contents.
- See TCP idle timeouts per app in the desktop window. The event log now shows individual reasons for routing failures and unresolved owners.

### Changed

- The desktop app lists TCP idle timeouts separately from routing errors. They remain visible in the event log and session report. Proxy connection failures, opening timeouts and capacity rejections still count as routing errors.
- Routing rules, owner checks, limits and timers are unchanged. The warning about possible direct traffic remains visible when an owner cannot be identified during routing.

### Tests

- Added regression coverage for live rule changes, UDP socket reuse, stale TCP requests, idle timeout accounting, report privacy and both interface languages.

## [0.2.1] - 2026-12-18

You can turn an app's rule off and back on in the same session. Apps that reconnect automatically can resume using the proxy without a restart.

### Upgrade from 0.2.0

- Stop routing, choose **Exit** from the tray menu and extract the entire ZIP. Open `bin\easyproxy-gui.exe` from the new folder. Your settings and saved logins carry over.
- If you use the optional Windows service, select **Settings → Windows service → Update** and wait for **Running** before starting routing. The desktop app and service now use IPC version 5.

### Changed

- Turning off the last rule keeps the session and traffic counters active. The main window and tray show **All rules are off**. Click **Stop** or remove the last app to end the session.

### Fixed

- When you re-enable a rule, easyproxy closes matching direct TCP connections on their next activity after verifying the original process still owns them. This can briefly interrupt calls or downloads. If an app does not retry, reload the page or reconnect in the app. Connections opened before routing started are unaffected.
- Recheck UDP ownership when Windows reports a conflicting System event during a direct send. Reuse the Windows table result only when the flow, socket generation and process identity still match.
- Discard delayed TCP connection requests and matching retransmissions for verified, already closed sockets covered by an active rule. If ownership or socket state is uncertain, the existing direct fallback still applies.

## [0.2.0] - 2026-12-17

Choose which destinations each app sends through the proxy, monitor active connections and review recent events. This release raises both routing limits from 64 to 256 and adds an in-place Windows service update.

### Upgrade from 0.1.2

- Stop routing, choose **Exit** from the tray menu and extract the entire ZIP. Open `bin\easyproxy-gui.exe` from the new folder. Settings and saved logins from 0.1.2 carry over. Existing rules start with no address exclusions.
- If you use the optional Windows service, open **Settings → Windows service → Update** and approve one administrator prompt. Wait for **Running** before starting routing. The desktop app and service now use IPC version 4.

### Added

- View active TCP connections and UDP sessions across all selected apps in **Details**.
- Review, copy and clear the latest 200 events in **Details → Event log**. The in-memory log groups repeated network problems and omits addresses, paths, credentials and packet contents.
- Update an older Windows service from **Settings** with a single administrator prompt. The update preserves the service owner and startup type and rolls back if the new service fails to start.
- Set destination filters for individual apps by executable path or process name. **Exceptions** sends listed addresses directly. **Only listed** sends only matching addresses to the proxy.
- Enter individual IPv4 or IPv6 addresses and CIDR subnets. **Bypass private networks** takes priority over both modes and is off by default.
- Open **Address filters** from the app's **…** menu or click the blue funnel next to a filtered app. The English and Russian interfaces explain both modes and validate entries.
- Click the version number next to the easyproxy title to open the GitHub repository.
- Run `easyproxy.exe --help` or `-h` to see the available CLI commands.
- Added the MIT license and repository metadata.

### Changed

- Raise the independent limits from 64 to 256 concurrent proxied TCP connections and 256 SOCKS5 UDP sessions. The CLI reports capacity rejections for each protocol.
- Share asynchronous workers across active connections. Bound proxy handshakes and packet queues, reuse UDP buffers and wake TCP relays on socket activity or protocol timers.
- Reuse a recent TCP ownership lookup for connection requests already captured when the lookup began. Later requests trigger a fresh lookup.
- Filter changes apply to new TCP connections and subsequent UDP packets without restarting routing. Established TCP connections keep their route, and traffic counters retain their totals. Direct destinations bypass the HTTP mode UDP block.
- Disabling an app preserves its filters. The session total includes traffic from removed apps while individual counters for inactive apps use a bounded history.
- The desktop app and service share one IPC implementation. The desktop app checks the service version and protocol before connecting and tells you which component needs updating.
- Separate desktop session management from rendering. Share WinDivert capture and binary verification code across routing, diagnostics and service setup.
- The application list renders visible rows only. Process names and paths are deduplicated without regard to case.
- Updated the setup guide and added light and dark screenshots for address filters.

### Fixed

- Refresh the Windows sign-in command when launching easyproxy manually from a new location with startup enabled.
- Preserve unreadable settings files and report the problem before starting the desktop app.
- Keep routing with the last accepted rules when an update exceeds the IPC size limit.
- Release the proxy check controls if the background check stops unexpectedly. Keep unrelated settings changes when a pending app update completes.
- Reject truncated DNS and STUN diagnostic inputs without panicking.

### Removed

- Removed the path-only service protocol and automatic imports from `apps.txt`. The CLI still accepts explicit `--apps` files.
- Removed migration of profiles that used an IPv6 toggle instead of a proxy address. Rename an incompatible `settings.json` before creating a new profile.

### Tests

- Test live TCP and UDP filter changes with two clients using `route-test --filters`.
- Run `scripts/load-test.ps1` to verify SOCKS5 and HTTP CONNECT with a local echo proxy. The test checks simultaneous TCP and UDP traffic, active counts, byte totals, capacity limits and recovery after overload.
- Added coverage for service version checks, startup paths, rejected rule updates, traffic history, event log privacy and the English and Russian interfaces.

## [0.1.2] - 2026-12-17

easyproxy now routes selected apps through a proxy on your PC, on your local network or on the internet.

### Added

- Enter an IPv4 address, IPv6 address or hostname for SOCKS5 and HTTP CONNECT in the desktop app or CLI. Paste `host:port` or `[IPv6]:port` into **Address** to fill both fields.
- **Check** tests remote proxies by requesting a connection to `1.1.1.1:443` through the proxy. Loopback checks stay on the PC. SOCKS5 checks also request `UDP ASSOCIATE`.
- Save a separate login for each proxy type, host and port. The login dialog warns when credentials may travel over an unencrypted network.

### Changed

- Hostname lookups run in the background. When a name resolves to several addresses, easyproxy tries alternatives and keeps one IP for the session. Automatic routing retries at sign-in while the network or proxy starts.
- Remote HTTP proxies are checked for reachability before routing starts. For proxies running on this PC, easyproxy still prevents selecting the proxy process itself.
- For clients behind NAT, easyproxy lets a remote SOCKS5 server determine the client's UDP address. The relay can reply with a hostname or a separate IP. If it returns an unspecified address, easyproxy uses the proxy server's IP.
- Updated English and Russian hints and error messages, the setup guide, CLI examples and both interface screenshots.

### Tests

- Added tests for pasting and validating addresses, falling back from IPv6 to IPv4, migrating settings and keeping saved logins separate. Network tests cover SOCKS5 relay replies, HTTP CONNECT and UDP round trips on a non-loopback interface.

### Upgrade

- Existing loopback settings and saved logins carry over. If you installed the optional Windows service with v0.1.1 or earlier, stop routing and use **Settings → Windows service → Uninstall**, then **Install** from v0.1.2 to enable remote proxies.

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

[0.3.1]: https://github.com/atomskz/easyproxy/releases/tag/v0.3.1
[0.3.0]: https://github.com/atomskz/easyproxy/releases/tag/v0.3.0
[0.2.2]: https://github.com/atomskz/easyproxy/releases/tag/v0.2.2
[0.2.1]: https://github.com/atomskz/easyproxy/releases/tag/v0.2.1
[0.2.0]: https://github.com/atomskz/easyproxy/releases/tag/v0.2.0
[0.1.2]: https://github.com/atomskz/easyproxy/releases/tag/v0.1.2
[0.1.1]: https://github.com/atomskz/easyproxy/releases/tag/v0.1.1
[0.1.0]: https://github.com/atomskz/easyproxy/releases/tag/v0.1.0
