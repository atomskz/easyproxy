<h1 align="center">easyproxy</h1>

<p align="center">
  <strong>Choose which Windows apps use a local or remote proxy.</strong><br>
  Route Discord through SOCKS5 while Chrome and your other apps connect directly.
</p>

<p align="center">
  <a href="https://github.com/atomskz/easyproxy/releases/latest"><strong>Download for Windows x64</strong></a>
  &nbsp; · &nbsp;
  <a href="#quick-start">Quick start</a>
  &nbsp; · &nbsp;
  <a href="#address-filters">Address filters</a>
  &nbsp; · &nbsp;
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/easyproxy-dark.png">
    <img src=".github/assets/easyproxy-light.png" width="460" alt="The proxy selector offers SOCKS5, HTTP and HTTPS. Discord uses SOCKS5 at proxy.example.com on port 1080. Chrome connects directly.">
  </picture>
</p>

## Quick start

easyproxy is a Rust desktop app for **Windows 11 x64**. It routes selected apps through an existing **SOCKS5**, **HTTP** or **HTTPS** proxy without changing each app's network settings. The server can run on your PC, on your LAN or on the internet.

This example uses SOCKS5 for Discord voice calls. For TCP-only apps, you can also use [HTTP CONNECT](#proxy-settings) or [HTTPS CONNECT](#https-proxies). If you already use easyproxy, follow the [upgrade steps](#updates-and-settings) first.

1. Download the Windows x64 ZIP under **Assets** on the [latest release](https://github.com/atomskz/easyproxy/releases/latest) page. [Verify the download](#verify-the-download) and extract the entire ZIP into a new folder. Keep `bin` and `vendor` together. WinDivert is included.
2. Open `bin\easyproxy-gui.exe`. To switch between English and Russian, click the gear in the top right and choose a language in the first row.
3. Under **Proxy server**, select **SOCKS5**. Enter your server's IP address or hostname in **Address** and its port in **Port**. Use **Login** if the server requires credentials, then click **Check**.
4. Choose **Applications → Add → By process name**, enter `Discord.exe` and click **Save**. Leave Chrome off the list or disable its rule.
5. Click **Start** and approve the Windows prompt if asked. Once you see **Routing enabled**, restart Discord and join a voice channel.

Watch the counters next to `Discord.exe` to confirm that data is flowing through the proxy. The **green dot** means the process is running. The **blue switch** means its rule is enabled.

### Verify the download

For [easyproxy 0.3.1](https://github.com/atomskz/easyproxy/releases/tag/v0.3.1), save the [Windows x64 ZIP](https://github.com/atomskz/easyproxy/releases/download/v0.3.1/easyproxy-0.3.1-windows-x64.zip) and its [SHA-256 file](https://github.com/atomskz/easyproxy/releases/download/v0.3.1/easyproxy-0.3.1-windows-x64.zip.sha256) in the same folder. Open PowerShell in that folder and run the following before extracting the archive.

```powershell
$zip = 'easyproxy-0.3.1-windows-x64.zip'
$expected = ((Get-Content -LiteralPath "$zip.sha256" -Raw) -split '\s+')[0]
(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -eq $expected
```

Continue only if the result is `True`. If it is `False`, download both files again from the same release.

## Proxy settings

Stop routing before changing the server. Enter the host and port separately, or paste `proxy.example.com:1080` or `[2001:db8::5]:1080` into an empty **Address** field to fill both fields. Leave out the protocol and credentials. Replace the sample values below with your own.

| Server | Address | Port |
| --- | --- | --- |
| On this PC | `127.0.0.1` or `::1` | `10808` |
| On your LAN | `192.168.1.20` | `3128` |
| By DNS name | `proxy.example.com` | `1080` |
| By IPv6 address | `2001:db8::5` | `1080` |

Windows resolves the proxy hostname when you check the server or start routing. easyproxy uses one IP for the entire routing session. Stop and start routing to pick up DNS changes. The three proxy types share the address and remember their ports separately.

| Type | Default address and port | TCP | UDP |
| --- | --- | --- | --- |
| **SOCKS5** | `127.0.0.1:10808` | Routed | Routed via `UDP ASSOCIATE` |
| **HTTP** (CONNECT) | `127.0.0.1:10809` | Routed | Blocked for destinations routed through the proxy |
| **HTTPS** (CONNECT over TLS) | `127.0.0.1:443` | Routed over TLS to the proxy | Blocked for destinations routed through the proxy |

SOCKS5 mode requires a server that supports `UDP ASSOCIATE` and a reachable UDP relay. Use it for voice calls and games. HTTP and HTTPS block UDP for proxied destinations, which can interrupt calls and QUIC connections. Addresses set to go directly keep both TCP and UDP.

### HTTPS proxies

Choose **HTTPS** if your proxy accepts HTTP/1.1 CONNECT over TLS. Enter the DNS name on its certificate, such as `proxy.example.com`, and the TLS listener port (usually `443`). A plain HTTP proxy on port 443 still requires **HTTP**. Both modes can carry an application's own HTTPS connections.

Use **Login** if the proxy requires HTTP Basic authentication, then click **Check**. A successful check reports **TLS and CONNECT accepted**. When you click **Start**, choose **Start with UDP blocked** to confirm the routing policy.

- easyproxy uses rustls with TLS 1.2 or 1.3. It reads trusted roots from Windows at startup of the routing session and for each **Check**. The proxy must send its intermediate certificates. The chain, validity period and configured hostname or IP must pass verification.
- For a hostname, easyproxy sends the original DNS name as SNI even after Windows selects an IP. A literal IPv4 or IPv6 address must match an IP entry in the certificate's subject alternative names.
- Routing starts with a TLS handshake to the proxy. Each new tunnel verifies TLS before sending CONNECT or optional Basic credentials. The connection stays encrypted through the last payload byte. TLS failures never trigger a retry over HTTP.
- The proxy can see the destination and any unencrypted application data. easyproxy leaves the application's own TLS session intact and installs no certificates. Traffic totals exclude the proxy handshake and TLS framing.

### Connection checks and saved logins

**Check** asks a loopback proxy to connect to a temporary listener on this PC. For any other address it asks the proxy to connect to `1.1.1.1:443` without sending application data. A proxy policy may block that destination. Only **Check** requests this test connection. For SOCKS5 it also checks whether the server accepts `UDP ASSOCIATE`. Test a call or game to confirm that UDP packets can travel both ways.

| If the check fails | What to check |
| --- | --- |
| Proxy unavailable | Confirm that the address resolves and the proxy is listening on the configured port. |
| Untrusted proxy certificate | Ask the proxy operator to check the intermediate certificates and confirm that Windows trusts the issuing root. |
| Certificate expired or not yet valid | Check the Windows clock and the certificate's validity dates. |
| Certificate does not match the host | Enter the name on the proxy certificate. Use a literal IP only if the certificate lists that IP. |
| TLS handshake failed or timed out | Confirm that the port accepts TLS connections and the proxy supports TLS 1.2 or 1.3. |
| HTTP 407 | Open **Login** for the selected type, host and port. Check the credentials and confirm the proxy accepts Basic authentication. |
| HTTP CONNECT refused | Check whether the proxy allows the requested destination and port. |

**Login** saves credentials encrypted by Windows for your user profile. They apply only to the same proxy type, host and port. Switching from a hostname to its IP address uses a separate login.

> [!WARNING]
> **SOCKS5** and **HTTP** connect to the proxy without TLS. [SOCKS5 username and password](https://www.rfc-editor.org/rfc/rfc1929.html#section-3) and [HTTP Basic](https://www.rfc-editor.org/rfc/rfc7617.html#section-4) credentials can be read in transit. Use a protected network or an encrypted tunnel for a remote proxy.

## Manage applications

You can add, remove or toggle rules while routing is active. Apps without an enabled rule keep their normal route.

| Option under **Add** | When to use it |
| --- | --- |
| **Running processes** | Pick an open app to save its executable path. |
| **Choose .exe file…** | Select a specific installation while the app is closed. |
| **By process name** | Match every executable with that name under your Windows account, in any folder. |

To change the executable or matching method, open the app's **…** menu, select **Remove from list**, then add the app again. If updates move the executable to a new folder, choose **By process name** when adding it. You can edit address filters in place.

> [!IMPORTANT]
> Turning off the last rule keeps routing ready and preserves your counters. Click **Stop** to end the session. Removing the last app from the list also ends it.

When you disable a rule, easyproxy closes its proxy tunnels. If you turn the rule back on during the same session, easyproxy closes matching direct TCP connections it tracked when they next send traffic. Apps that retry automatically reconnect through the proxy. This can briefly interrupt calls or downloads. If an app does not retry, reload the page or reconnect in the app. UDP uses the current rules on the next outgoing packet.

Connections already open when you first start routing, connections that easyproxy can no longer identify and addresses excluded by your filters keep their direct route. Loopback traffic and unsupported packets bypass the proxy. Packets with unknown owners can go directly. Open **Details** to check for unknown owners, blocked UDP packets, TCP idle timeouts and routing errors.

easyproxy supports up to **256 simultaneous proxied TCP connections** and **256 SOCKS5 UDP sessions** across all selected apps. Each UDP session represents one local and remote address and port pair. Each uses a separate SOCKS5 association. Your proxy may have lower limits.

The two limits are independent. At capacity, easyproxy refuses additional matching TCP connections or drops packets for new matching UDP sessions. It keeps existing sessions running and does not send overflow traffic directly. Direct connections do not consume these slots. The CLI reports capacity rejections as `limited` in each protocol summary. Windows can retry a refused TCP connection several times.

## Address filters

Each app has its own destination list. For example, Chrome can reach a home router directly while using the proxy for websites. Other apps keep their own rules. Existing and newly added apps start with no filters.

1. Open **Applications → … → Address filters** for the app. A blue funnel next to its name opens an existing filter directly.
2. To reach a router, printer or NAS directly, enable **Bypass private networks**. For individual exceptions, enter an IPv4 or IPv6 address or a CIDR subnet and click **Add** or press **Enter**.
3. Choose how to use the list, then click **Apply**. The app can stay open and routing can stay on.

| Mode | Listed addresses | Other addresses |
| --- | --- | --- |
| **Exceptions** (default) | Direct | Proxy |
| **Only listed** | Proxy | Direct |

**Bypass private networks** takes priority in both modes. It sends `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7` directly, including private addresses on a VPN. If you only want to bypass one subnet, leave the switch off and add that subnet under **Exceptions**.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/filters-dark.png">
    <img src=".github/assets/filters-light.png" width="430" alt="The Address filters dialog for Discord with private networks bypassed and three address exceptions">
  </picture>
</p>

- Enter one destination at a time, such as `192.168.1.1`, `192.168.1.0/24` or `2001:db8::/32`. The editor normalizes subnets and rejects duplicates. Filters match destination IPs only. Hostnames, URLs and port numbers are unsupported.
- **Only listed** requires at least one entry. Use **×** beside an address to remove it. To reset a filter, choose **Exceptions**, empty the list, disable **Bypass private networks** and click **Apply**. Closing the dialog discards unapplied changes.
- Changing a filter affects new TCP connections and subsequent UDP packets. Established TCP connections keep their original route. Only proxied traffic counts toward the app's totals. Turning off an app's rule preserves its filters.

## Daily use

- **Monitor traffic** per app or use **Session traffic** for combined speeds and totals. The session total includes removed and disabled apps. The app keeps individual counters for up to 128 recently disabled or removed apps within a 64 KiB path budget. Starting a new session resets all counters.
- **Open Details** to see how many proxied TCP connections and UDP sessions are active across all selected apps. Counts start after the proxy accepts a connection or session. Pending handshakes and direct traffic are excluded. HTTP and HTTPS always show zero active UDP sessions.
- **Use Details → Event log** to review proxy checks, routing starts and stops, rule changes, service actions and network problems. **Copy** puts the entire log on the clipboard in the current interface language. **Clear** removes the entries and leaves routing and traffic counters unchanged.
- **Close the window** to keep easyproxy running in the system tray. Click the icon to reopen it. Right-click to start or stop routing, or choose **Exit** to quit.
- **Customize the interface** in **Settings**. New profiles default to English. Existing profiles keep their saved language. You can also adjust the scale and switch between light, dark and system themes.

The log keeps the latest 200 entries in memory until you exit easyproxy. Each entry shows local time. Repeated problems of the same kind are grouped over ten seconds. Capacity rejections also count toward routing errors. The log omits addresses, executable paths, proxy credentials and packet contents.

### Session statistics

Open **Details → Statistics** to see how many TCP tunnels and UDP associations opened, along with packet totals and the reasons for any errors. The TCP opening percentage includes pending attempts in the denominator. A tunnel can still encounter errors after opening.

- **TCP idle timeouts** count tunnels closed after five minutes without data transfer. The event log and statistics retain these counts separately from routing errors. Per-app totals appear only in the desktop window. Connection setup and TCP opening timeouts still count as errors.
- **Unknown owner** covers outgoing traffic across the system. Unresolved traffic can go directly. A missed owner lookup can also correspond to a verified stale SYN that was discarded. This warning alone cannot identify the application or confirm a direct connection.
- **Copy report** copies aggregate totals and changes for the last 48 observed session hours in the current interface language. The first hour starts with routing. The last hour can be partial. The report omits application names, process IDs, addresses, paths, credentials and packet contents.
- Copy the report before the next session or before exiting. Clearing the log leaves the report intact. No report is saved automatically.

### UDP socket ownership

When the Windows table is the only source of a direct UDP packet's owner, easyproxy retains up to eight successful send intervals per local port. A conflicting System CONNECT can be cleared only if its timestamp falls inside a send on the same flow, the socket generation is unchanged and a fresh Windows table lookup confirms a single owner with the same PID and process creation time. The current rules are applied again.

### TCP owner checks

When a SYN has no SYN_SENT row after the normal lookup, easyproxy checks the socket events already available before forwarding. It discards a stale SYN only when a unique CONNECT precedes the packet, the same endpoint and PID have already closed after that SYN, the process creation time and account match, and the active rule covers the destination. A fresh Windows table read must also show neither SYN_SENT nor ESTABLISHED for the flow. A changed rule, conflicting evidence or unavailable observer keeps the existing direct fallback. Retransmissions with the same endpoints and sequence number are suppressed for up to 120 seconds while the rule set is unchanged.

## Start with Windows

Automatic startup is off by default. In **Settings**, enable **Launch at Windows sign-in** and optionally **Start in the system tray**. Leave **Routing** set to **Off** for manual control.

For **automatic routing** without a UAC prompt at every sign-in, install the optional Windows service.

1. Stop routing and open **Settings**.
2. Under **Windows service**, click **Install** and approve the administrator prompt.
3. Once the service shows **Running**, set **Routing** to **On**.
4. Make sure the network and proxy are available at sign-in. easyproxy retries for up to 30 seconds.

## Updates and settings

> [!IMPORTANT]
> If you installed the optional Windows service with an earlier release, update it before routing with 0.3.1. The service version must match the desktop app, even when upgrading from 0.3.0, which also uses IPC 15.

1. [Verify the download](#verify-the-download), stop routing and choose **Exit** from the tray menu. Extract the entire archive into a new folder with `bin` and `vendor` together.
2. Open `bin\easyproxy-gui.exe` once from the new location. If **Launch at Windows sign-in** is enabled, easyproxy updates the saved path automatically. This also applies when you move the folder without changing versions.
3. If **Settings → Windows service** shows **Update required**, click **Update** and approve one administrator prompt. Wait for **Running**, then turn routing back on.

Version 0.3.1 reads 0.3.0 and 0.2.2 profiles, including the selected type, ports, filters and saved logins. Select **HTTPS** to configure a separate port and login. Back up the profile before switching back to an older version that cannot read HTTPS settings.

The update keeps the existing service owner and Windows startup type. easyproxy checks the new files before stopping the service and restores the previous version if the new one fails to start. An incompatible service prevents routing until you update it. Sign-in never triggers an administrator prompt. If the service is newer than the app, open the matching or newer desktop release.

The desktop app saves settings in `%LOCALAPPDATA%\easyproxy\settings.json`. If it cannot read the file, it leaves it unchanged and reports the error. To start fresh, rename the file, launch easyproxy again and configure the proxy and apps. Profiles that stored only an IPv6 switch require a new configuration.

<details>
<summary><strong>Command line</strong></summary>

Open an elevated PowerShell window in the extracted folder. Replace the sample server with your own and put IPv6 addresses in brackets. The CLI runs independently of the desktop profile. Specify at least one executable name or path on the command line or in an `--apps` file. Use the desktop app for saved logins and per-app address filters.

```powershell
.\bin\easyproxy.exe route socks5 --proxy proxy.example.com:1080 --seconds 60 Discord.exe
.\bin\easyproxy.exe route http --proxy "[2001:db8::5]:3128" --seconds 60 chrome.exe
.\bin\easyproxy.exe route https --proxy proxy.example.com:443 --seconds 60 chrome.exe
.\bin\easyproxy.exe route socks5 --apps .\apps.txt
```

`route` runs for 60 seconds by default. Use `--seconds` to choose a duration from 1 to 3600 seconds. In HTTPS mode, `--proxy proxy.example.com` uses port 443. Omitting `--proxy` selects `127.0.0.1:443`. Use `route` to enforce the UDP block. The separate `route-tcp` diagnostic command handles only TCP and leaves all UDP on its normal route.

For `--apps`, enter one executable name or absolute path per line. See [apps.example.txt](apps.example.txt). The desktop app never imports this file automatically. Run `.\bin\easyproxy.exe --help` for all commands.

</details>

<details>
<summary><strong>Build from source</strong></summary>

Install the Rust MSVC toolchain and Visual Studio Build Tools with **Desktop development with C++** and CMake for the AWS-LC cryptography library. From the repository root, run these commands in PowerShell.

```powershell
.\scripts\prepare.ps1
cargo build --release --locked --bins
.\target\release\easyproxy-gui.exe
```

The preparation script downloads and verifies WinDivert. The build produces the desktop app and the `easyproxy.exe` command-line utility.

The portable ZIP uses the static MSVC runtime. To reproduce the binaries, run the following in a fresh PowerShell session and use the executables from `target\x86_64-pc-windows-msvc\release`. Place them in `bin` beside the prepared `vendor` directory and include the license notices.

```powershell
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --target x86_64-pc-windows-msvc --release --locked --bins
```

Run the standard checks from the repository root.

```powershell
cargo fmt --all -- --check
cargo clippy --release --all-targets --locked -- -D warnings
cargo test --release --locked
```

The standard tests run a local TLS proxy with a temporary CA and keys held in memory. They cover TLS versions, DNS and IP identities, denied requests, expired and untrusted certificates, timeouts, concurrent transfers, half-close and payload accounting. The temporary CA is trusted only by the test client.

With the matching Windows service installed and idle, run `cargo test --release --locked --test gui-session -- --https-service` from a non-elevated shell. The service must send the configured SNI to a loopback listener and reject its temporary certificate before routing starts.

For the optional Windows load test, run `.\scripts\load-test.ps1` from PowerShell and approve the administrator prompt. The script builds a separate client and a loopback echo proxy. WinDivert intercepts the client's synthetic traffic to a test address. A second filter counts and drops packets that bypass the relay. The test checks SOCKS5, HTTP and HTTPS, verifies UDP blocking in HTTPS mode, validates replies and byte counts, then checks that slots can be reused after overload. It compares active counts with the client's open connections and sessions and checks that both return to zero when the client exits. It prints the report path under `target\release\deps`.

The report includes round-trip latency at the 95th percentile in microseconds (TCP/UDP), elapsed time, thread count, private memory and CPU time. Process measurements include the test proxy and relay, and exclude the separate client. These local measurements do not predict latency through an internet proxy.

For an optional live filter test, start SOCKS5 on `127.0.0.1:10808` and HTTP CONNECT on `127.0.0.1:10809`. Run `.\target\release\easyproxy.exe route-test --filters` in an elevated PowerShell window. This uses WinDivert on reserved test ports. Two clients send HTTP and DNS requests to `1.1.1.1`, then switch their address filters and repeat using the same UDP sockets.

</details>
