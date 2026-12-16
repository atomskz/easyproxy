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
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/easyproxy-dark.png">
    <img src=".github/assets/easyproxy-light.png" width="460" alt="The easyproxy window with proxy.example.com on port 1080, the Discord rule enabled and the Chrome rule disabled">
  </picture>
</p>

## Quick start

easyproxy is a Rust desktop app for **Windows 11 x64**. It routes selected apps through an existing **SOCKS5** or **HTTP CONNECT** server without changing each app's network settings. The server can run on your PC, on your LAN or on the internet.

> [!NOTE]
> Remote proxy support requires a build newer than v0.1.1. If your release only offers loopback addresses, see **Build from source** below.

This example uses SOCKS5 for Discord voice calls. For TCP-only apps, you can also use [HTTP CONNECT](#proxy-settings).

1. Open the [latest release](https://github.com/atomskz/easyproxy/releases/latest) and download the Windows x64 ZIP under **Assets**. Extract the entire archive, keeping `bin` and `vendor` together. WinDivert is included.
2. Open `bin\easyproxy-gui.exe`. To switch between English and Russian, click the gear in the top right and choose a language in the first row.
3. Under **Proxy server**, select **SOCKS5**. Enter your server's IP address or hostname in **Address** and its port in **Port**. Use **Login** if the server requires credentials, then click **Check**.
4. Choose **Applications → Add → By process name**, enter `Discord.exe` and click **Save**. Leave Chrome off the list or disable its rule.
5. Click **Start** and approve the Windows prompt if asked. Once you see **Routing enabled**, restart Discord and join a voice channel.

Watch the counters next to `Discord.exe` to confirm that data is flowing through the proxy. The **green dot** means the process is running. The **blue switch** means its rule is enabled.

## Proxy settings

Stop routing before changing the server. Enter the host and port separately, or paste `proxy.example.com:1080` or `[2001:db8::5]:1080` into an empty **Address** field to fill both fields. Leave out the protocol and credentials. Replace the sample values below with your own.

| Server | Address | Port |
| --- | --- | --- |
| On this PC | `127.0.0.1` or `::1` | `10808` |
| On your LAN | `192.168.1.20` | `3128` |
| By DNS name | `proxy.example.com` | `1080` |
| By IPv6 address | `2001:db8::5` | `1080` |

Windows resolves the proxy hostname when you check the server or start routing. easyproxy uses one IP for the entire routing session. Stop and start routing to pick up DNS changes. Both proxy types share the address and remember their ports separately.

| Type | Default address and port | TCP | UDP |
| --- | --- | --- | --- |
| **SOCKS5** | `127.0.0.1:10808` | Routed | Routed via `UDP ASSOCIATE` |
| **HTTP** (CONNECT) | `127.0.0.1:10809` | Routed | Blocked for selected apps |

SOCKS5 mode requires a server that supports `UDP ASSOCIATE` and a reachable UDP relay. Use it for voice calls and games. HTTP mode blocks UDP, which can interrupt calls and QUIC connections.

**Check** asks a loopback proxy to connect to a temporary listener on this PC. For any other address it asks the proxy to connect to `1.1.1.1:443` without sending application data. A proxy policy may block that destination. Only **Check** requests this test connection. For SOCKS5 it also checks whether the server accepts `UDP ASSOCIATE`. Test a call or game to confirm that UDP packets can travel both ways.

**Login** saves credentials encrypted by Windows for your user profile. They apply only to the same proxy type, host and port. Switching from a hostname to its IP address uses a separate login.

> [!WARNING]
> easyproxy connects to the proxy without TLS. [SOCKS5 username and password](https://www.rfc-editor.org/rfc/rfc1929.html#section-3) and [HTTP Basic](https://www.rfc-editor.org/rfc/rfc7617.html#section-4) credentials can be read in transit. Use a protected network or an encrypted tunnel for a remote proxy.

## Manage applications

You can add, remove or toggle rules while routing is active. Apps without an enabled rule keep their normal route.

| Option under **Add** | When to use it |
| --- | --- |
| **Running processes** | Pick an open app to save its executable path. |
| **Choose .exe file…** | Select a specific installation while the app is closed. |
| **By process name** | Match every executable with that name under your Windows account, in any folder. |

To change a rule, open the app's **…** menu, select **Remove from list**, then add the app again. If updates move the executable to a new folder, choose **By process name** when adding it.

> [!IMPORTANT]
> Rules apply to new TCP connections and outgoing UDP packets. Existing direct TCP connections keep their route. Loopback traffic, unsupported packets and packets with unknown owners bypass the proxy. Open **Details** to check for unknown owners, blocked UDP packets and routing errors.

## Daily use

- **Monitor traffic** per app or use **Session traffic** for combined speeds and totals. Starting a new session resets the counters.
- **Close the window** to keep easyproxy running in the system tray. Click the icon to reopen it. Right-click to start or stop routing, or choose **Exit** to quit.
- **Customize the interface** in **Settings**. New profiles default to English. Existing profiles keep their saved language. You can also adjust the scale and switch between light, dark and system themes.

## Start with Windows

Automatic startup is off by default. In **Settings**, enable **Launch at Windows sign-in** and optionally **Start in the system tray**. Leave **Routing** set to **Off** for manual control.

For **automatic routing** without a UAC prompt at every sign-in, install the optional Windows service.

1. Stop routing and open **Settings**.
2. Under **Windows service**, click **Install** and approve the administrator prompt.
3. Once the service shows **Running**, set **Routing** to **On**.
4. Make sure the network and proxy are available at sign-in. easyproxy retries for up to 30 seconds.

> [!NOTE]
> **Upgrading from v0.1.1 or earlier?** Existing loopback addresses and saved logins carry over. If you installed the optional Windows service, stop routing and use **Settings → Windows service → Uninstall**, then **Install** from the new version. This updates the service for remote proxies.

<details>
<summary><strong>Command line</strong></summary>

From an elevated PowerShell window, use `--proxy host:port` and put IPv6 addresses in brackets. Replace the sample server with your own. The CLI examples use proxies without authentication. Use the GUI for saved logins.

```powershell
.\bin\easyproxy.exe route socks5 --proxy proxy.example.com:1080 --seconds 60 Discord.exe
.\bin\easyproxy.exe route http --proxy "[2001:db8::5]:3128" --seconds 60 chrome.exe
```

</details>

<details>
<summary><strong>Build from source</strong></summary>

Install the Rust MSVC toolchain and Visual Studio Build Tools with **Desktop development with C++**. From the repository root, run these commands in PowerShell.

```powershell
.\scripts\prepare.ps1
cargo build --release --locked --bins
.\target\release\easyproxy-gui.exe
```

The preparation script downloads and verifies WinDivert. The build produces the desktop app and the `easyproxy.exe` command-line utility.

</details>
