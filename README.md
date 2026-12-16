<h1 align="center">easyproxy</h1>

<p align="center">
  <strong>Choose which Windows apps use your local proxy.</strong><br>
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
    <img src=".github/assets/easyproxy-light.png" width="460" alt="The easyproxy window with a SOCKS5 proxy on port 10808, the Discord rule enabled and the Chrome rule disabled">
  </picture>
</p>

## Quick start

easyproxy is a Rust desktop app for **Windows 11 x64**. It routes traffic through a **proxy server running on the same PC** without changing each app's network settings.

This example uses SOCKS5 for Discord voice calls. For TCP-only apps, you can also use [HTTP CONNECT](#proxy-settings).

1. Open the [latest release](https://github.com/atomskz/easyproxy/releases/latest) and download the Windows x64 ZIP under **Assets**. Extract the entire archive, keeping `bin` and `vendor` together. WinDivert is included.
2. Open `bin\easyproxy-gui.exe`. To switch between English and Russian, click the gear in the top right and choose a language in the first row.
3. Under **Local proxy**, select **SOCKS5** and enter your server's port. Use **Login** if it requires credentials, then click **Check**.
4. Choose **Applications → Add → By process name**, enter `Discord.exe` and click **Save**. Leave Chrome off the list or disable its rule.
5. Click **Start** and approve the Windows prompt if asked. Once you see **Routing enabled**, restart Discord and join a voice channel.

Watch the counters next to `Discord.exe` to confirm that data is flowing through the proxy. The **green dot** means the process is running. The **blue switch** means its rule is enabled.

## Proxy settings

| Type | Default address and port | TCP | UDP |
| --- | --- | --- | --- |
| **SOCKS5** | `127.0.0.1:10808` | Routed | Routed via `UDP ASSOCIATE` |
| **HTTP** (CONNECT) | `127.0.0.1:10809` | Routed | Blocked for selected apps |

For voice calls and games, use **SOCKS5** with a server that supports `UDP ASSOCIATE`. In HTTP mode, blocking UDP can interrupt calls and QUIC connections.

Stop routing to change the proxy. Click the address field to switch between `127.0.0.1` and `::1`. Each proxy type remembers its own port.

Windows encrypts saved credentials for your user profile. easyproxy uses them only for the matching proxy type, address and port.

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
4. Make sure your local proxy also starts at sign-in. easyproxy waits up to 30 seconds for it to become available.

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
