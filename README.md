# VPN Warden

VPN Warden keeps Windows VPN connections up. A small service running as **SYSTEM** owns the
connections, so they survive user logon and logoff, and it redials them whenever they drop. You
manage it with a native GUI, a console UI, or a command line tool.

Built for servers and shared machines where "somebody must be logged on to keep the VPN alive"
is not acceptable. Supports PPTP, L2TP/IPsec, SSTP and IKEv2 through the built-in Windows RAS stack
(no extra drivers). Windows 10 / Server 2016 or newer.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/main-dark.png">
  <img alt="Main window" src="screenshots/main-light.png">
</picture>

Light and dark themes: [light](screenshots/main-light.png), [dark](screenshots/main-dark.png).

## Features

- **Desired-state service.** You say which VPN should be up; the service makes it so and keeps it
  so, with back-off between attempts. Tunnels stay up while the service is restarted or upgraded.
- **Failover.** Several profiles in a priority order; when the active one stops carrying traffic the
  next one is used.
- **Connectivity check through the tunnel.** ICMP probes are routed through the VPN (per-profile
  target), so "the tunnel is up but there is no internet" is noticed, not only "the line dropped".
- **Mail alerts** over SMTP when a connection is lost or restored.
- **Per-profile DNS**, default-gateway choice, and presets for new profiles.
- **Passwords encrypted** at rest (DPAPI, machine scope) and never written to logs.
- **GUI** (light/dark), **console UI** (`vpntui`, works over SSH and old consoles) and **CLI** (`vpnctl`).
- **Translations are plain files.** Interface texts are English in the code; other languages are
  `.po` files in the `lang` folder next to the program. Add one without rebuilding anything
  (see [Translating](#translating)). Russian and Ukrainian are included.

| | |
|---|---|
| ![Profile](screenshots/profile-edit.png) | ![Settings](screenshots/settings-light.png) |

## Install

Download `VpnWarden-<version>.msi` from the releases page and run it as administrator, or silently:

```powershell
msiexec /i VpnWarden-0.1.24.msi /qn
```

Optional properties: `UILANG=<code>` (default interface language of this machine; otherwise the
Windows language is used) and `PRESETS=C:\path\file.ini`.

Uninstall from *Apps & features*, or `msiexec /x VpnWarden-0.1.24.msi /qn`. Add `PURGE_DATA=1` to
also delete `%ProgramData%\VpnWarden` (profiles, encrypted passwords, logs). Without it the data
stays, so a reinstall finds the profiles again.

### Presets for several machines

Put a file named `VpnWarden.ini` **next to the MSI**: DNS servers, ping target, failover, mail
settings and language are written into the machine's configuration at install time. See
[`installer/VpnWarden.ini.sample`](installer/VpnWarden.ini.sample). The real file may hold a mail
password: keep it out of public places (it is in `.gitignore`).

## Where things live

| What | Where |
|---|---|
| Service, profiles, encrypted passwords, logs | `%ProgramData%\VpnWarden` (SYSTEM and Administrators only) |
| Machine default language | `%ProgramData%\VpnWarden\ui.ini` |
| A user's theme and language | `%APPDATA%\VpnWarden\user.ini` |
| Translations | `<install dir>\lang\*.po` |
| Connections | the machine-wide RAS phonebook (`rasphone.pbk`); only entries made by VPN Warden are touched |

## Command line

```
vpnctl list                          profiles
vpnctl status                        the engine state as JSON
vpnctl connect <profile> / disconnect
vpnctl add / remove / rename / move  manage profiles
vpnctl auto <profile> on|off         include a profile in automatic switching
vpnctl failover, monitor, mail       failover, connectivity check and mail alert settings
vpnd lang <code>                     default interface language of the machine
```

Run `vpnctl --help` for the full list.

## Translating

1. Copy `lang\uk.po` to `lang\<code>.po` (for example `de.po`) in the install folder.
2. Translate the `msgstr` lines; `msgid` is the English text and must stay unchanged.
3. The new language appears in the GUI language list; no rebuild, no restart of the service needed.

Pull requests with new `.po` files are very welcome.

## Building

Rust (MSVC toolchain) on Windows. The release executables are linked with a static C runtime.

```
installer\build-release.cmd        :: cargo build --release --workspace
installer\build-msi.cmd 0.1.24     :: WiX Toolset 3 required
```

`cargo test` runs the unit tests.

## Security notes

- The service runs as SYSTEM and takes its commands over a local named pipe (`\\.\pipe\vpnd`);
  a non-administrator is refused ("Access denied: run as administrator").
- Stored passwords are protected with DPAPI in machine scope: they cannot be read on another
  computer, but any administrator of this machine can decrypt them.
- Please report security problems privately (GitHub *Security → Report a vulnerability*).
- PPTP is considered weak; use it only when the other end gives you no choice.

## License

[GNU General Public License v3.0 only](LICENSE). Third-party components: [THIRD-PARTY.md](THIRD-PARTY.md).
