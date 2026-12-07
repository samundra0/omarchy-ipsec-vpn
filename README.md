# Swanlink

IPsec VPN client for Linux, with two-factor login. Connect your Omarchy desktop to a company or home-lab **IPsec VPN** from a
button in the bar, or any Arch, Debian/Ubuntu or RHEL-family machine from a
terminal app ([below](#install)): the Linux equivalent of
FortiClient, Cisco VPN Client,
GlobalProtect's IPsec mode or the macOS "Cisco IPSec" VPN type. It is built on
[strongSwan](https://strongswan.org) (`swanctl`); the panel only draws what the
helper reports.

Swanlink was called *omarchy-ipsec-vpn* before; files on disk and in `/etc`
still use the old `ipsec-vpn` name, so machines set up earlier keep working.

- **Profiles**: as many gateways as you like; the active one is remembered.
- **One click** to connect or disconnect. The bar icon lights up while the
  tunnel is up; the panel shows the address you were given and traffic.
- **Asks for what it needs**: username, password and a **one-time code**
  (FortiToken, Google Authenticator, RSA, Duo passcode…) at connect time,
  so nothing has to be saved if you'd rather not. The code is either added to
  the password (most RADIUS/OTP servers) or sent when the gateway asks for it
  in a second prompt (FortiGate with FortiToken over IKEv1; see
  [IKEv1 on Arch](#ikev1-on-arch)).
- **Sets itself up**: one terminal, one password.
- **Uninstalls cleanly**, undoing exactly what setup changed.

## Which VPNs work

Remote-access ("dial-up", "road warrior", "mobile client") IPsec with:

| Login | Typical gateways |
|---|---|
| **IKEv1 + pre-shared key + XAUTH** (username/password) | FortiGate (FortiClient IPsec), Cisco ASA / IOS (EasyVPN, "Cisco IPSec"), SonicWall, Sophos, WatchGuard, Juniper, pfSense / OPNsense mobile clients, MikroTik |
| **IKEv1 + pre-shared key** only | the same, for tunnels without a user login |
| **IKEv2 + pre-shared key + EAP-MSCHAPv2** | strongSwan / pfSense / OPNsense / MikroTik IKEv2 servers that authenticate themselves with a PSK |

Two-factor setups that take the code **appended to the password** work
(that's how FortiGate, most RADIUS/OTP servers and Duo's passcode mode do it).

Not supported (yet): certificate login, IKEv2 with a gateway certificate,
L2TP/IPsec, site-to-site tunnels, SSL VPNs (FortiClient SSL, AnyConnect,
GlobalProtect SSL: use `openfortivpn` / `openconnect` for those).

## Install

Swanlink comes in two forms over the same engine: a **bar plugin** for
Omarchy, and a **terminal app** (`swanlink`) for any Arch, Debian/Ubuntu or
RHEL-family machine. Both run the same setup, which installs strongSwan,
rebuilds it with the two-factor patch where needed, and installs a small
root helper. Setup asks for your sudo password and records every change so
uninstall can undo it.

### Omarchy (bar plugin)

```sh
omarchy plugin add https://github.com/samundra0/swanlink --enable
```

A terminal opens by itself and runs setup; enter your password when it asks.
When it says **Ready**, you're done. If you closed it, open the VPN icon in the
bar and press **Run setup**, or run
`~/.config/omarchy/plugins/ipsec.panel/ipsecctl setup`.

From a clone: `bin/install`.

### Ubuntu / Debian

```sh
sudo apt install -y git python3
git clone https://github.com/samundra0/swanlink
cd swanlink && ./install.sh
```

Tested on Ubuntu 24.04; Debian 12, Ubuntu 22.04, Mint and Pop!_OS take the
same path. Setup installs strongSwan from the distribution, rebuilds its
source package with the two-factor patch (about 6 minutes) and holds it with
`apt-mark hold`.

### RHEL, AlmaLinux, Rocky, CentOS Stream, Fedora

```sh
sudo dnf install -y git python3
git clone https://github.com/samundra0/swanlink
cd swanlink && ./install.sh
```

Tested on AlmaLinux 9. Setup enables EPEL (not needed on Fedora) and
CRB/PowerTools for the build, rebuilds the strongSwan source RPM with the
two-factor patch (about 15 minutes on 4 cores) and holds it with
`excludepkgs=strongswan*` in `/etc/dnf/dnf.conf`. On RHEL itself, enable
CodeReady Builder first:
`sudo subscription-manager repos --enable codeready-builder-for-rhel-9-$(arch)-rpms`.

### Arch and derivatives (without Omarchy)

```sh
sudo pacman -S --needed git python
git clone https://github.com/samundra0/swanlink
cd swanlink && ./install.sh
```

Arch's strongSwan lacks IKEv1, so setup rebuilds it with IKEv1 and the patch
(a few minutes) and holds it with `IgnorePkg`; see [IKEv1 on Arch](#ikev1-on-arch).

### What `install.sh` does

It copies the program to `~/.local/share/ipsec-vpn/app`, puts the `swanlink`
command in `~/.local/bin` (add that to your `PATH` if it isn't there), and
offers to run setup (`./install.sh --no-setup` skips it; run `swanlink setup`
later). Setup detects the distribution from `/etc/os-release`. The terminal
shows one line per step and a file counter while compiling; package-manager
and compiler output goes to `~/.local/state/ipsec-vpn/setup.log` and is shown
only when a step fails. `swanlink doctor` checks the installation any time.

### Updating

- **Omarchy**, added with `omarchy plugin add`: `omarchy plugin update ipsec.panel`.
  Installed from a clone: `git pull && bin/install`.
- **Terminal app:** `cd swanlink && git pull && ./install.sh`.

If the panel or `swanlink doctor` then reports the root helper or polkit
policy as out of date, run setup again: it only refreshes those files, with
no rebuild. Profiles and saved logins are kept.

On Omarchy, the shell keeps running the panel it loaded until it restarts,
so after `plugin add` over an earlier install or `plugin update`, run
`omarchy restart shell`. From 0.3.0 the panel notices this itself and shows
a **Restart shell** button. If something setup installed is out of date
after an update, setup opens again by itself (once per version).

### What setup changes

| What | Where |
|---|---|
| strongSwan **with IKEv1 and the two-factor patch**, only if the installed one lacks them. Rebuilt from the distribution's own package; build tools are added for the build and removed after if you didn't have them | Arch: `extras/strongswan/build`, `pacman -U`. Debian/Ubuntu: `build-deb`, `apt-get install` of the `+ipsecvpn1` debs. RHEL family: `build-rpm`, `dnf install` of the `.ipsecvpn1` rpms |
| A hold so upgrades keep that build | Arch: `IgnorePkg = strongswan` in `/etc/pacman.conf`. Debian/Ubuntu: `apt-mark hold`. RHEL family: `excludepkgs=strongswan*` in `/etc/dnf/dnf.conf` (each a marked line) |
| Split tunnels: ask the gateway which networks go through the VPN | `cisco_unity = yes` in `/etc/strongswan.d/ipsec-vpn.conf` (RHEL family: `/etc/strongswan/strongswan.d/`) |
| strongSwan service, **only if it isn't enabled** | `systemctl enable strongswan`, then `systemctl restart strongswan` |
| Root helper (connect, disconnect, status; nothing else) | `/usr/local/libexec/ipsec-vpn/ipsec-vpn-root` |
| polkit policy, so the password prompt reads "Swanlink wants to…" | `/usr/share/polkit-1/actions/io.github.samundra0.ipsecvpn.policy` |
| sudoers entry: passwordless **status reads only**, so the bar can poll | `/etc/sudoers.d/ipsec-vpn` (checked with `visudo` first) |

Each change is recorded in `~/.local/share/ipsec-vpn/setup.json` as soon as it
is made, so uninstall can undo exactly those and nothing else.

## Use

### In the Omarchy bar

1. Click the VPN icon in the bar, then **Add profile**.
2. Fill in the **remote gateway** and **pre-shared key**. Under
   **Authentication (XAuth)** pick **Prompt on login** (asked each time),
   **Save login** (username and password stored) or **Disable** (pre-shared
   key only). Turn on **Two-factor** if your VPN wants a one-time code.
3. Open **Advanced Settings** if your gateway needs something other than the
   defaults (see [Gateway notes](#gateway-notes)). It is laid out like
   FortiClient's IPsec form: **VPN Settings** (IKE version, main/aggressive
   mode), **Phase 1** (IKE proposals, DH groups, key life, Local ID, dead peer
   detection, NAT traversal) and **Phase 2** (proposals, key life, PFS and its
   DH group), so values can be copied across field by field.
4. **Save**, then **Connect**. Approve the password prompt.

With several profiles, the list in the panel is the selector: click one (or
move to it with the arrows) and press **Connect**.

Right-click the bar icon to disconnect. Keyboard: arrows move between
profiles, Enter connects, Esc closes.

### In a terminal

Run `swanlink`:

```
 Swanlink
 ● Connected  office  10.212.134.7   ↓ 1.2 MB  ↑ 310 KB
 ──────────────────────────────────────────────────────────
  ● Office                   vpn.example.com           connected
    Lab                      192.0.2.10
 ──────────────────────────────────────────────────────────
 Enter connect/disconnect  n new  e edit  d delete  x export  i import  s status/setup  q quit
```

To add a VPN:

1. Press **n** (or **i** to import a profile file someone gave you, then
   **e** to edit it).
2. In the form, move with **↑/↓**, press **Enter** to type into a field, and
   **←/→** or **Space** to change a choice or switch. Fill in:
   - **Remote gateway** and **Pre-shared key**.
   - **Login (XAuth / EAP)**: *Prompt on login* (asked each time), *Save
     login* (username and password stored, 0600) or *Disable* (key only).
   - **Two-factor (one-time code)** if the VPN wants a code, and **Send the
     code**: *Second prompt* (FortiGate with FortiToken or Google
     Authenticator on IKEv1) or *After password* (most RADIUS/OTP servers).
   - The **VPN settings**, **Phase 1** and **Phase 2** sections only if your
     gateway differs from the defaults (see [Gateway notes](#gateway-notes)).
   - **Send all traffic through the VPN**: turn it off for a split tunnel;
     leave **Networks through the VPN** empty to take the gateway's list, or
     list networks yourself (`10.0.0.0/8, 192.168.10.0/24`).
3. **Ctrl-S** (or **F2**) saves; **Esc** leaves without saving.
4. Select the profile and press **Enter** to connect. It asks for your
   username and password (unless saved), the code from your phone, and your
   sudo password when needed. **Enter** again disconnects.

Other keys: **d** deletes, **x** exports to `~/Downloads`, **s** shows the
installation's state and runs setup or uninstall, **q** quits.

`swanlink setup`, `swanlink doctor`, `swanlink status`, `swanlink uninstall`
and the other `ipsecctl` commands work from the shell too.

### Sharing a profile

- **Export** (in a profile's editor) saves its settings to
  `~/Downloads/<name>.swanlink.json`. The file never contains the pre-shared
  key, username, password or one-time-code secret, so it is safe to pass
  around; hand out the key separately.
- **Import** (the file icon next to **+**) opens a file picker. The imported
  profile gets a new name if one is taken. Open it with the gear icon and
  enter the pre-shared key (and login, if you save it) before connecting.

In the terminal app: **x** exports the selected profile and **i** imports
(type the path; it starts in `~/Downloads/`). From a shell: `swanlink export
<id>` and `swanlink import <file>` (on Omarchy,
`~/.config/omarchy/plugins/ipsec.panel/ipsecctl export <id>` and `... import <file>`).

### IKEv1 on Arch

strongSwan 6.x leaves IKEv1 out unless it is built with `--enable-ikev1`, and
Arch's package is built without it (`journalctl -u strongswan` then says
`IKE version 1 not supported`). IKEv2 profiles work with the stock package.
For IKEv1 gateways, rebuild Arch's `strongswan` package with `--enable-ikev1`
(which brings `xauth-generic` back) and hold it with `IgnorePkg = strongswan`.
The **Second prompt** two-factor mode additionally needs xauth-generic to read
the code from a separate `<user>#otp` secret, which stock strongSwan does not
do; it is a small patch to `src/libcharon/plugins/xauth_generic/xauth_generic.c`.
The patch also stops at once when the gateway asks again instead of accepting
(a wrong password or code), so the panel says so instead of waiting.
**Setup does all of this for you** when the installed strongSwan lacks IKEv1
or the patch: it rebuilds Arch's own package with `extras/strongswan/build`
(a few minutes; its build dependencies are removed again; the terminal shows
the build's stages, and the compiler output goes to
`~/.local/share/ipsec-vpn/strongswan-build/build.log`), installs it,
holds it, and enables split tunnels (below). Each change is recorded, and
uninstall reverses it: the hold and the setting go, and Arch's `strongswan`
is reinstalled.

Gateways that only allow some networks through the VPN (split tunnel) send
that list in Cisco Unity attributes, as FortiClient expects. strongSwan only
asks for it with `cisco_unity = yes`, which setup puts in
`/etc/strongswan.d/ipsec-vpn.conf`; it
then narrows the tunnel to those networks and routes nothing else through it.

### Gateway notes

Defaults: IKEv1 main mode, AES-256/128 with SHA-256, DH group 14
(`modp2048`), PFS on, NAT-T on, the gateway assigns your address (mode config),
all traffic through the tunnel. Match these to the gateway's phase 1 / phase 2
settings in **Advanced Settings**:

| Gateway | Usually needs |
|---|---|
| FortiGate | DH group from the tunnel's phase 1 (FortiClient profiles are often `modp1536` = group 5). **Aggressive mode** if the tunnel has a peer ID; put that ID in **Local ID** (Phase 1). Two-factor with **Send the code: Second prompt** for FortiToken on IKEv1. |
| Cisco ASA / IOS (EasyVPN) | **Aggressive mode**; **Local ID** = the group name, **Pre-shared key** = the group password. Often `aes256-sha1`, `modp1024` on older boxes. |
| pfSense / OPNsense (IKEv1 mobile) | Whatever the Mobile Clients phase 1 says; main mode with XAUTH by default. |
| IKEv2 servers | Turn on **IKEv2**; the PSK must be the one the server authenticates with. |

**Split tunnel**: turn off *Route everything through the tunnel* and list the
networks (`10.0.0.0/8, 192.168.10.0/24`).

## Troubleshooting

When a connect fails, the panel says why in one sentence when it recognizes
the cause, and shows strongSwan's own lines otherwise. The full output of the
last action is in `~/.local/state/ipsec-vpn/last-action.log`; live detail
with `sudo journalctl -fu strongswan`.

| Panel says | Meaning |
|---|---|
| The gateway rejected your username or password | The gateway asked for the password again. With two-factor in **Added to password** mode, the code may be the wrong part. |
| The gateway rejected the one-time code | The password was accepted; the code was wrong or expired. Wait for the next one. |
| The gateway rejected the pre-shared key (or the Local ID) | The gateway went silent or refused right after the key exchange. Or it wants aggressive mode. |
| The gateway didn't accept the encryption settings | Phase 1 or 2 algorithms or DH group don't match: fix them in **Advanced Settings**. |
| No answer from the gateway | Gateway unreachable, UDP 500/4500 blocked, or a wrong gateway address. |
| strongSwan is still running an older build | The package changed but the service wasn't restarted. Run setup, or `sudo systemctl restart strongswan`. |

Several failed attempts in a row can get your address temporarily blocked by
the gateway.

## State and secrets

- `~/.config/ipsec-vpn/profiles.json` (0600): profiles, including the
  pre-shared key and any saved password.
- `~/.config/ipsec-vpn/swanctl.d/` (0600): the strongSwan configs, written at
  connect.
- `/etc/swanctl/conf.d/ipsec-vpn-<id>.conf` (0600, root): the loaded copies.
  Only files with this prefix are ever touched, so other strongSwan tunnels
  on the machine are left alone.

## Uninstall

**Terminal app:** `swanlink uninstall` (or **s**, then **u**, in the app).
It lists every step and asks first; `--dry-run` only shows them. It undoes
what setup did on that distribution (the `apt-mark` or `excludepkgs` hold,
the rebuilt packages go back to the distribution's own, EPEL if setup added
it) and removes the app and the `swanlink` command.

**Omarchy:** **Uninstall…** at the bottom of the panel opens a terminal that lists every
step and asks first. Or:

```sh
~/.config/omarchy/plugins/ipsec.panel/bin/uninstall --dry-run   # just show the steps
~/.config/omarchy/plugins/ipsec.panel/bin/uninstall
```

It disconnects and unloads this plugin's tunnels, removes the root helper,
polkit policy and sudoers entry, removes the split-tunnel file and the
pacman hold, puts Arch's own strongSwan back if setup replaced it, turns the
strongSwan service off **only if setup turned it on**, removes strongSwan
**only if setup installed it** (with `pacman -Rsu`, and never when another
package needs it), deletes logs and the setup record, asks whether to keep
your profiles, and removes the plugin from the bar.

Use this (or the button), not `omarchy plugin remove ipsec.panel`: Omarchy's
remove only deletes the plugin folder and cannot undo what setup changed.

`--keep-profiles` keeps `~/.config/ipsec-vpn`; `--all-packages` also removes
a strongSwan you had installed before.

## Development

```sh
bin/test                      # unit tests, no network, no root
omarchy plugin validate .
bin/install                   # copy into the shell and restart it
```

`ipsecctl` is Python 3, standard library only. See `AGENTS.md` for the
architecture and the traps.

## License

MIT.
