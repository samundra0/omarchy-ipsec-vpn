# IPsec VPN for Omarchy

Connect your Omarchy desktop to a company or home-lab **IPsec VPN** from a
button in the bar: the Linux equivalent of FortiClient, Cisco VPN Client,
GlobalProtect's IPsec mode or the macOS "Cisco IPSec" VPN type. It is built on
[strongSwan](https://strongswan.org) (`swanctl`); the panel only draws what the
helper reports.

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

```sh
omarchy plugin add https://github.com/samundra0/omarchy-ipsec-vpn --enable
```

A terminal opens by itself and runs setup; enter your password when it asks.
When it says **Ready**, you're done. If you closed it, open the VPN icon in the
bar and press **Run setup**, or run
`~/.config/omarchy/plugins/ipsec.panel/ipsecctl setup`.

From a clone: `bin/install`.

### What setup changes

| What | Where |
|---|---|
| strongSwan **with IKEv1 and the two-factor patch**, only if the installed one lacks them (Arch's lacks IKEv1). Built from Arch's own package in a few minutes; `base-devel` and `git` are added for the build and removed after if you didn't have them | `extras/strongswan/build`, then `pacman -U` |
| A hold so upgrades keep that build | `IgnorePkg = strongswan` in `/etc/pacman.conf` (marked line) |
| Split tunnels: ask the gateway which networks go through the VPN | `cisco_unity = yes` in `/etc/strongswan.d/ipsec-vpn.conf` |
| strongSwan service, **only if it isn't enabled** | `systemctl enable strongswan`, then `systemctl restart strongswan` |
| Root helper (connect, disconnect, status; nothing else) | `/usr/local/libexec/ipsec-vpn/ipsec-vpn-root` |
| polkit policy, so the password prompt reads "IPsec VPN wants to…" | `/usr/share/polkit-1/actions/io.github.samundra0.ipsecvpn.policy` |
| sudoers entry: passwordless **status reads only**, so the bar can poll | `/etc/sudoers.d/ipsec-vpn` (checked with `visudo` first) |

Each change is recorded in `~/.local/share/ipsec-vpn/setup.json` as soon as it
is made, so uninstall can undo exactly those and nothing else.

## Use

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

### Sharing a profile

- **Export** (in a profile's editor) saves its settings to
  `~/Downloads/<name>.ipsecvpn.json`. The file never contains the pre-shared
  key, username, password or one-time-code secret, so it is safe to pass
  around; hand out the key separately.
- **Import** (the file icon next to **+**) opens a file picker. The imported
  profile gets a new name if one is taken. Open it with the gear icon and
  enter the pre-shared key (and login, if you save it) before connecting.

From a terminal: `~/.config/omarchy/plugins/ipsec.panel/ipsecctl export <id>`
and `... import <file>`.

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

**Uninstall…** at the bottom of the panel opens a terminal that lists every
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
