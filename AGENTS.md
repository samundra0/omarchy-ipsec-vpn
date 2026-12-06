# Swanlink — notes for AI agents

Swanlink is an Omarchy shell **bar plugin** (id `ipsec.panel`), plus a
**terminal app** (`tui/swanlink`, `install.sh`) for Arch, Debian/Ubuntu and the
RHEL family, both over the same `ipsecctl`. Formerly omarchy-ipsec-vpn: the
internal name `ipsec-vpn` (`APP` in ipsecctl) stays in every path, system file,
hold marker and export format so existing installs keep working; only
user-facing text, the `swanlink` command and the `.swanlink.json` export name
changed. It connects
to remote-access IPsec gateways through strongSwan (`swanctl`): IKEv1 PSK +
XAUTH, IKEv1 PSK only, or IKEv2 PSK + EAP-MSCHAPv2, with an optional one-time
code appended to the password. Vendor-neutral; FortiGate, Cisco, pfSense etc.
differ only in profile values (README "Gateway notes"). The reference
implementations are Omarchy's `panels/tailscale` and the author's `beam.cast`
(house style: recorded setup, exact uninstall). Read this before changing
anything.

## Layout

| Path | What it is |
|---|---|
| `manifest.json` | Plugin manifest (`omarchy plugin validate .`); setting `refreshSec` (bar poll interval, 5–600, default 30) |
| `Panel.qml` | Bar icon + panel UI. Talks to `ipsecctl` only through `Process`/`StdioCollector` and JSON |
| `ipsecctl` | Python 3, **stdlib only**. Every panel command prints one JSON object; `setup`/`uninstall` are human-readable |
| `i18n/en.json` | UI strings, read through `Commons.Translations` (`strings.t("key")`) |
| `system/ipsec-vpn-root` | Root helper (sh) run via pkexec / sudo; subcommand whitelist `status\|connect\|disconnect\|deploy\|service\|undeploy`, argv regex-validated |
| `system/io.github.samundra0.ipsecvpn.policy` | polkit action, `auth_admin`, annotates `org.freedesktop.policykit.exec.path` |
| `tests/test_ipsecctl.py` | Unit tests (`bin/test`) |
| `bin/install` / `bin/uninstall` | Install a checkout into the shell / undo setup and remove the plugin |
| `tui/swanlink` | Terminal app (Python curses, stdlib). A front end over `ipsecctl`'s JSON commands, like the panel; root via `sudo` (`IPSEC_VPN_ROOT=sudo`), asked for outside curses; any argument is passed to `ipsecctl` |
| `install.sh` | Non-Omarchy install: program to `~/.local/share/ipsec-vpn/app`, `~/.local/bin/swanlink` symlink; `uninstall` removes both when it runs from there |
| `extras/strongswan/build`, `build-deb`, `build-rpm`, `build-common.sh` | Rebuild the distro's strongSwan source package with `xauth-generic-otp.patch` (Arch also with IKEv1). Stage lines + compile counter on screen, everything else in `<build dir>/build.log`; build deps removed after |

## Distributions

`family_of()` maps `/etc/os-release` (ID, then ID_LIKE) to `arch`, `debian` or
`rhel`; `Distro` holds the paths and every package command (install, install
the rebuilt set, hold/unhold, restore the distro's build, remove, reverse
deps). Unknown families: setup refuses. Verified in containers:

| | strongSwan | IKEv1 | swanctl / plugins | hold |
|---|---|---|---|---|
| Arch | 6.1 | **no** (rebuilt) | `/etc/swanctl`, `/usr/lib/ipsec` | `IgnorePkg` |
| Debian 12, Ubuntu 22.04/24.04 | 5.9.x, split packages (`charon-systemd`, `strongswan-swanctl`, `libcharon-extauth-plugins` = xauth-generic, `libstrongswan-standard-plugins`) | yes | `/etc/swanctl`, `/usr/lib/ipsec` | `apt-mark hold` on every `+ipsecvpn1` package |
| EL9/EL10 (Alma, Rocky, CentOS Stream; EPEL) | 6.0.6, one package | yes | `/etc/strongswan/swanctl`, `/usr/lib64/strongswan` | `excludepkgs=strongswan*` in `/etc/dnf/dnf.conf` (skipped if it already has excludes) |

The Debian rebuild needs `fakeroot` as a normal user, and installs every
rebuilt package that is installed (they depend on each other's exact
version). Uninstall puts the archive build back with `apt-cache madison` +
`--allow-downgrades`, or `dnf distro-sync`. Setup's package-manager output
goes to `~/.local/state/ipsec-vpn/setup.log`; only the build prints. End to
end tests (install.sh → setup → doctor → load a profile → uninstall) ran in
systemd containers as a normal user with passwordless sudo.

## Runtime map

- `doctor`: strongSwan package, service, root helper, polkit policy, profile
  store, passwordless status (proved by running `sudo -n`, because
  `/etc/sudoers.d` is not readable by the user).
- `first-run`: the panel calls it on first load (Omarchy has no post-install
  hook); opens `setup` in a terminal once, marker in `~/.local/share/ipsec-vpn`.
- `setup`: one `sudo -v`, then each step; every step is recorded in
  `~/.local/share/ipsec-vpn/setup.json` as it completes (`packages`,
  `serviceEnabled`, `files`, `strongswanBuild`, `replaced` = the Arch
  version it replaced, `hold`, `unity`). `strongswan_features()` reads the
  installed build (IKEv1, the `#otp` patch, cisco_unity, IgnorePkg) from
  files, no root; missing pieces become steps: build + `pacman -U` via
  `extras/strongswan/build`, the marked `IgnorePkg` line, the
  `/etc/strongswan.d/ipsec-vpn.conf` drop-in, a restart. Package/service steps run only when needed, so a
  pre-existing strongSwan is never recorded as ours. The service step is
  `enable` then `restart`, never `enable --now`: a charon left running after
  its package was removed keeps the old build, and `charon_is_stale()`
  (process start vs. the pacman db entry) makes doctor fail and setup
  restart it. A rebuild over setup's own build keeps the record's
  `replaced`. The build prints makepkg's `==>` stages and a file counter;
  everything else goes to `<build dir>/build.log` (`VERBOSE=1` shows all).
- Connect failures: `explain_failure()` maps the swanctl log to a `reason`
  (`passwordRejected`, `codeRejected`, `pskRejected`, `noAnswer`, ...) that
  the panel shows as `errors.<reason>`; `FAILURE_MESSAGES` and `en.json`
  must stay equal (a test checks).
- `uninstall`: `uninstall_plan()` (pure, tested) turns the record into steps:
  tunnels down + configs unloaded (while the helper still exists), helper /
  policy / sudoers removed, service disabled only if recorded, packages
  removed only if recorded (`pacman -Rsu`, kept when required by others),
  profiles/state/record deleted, `omarchy plugin remove ipsec.panel`.
  `--dry-run`, `--yes`, `--keep-profiles`, `--all-packages`, `--terminal`.
- `connect [ID] [--user U] [--pass P] [--token T]`: preflight (no PSK → error
  before any password dialog), renders the profile into
  `~/.config/ipsec-vpn/swanctl.d/<id>.conf`, helper `connect` copies it to
  `/etc/swanctl/conf.d/ipsec-vpn-<id>.conf` (regular files only, no symlinks),
  `swanctl --load-all`, `--initiate`. Overrides are ephemeral. On failure
  `detail` is `summarize_error()` (cause lines only), `log` the full output.
- `status`: read-only, `sudo -n` only (never prompts); parses
  `swanctl --list-sas` in both raw and human form, pinned to the active id.

## Things that will bite you

- **swanctl discards a whole connection on any unknown key** (`unknown
  option: X, config discarded`). Check placement against `man 5 swanctl.conf`:
  `start_action`, `local_ts`, `esp_proposals`, `rekey_time` (child) are
  `children.<child>.*`; `aggressive`, `reauth_time`, `dpd_delay`, `vips`,
  `encap` are connection-level.
- **IKEv1 XAUTH needs `xauth_id`** in the `local-xauth` round; without it
  charon looks the secret up under the IKE identity and the login fails.
  Removing `local-xauth` entirely makes XAUTH never run.
- **IKEv2 user login is one EAP round** (`local { auth = eap-mschapv2 }`) and
  an `eap-<id>` secret; PSK + EAP rounds together are RFC 4739 multiple auth,
  which most gateways reject.
- **Never render IKEv1 `reauth_time = 0`.** It leaves the phase-1 proposal
  without a usable lifetime and a FortiGate silently ignores Main Mode
  ("peer not responding" with no reply at all). MFA profiles keep the real
  lifetime; the scheduled reauth then fails on the stale code, so expect a
  reconnect with a fresh code at the phase-1 lifetime.
- **One-time codes** are appended to the password (`otpMode: "append"`) or
  sent in the gateway's second XAuth round (`"round"`, see Open items).
- **The shell caches `Panel.qml` in memory.** Only `omarchy restart shell`
  loads QML changes (`bin/install` does it; `--no-restart` for `ipsecctl`-only
  changes). The shell refuses symlinked plugins, so installs are copies.
- **QML scoping**: instance ids inside a `component` are invisible at the call
  site and vice versa; ids of the panel `content` are invisible inside a
  separate `Component` (the editor). Map state through explicit properties.
  Delegate properties are `row.x`, never `root.x`.
- **A `Loader` keeps its last height after unloading**; bind
  `height: active && item ? item.implicitHeight : 0` and `visible: active`.
- **Layouts ignore `width`** on children; a `GridLayout` with `width:` set on
  items overflows the panel. Use plain `Column`s.
- **Status polling must never prompt**: any new read-only path must work with
  `sudo -n` and stay on the helper's whitelist.
- **Gateways may block your address** after repeated failed attempts: keep
  real connect tests to one or two.

## Testing without touching the real machine

`bin/test` (no network, no root). `ipsecctl` reads `XDG_CONFIG_HOME`,
`XDG_STATE_HOME` and `XDG_DATA_HOME`, so a sandbox is three env vars:

```sh
export XDG_CONFIG_HOME=$tmp/c XDG_STATE_HOME=$tmp/s XDG_DATA_HOME=$tmp/d
./ipsecctl save --json '{"name":"lab","gateway":"203.0.113.10","psk":"x"}'
./ipsecctl uninstall --dry-run
```

Use documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`) and made-up names in tests and docs, never a real gateway,
user or key. Do **not**, without the user asking: connect a real tunnel, run
`setup`/`uninstall` for real, or touch `/etc/swanctl/`.

## Conventions

- Keep `ipsecctl` stdlib-only and its panel-facing output JSON.
- New UI strings go in `i18n/en.json`; add a test for new `ipsecctl` logic.
- Run `bin/test` and `omarchy plugin validate .` before committing.
- Commit or push only when the user says so.
- Never commit `profiles.json`, staged `*.conf`, logs or anything with a key
  or password (`.gitignore` covers the usual names).

## Open items

- Certificate authentication (IKEv1 RSA, IKEv2 gateway certs) is not
  implemented.
- Mode-config DNS is applied by strongSwan's `resolve` plugin if loaded; the
  `dnsServer` field is stored but not rendered.
- `save --json` and `connect --pass/--token` put secrets on argv (visible in
  `ps` for the connect window). Accepted for a single-user desktop; stdin-based
  overrides are the follow-up.
- FortiGate + FortiToken over IKEv1 asks for the code in a **second XAuth
  round** (as XAUTH_PASSCODE or another XAUTH_USER_PASSWORD) after the
  password; stock strongSwan resends the password there and the login loops.
  Profiles with `otpMode: "round"` render the code as its own secret
  `xauth-<id>-otp { id = "<user>#otp" }`, which only a strongSwan with the
  xauth-generic patch (`extras/strongswan/xauth-generic-otp.patch`, pkgrel
  3.3) reads. Arch's strongswan 6.x is also built without IKEv1
  (`--enable-ikev1` is off by default since 6.0, and xauth-generic goes with
  it), so IKEv1 on Arch needs a rebuilt package anyway. Confirmed against a
  real FortiGate: the code request carries an X_MSG prompt ("Please enter the
  6 digit code ..."); a wrong password is re-asked *without* one. So the patch
  answers round 2 with the code only when prompted and otherwise logs
  "XAuth password rejected by the gateway" and fails; any round after the
  code logs "XAuth one-time code rejected by the gateway". setup detects the
  current patch by that string. Email/SMS codes (sent only after the
  password round) would need an interactive prompt instead.
- Only English strings ship.
