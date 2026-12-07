#!/usr/bin/env python3
"""Unit tests for the pure-Python core of ipsecctl (run with bin/test).

Covers the logic that must be right without a live strongSwan: profile
normalization, swanctl config rendering, and parsing `swanctl --list-sas
--raw` output.
"""
import importlib.machinery
import importlib.util
import io
import json
import contextlib
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_ctl(config_home, state_home):
    """Import ipsecctl with the XDG dirs pointed at a sandbox.

    The module computes its path constants at import time, so each test
    that touches the store gets a fresh module.
    """
    os.environ["XDG_CONFIG_HOME"] = config_home
    os.environ["XDG_STATE_HOME"] = state_home
    os.environ["XDG_DATA_HOME"] = os.path.join(os.path.dirname(state_home), "data")
    name = f"ipsecctl_{abs(hash((config_home, state_home)))}"
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, os.path.join(ROOT, "ipsecctl")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BASE = {
    "id": "corp",
    "name": "Corp",
    "gateway": "203.0.113.10",
    "localId": "branch",
    "psk": "secret-psk",
    "user": "alice",
    "pass": "pw",
    "token": "",
    "ike": 1,
    "dh": "modp2048",
    "phase1": ["aes128-sha256", "aes256-sha256"],
    "esp": ["aes128-sha256", "aes256-sha256"],
    "pfs": True,
    "natT": True,
    "modeCfg": True,
    "fullTunnel": True,
    "remoteNets": [],
    "dnsServer": "",
    "rekeyIke": 86400,
    "rekeyEsp": 43200,
    "dpdDelay": 300,
}


class Normalize(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctl = load_ctl(os.path.join(cls.tmp.name, "c"), os.path.join(cls.tmp.name, "s"))

    def test_derives_id_from_name(self):
        p = dict(BASE, id="", name="Head Office VPN", gateway="203.0.113.10")
        self.assertEqual(self.ctl.normalize_profile(p)["id"], "head-office-vpn")

    def test_derives_id_from_gateway(self):
        p = dict(BASE, id="", name="", gateway="203.0.113.10")
        self.assertEqual(self.ctl.normalize_profile(p)["id"], "203-0-113-10")

    def test_rejects_bad_gateway(self):
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, gateway="203.0.113.10 extra"))

    def test_rejects_bad_dh_group(self):
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, gateway="203.0.113.10",
                                            dh="modp"))

    def test_defaults_are_generic_remote_access(self):
        # A profile made from scratch: IKEv1 main mode, DH 14, PFS, NAT-T,
        # mode config, full tunnel; vendor specifics are opt-in.
        p = self.ctl.normalize_profile({"gateway": "203.0.113.10"})
        self.assertEqual(p["dh"], ["modp2048"])
        self.assertEqual(p["ike"], 1)
        self.assertFalse(p["aggressive"])
        self.assertTrue(p["pfs"])
        self.assertTrue(p["natT"])
        self.assertTrue(p["modeCfg"])
        self.assertTrue(p["fullTunnel"])
        self.assertEqual(p["rekeyIke"], 86400)

    def test_rejects_bad_proposal(self):
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, phase1=["aes256-sha256; rm"]))

    def test_proposals_are_lowercased(self):
        p = self.ctl.normalize_profile(dict(BASE, esp=["AES256-SHA1"]))
        self.assertEqual(p["esp"], ["aes256-sha1"])

    def test_old_single_dh_becomes_list_and_pfs_follows_it(self):
        p = self.ctl.normalize_profile(dict(BASE, dh="modp1536"))
        self.assertEqual(p["dh"], ["modp1536"])
        self.assertEqual(p["pfsDh"], "modp1536")

    def test_dh_list_is_deduplicated_and_validated(self):
        p = self.ctl.normalize_profile(dict(BASE, dh=["MODP1536", "modp1536", "ecp256"]))
        self.assertEqual(p["dh"], ["modp1536", "ecp256"])
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, dh=[]))
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, dh=["modp1536", "x; rm"]))

    def test_xauth_mode_is_derived_for_old_profiles(self):
        self.assertEqual(self.ctl.normalize_profile(BASE)["xauth"], "save")
        self.assertEqual(self.ctl.normalize_profile(dict(BASE, **{"pass": ""}))["xauth"], "prompt")
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, xauth="maybe"))

    def test_dpd_zero_means_off_but_lifetimes_stay_positive(self):
        self.assertEqual(self.ctl.normalize_profile(dict(BASE, dpdDelay=0))["dpdDelay"], 0)
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, dpdDelay=-1))
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, rekeyEsp=0))


class Render(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctl = load_ctl(os.path.join(cls.tmp.name, "c"), os.path.join(cls.tmp.name, "s"))

    def test_pfs_on_uses_dh_esp_proposals(self):
        # PFS on: each ESP base carries the DH group (FortiOS PFS=modp2048);
        # a mixed DH+none list only adds proposals a FortiGate never picks.
        text = self.ctl.render_profile(dict(BASE, pfs=True))
        self.assertIn("esp_proposals = aes128-sha256-modp2048, aes256-sha256-modp2048", text)
        self.assertNotIn("aes128-sha256-none", text)
        # Phase 1 always carries the DH group.
        self.assertIn("proposals = aes128-sha256-modp2048, aes256-sha256-modp2048", text)

    def test_no_pfs_has_no_dh_group_in_esp(self):
        text = self.ctl.render_profile(dict(BASE, pfs=False))
        self.assertIn("esp_proposals = aes128-sha256-none, aes256-sha256-none", text)
        # The IKE phase 1 still negotiates a DH group.
        self.assertIn("proposals = aes128-sha256-modp2048, aes256-sha256-modp2048", text)

    def test_ikev1_xauth_layout_matches_strongswan(self):
        text = self.ctl.render_profile(BASE)
        self.assertIn("version = 1", text)
        # Auth blocks are flat siblings, per strongSwan's test-suite configs.
        # xauth_id pins the XAUTH exchange to the user: without it charon
        # (ikev1/tasks/xauth.c) would look up the XAUTH secret under the
        # IKE identity (branch here) and the login fails.
        self.assertIn("local-xauth {\n      auth = xauth\n"
                      "      xauth_id = alice\n    }", text)
        self.assertIn("id = branch", text)
        # Secrets: safe words render bare; _q() is the single quoting rule.
        self.assertIn("    secret = secret-psk", text)
        self.assertIn("xauth-corp {", text)
        # Connection-level attributes.
        self.assertIn("dpd_delay = 300", text)
        # IKEv1 phase-1 lifetime is reauthentication, not key rekeying.
        self.assertIn("reauth_time = 86400", text)
        # No mode_cfg key in swanctl.conf; vips alone requests the address.
        self.assertNotIn("mode_cfg", text)
        self.assertIn("vips = 0.0.0.0", text)
        self.assertNotIn("main_mode", text)
        # Mode-config client: local selection is dynamic.
        self.assertIn("local_ts = dynamic", text)

    def test_ike_secret_omits_id_without_localid(self):
        # No localId: the connection's local identity is our own address,
        # so the ike secret carries no id and applies to every identity
        # of the connection (upstream xauth-psk test's ike-group secret).
        text = self.ctl.render_profile(dict(BASE, localId=""))
        ike = text.split("ike-corp {")[1].split("}")[0]
        self.assertNotIn("id = ", ike)
        psk = text.split("local-psk {")[1].split("}")[0]
        self.assertNotIn("id = ", psk)

    def test_ikev2_uses_rekey_time(self):
        p = dict(BASE, ike=2, user="u", phase1=["aes256-sha256"], esp=["aes256-sha256"])
        p["pass"] = "p"
        text = self.ctl.render_profile(p)
        self.assertIn("rekey_time = 86400", text)
        self.assertNotIn("reauth_time", text)

    def test_mfa_token_is_appended_to_xauth_secret(self):
        # FortiGate takes the last six digits of the XAUTH secret as the
        # FortiToken code and the remainder as the password, so the code
        # is appended with no separator (Fortinet tip 180854).
        text = self.ctl.render_profile(dict(BASE, token="123456"))
        # pw123456 is a safe word (alnum), so swanctl renders it bare.
        self.assertIn("secret = pw123456", text)
        self.assertNotIn("secret = \"pw 123456\"", text)

    def test_no_token_no_dangling_space(self):
        text = self.ctl.render_profile(BASE)
        self.assertIn("    secret = pw\n", text)

    def test_mfa_keeps_the_real_ikev1_lifetime(self):
        # reauth_time = 0 made a FortiGate ignore Main Mode entirely: the
        # phase-1 proposal must always carry the profile's lifetime.
        text = self.ctl.render_profile(dict(BASE, mfa=True))
        self.assertIn("reauth_time = 86400", text)
        self.assertNotIn("reauth_time = 0", text)

    def test_no_mfa_keeps_scheduled_reauth(self):
        text = self.ctl.render_profile(BASE)
        self.assertIn("reauth_time = 86400", text)

    def test_password_trailing_space_is_preserved(self):
        # A trailing space in the XAUTH password is intentional; the
        # quoted swanctl value keeps it (no .strip() anywhere).
        p = dict(BASE)
        p["pass"] = "pw "
        text = self.ctl.render_profile(p)
        self.assertIn('secret = "pw "', text)

    def test_start_action_is_a_child_option(self):
        # swanctl.conf(5) only knows children.<child>.start_action; at
        # connection level swanctl logs "unknown option: start_action,
        # config discarded" and the tunnel cannot load (seen live).
        text = self.ctl.render_profile(BASE)
        conn_level = text.split("children {")[0]
        self.assertNotIn("start_action", conn_level)
        child = text.split("children {")[1]
        self.assertIn("        start_action = none\n", child)

    def test_aggressive_mode(self):
        text = self.ctl.render_profile(dict(BASE, aggressive=True))
        self.assertIn("    aggressive = yes\n", text)
        self.assertNotIn("aggressive", self.ctl.render_profile(BASE))

    def test_aggressive_ignored_for_ikev2(self):
        p = dict(BASE, ike=2, aggressive=True)
        self.assertNotIn("aggressive", self.ctl.render_profile(p))

    def test_ikev2_single_eap_round_and_eap_secret(self):
        # IKEv2 clients authenticate with one EAP round; a PSK round in
        # front of it would be RFC 4739 multiple auth, which most
        # gateways reject. The password lives in an eap- secret.
        text = self.ctl.render_profile(dict(BASE, ike=2))
        self.assertIn("auth = eap-mschapv2", text)
        self.assertIn("eap_id = alice", text)
        self.assertNotIn("local-psk", text)
        self.assertNotIn("xauth", text)
        self.assertIn("  eap-corp {\n    id = alice\n    secret = pw\n", text)
        # The gateway still authenticates with the PSK.
        self.assertIn("ike-corp {", text)

    def test_several_phase1_groups_and_separate_pfs_group(self):
        # FortiClient-style: phase 1 offers DH 5 and 14, phase 2 uses 5.
        text = self.ctl.render_profile(dict(BASE, dh=["modp1536", "modp2048"],
                                            pfsDh="modp1536"))
        self.assertIn("proposals = aes128-sha256-modp1536-modp2048, "
                      "aes256-sha256-modp1536-modp2048", text)
        self.assertIn("esp_proposals = aes128-sha256-modp1536, "
                      "aes256-sha256-modp1536", text)

    def test_xauth_disabled_is_psk_only_even_with_stored_user(self):
        text = self.ctl.render_profile(dict(BASE, xauth="disable"))
        self.assertNotIn("xauth", text)
        self.assertIn("local-psk {", text)

    def test_dpd_off_renders_zero(self):
        self.assertIn("dpd_delay = 0", self.ctl.render_profile(dict(BASE, dpdDelay=0)))

    def test_otp_round_mode_keeps_password_and_adds_otp_secret(self):
        text = self.ctl.render_profile(dict(BASE, token="123456", otpMode="round"))
        self.assertIn('xauth-corp {\n    id = alice\n    secret = pw\n  }', text)
        self.assertIn('xauth-corp-otp {\n    id = "alice#otp"\n    secret = 123456\n  }', text)

    def test_otp_append_mode_is_the_default(self):
        p = self.ctl.normalize_profile(dict(BASE, token="123456"))
        self.assertEqual(p["otpMode"], "append")
        text = self.ctl.render_profile(p)
        self.assertIn('secret = pw123456', text)
        self.assertNotIn("#otp", text)

    def test_otp_round_mode_is_ikev1_only(self):
        text = self.ctl.render_profile(dict(BASE, ike=2, token="123456", otpMode="round"))
        self.assertIn('secret = pw123456', text)
        self.assertNotIn("#otp", text)

    def test_rejects_unknown_otp_mode(self):
        with self.assertRaises(SystemExit):
            self.ctl.normalize_profile(dict(BASE, otpMode="sms"))

    def test_ikev2_without_user_is_psk_only(self):
        text = self.ctl.render_profile(dict(BASE, ike=2, user=""))
        self.assertIn("local-psk {", text)
        self.assertNotIn("eap", text)


class SetupAndUninstall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctl = load_ctl(os.path.join(cls.tmp.name, "c"), os.path.join(cls.tmp.name, "s"))

    DONE = {"ikev1": True, "otp": True, "unity": True, "hold": True}

    def keys(self, installed, enabled, features):
        return [k for k, _, _ in self.ctl.setup_steps(
            installed, enabled, "alice", "/home/alice", features=features)]

    def test_setup_skips_what_is_already_there(self):
        self.assertEqual(self.keys(True, True, self.DONE), ["files"] * 3)

    def test_setup_on_a_fresh_machine_builds_holds_and_enables(self):
        keys = self.keys(False, False, None)
        self.assertEqual(keys[:4], ["package", "hold", "unity", "service"])
        cmd = self.ctl.setup_steps(False, False, "alice", "/home/alice")[0][2]
        self.assertIn("extras/strongswan/build", cmd)
        self.assertIn("pacman -U --noconfirm", cmd)
        # The debug package is not installed.
        self.assertIn("strongswan-[0-9]*-x86_64.pkg.tar.zst", cmd)

    def test_service_step_restarts_a_stale_daemon(self):
        # A charon still running after its package was removed must be
        # replaced; `enable --now` would leave the old build running.
        steps = self.ctl.setup_steps(False, False, "alice", "/home/alice")
        cmd = dict((k, c) for k, _, c in steps)["service"]
        self.assertIn("systemctl restart strongswan", cmd)
        self.assertNotIn("--now", cmd)

    def test_a_stale_daemon_is_restarted(self):
        keys = [k for k, _, _ in self.ctl.setup_steps(
            True, True, "alice", "/home/alice", features=self.DONE, stale=True)]
        self.assertIn("restart", keys)
        self.assertNotIn("restart", self.keys(True, True, self.DONE))

    def test_build_tools_are_added_for_the_build_and_removed_after(self):
        cmd = self.ctl.setup_steps(False, False, "alice", "/home/alice",
                                   missing_tools=["base-devel", "git"])[0][2]
        self.assertTrue(cmd.startswith(
            "{ sudo pacman -S --needed --asdeps --noconfirm base-devel git; } >>"))
        self.assertIn(" 2>&1 && (", cmd)
        # Removed even when the build fails, and the build's status is kept.
        self.assertIn("; rc=$?; { sudo pacman -Rns --noconfirm base-devel git; } >>", cmd)
        self.assertTrue(cmd.endswith(" 2>&1; [ $rc -eq 0 ]"))
        # The rebuilt package is installed only after a build that worked.
        self.assertIn("Installing the rebuilt packages' && ( sudo pacman -U", cmd)
        plain = self.ctl.setup_steps(False, False, "alice", "/home/alice")[0][2]
        self.assertNotIn("base-devel", plain)

    def test_setup_replaces_archs_build_without_ikev1(self):
        stock = {"ikev1": False, "otp": False, "unity": False, "hold": False}
        self.assertEqual(self.keys(True, True, stock)[:4],
                         ["build", "hold", "unity", "restart"])
        # IKEv1 without the two-factor patch is rebuilt too.
        self.assertIn("build", self.keys(True, True, dict(self.DONE, otp=False)))

    def test_setup_only_adds_the_missing_settings(self):
        self.assertEqual(self.keys(True, True, dict(self.DONE, unity=False))[:2],
                         ["unity", "restart"])
        self.assertEqual(self.keys(True, True, dict(self.DONE, hold=False))[:2],
                         ["hold", "files"])

    def test_uninstall_reverses_build_hold_and_unity(self):
        steps = self.plan({"files": True, "hold": True, "unity": True,
                           "strongswanBuild": True, "replaced": "6.1.0-3"})
        text = [d + " :: " + (c or "") for d, c in steps]
        joined = "\n".join(text)
        self.assertIn("rm -f /etc/strongswan.d/ipsec-vpn.conf", joined)
        self.assertIn("Release the strongSwan hold", joined)
        self.assertIn("Reinstall Arch's strongSwan (setup replaced 6.1.0-3", joined)
        # The hold goes before the reinstall, or pacman would skip it.
        idx = lambda needle: next(i for i, t in enumerate(text) if needle in t)
        self.assertLess(idx("Release the strongSwan hold"), idx("Reinstall Arch's"))

    def test_uninstall_of_a_built_fresh_install_removes_instead(self):
        steps = self.plan({"packages": ["strongswan"], "strongswanBuild": True,
                           "hold": True, "files": True})
        joined = "\n".join(d + " :: " + (c or "") for d, c in steps)
        self.assertNotIn("Reinstall", joined)
        self.assertIn("pacman -Rsu strongswan", joined)

    def test_uninstall_leaves_settings_setup_did_not_make(self):
        joined = "\n".join(d for d, _ in self.plan({"files": True}))
        self.assertNotIn("hold", joined)
        self.assertNotIn("cisco_unity", joined)
        self.assertNotIn("Reinstall", joined)

    def test_hold_release_is_a_sed_safe_exact_match(self):
        cmd = [c for _, c in self.plan({"hold": True}) if c and "sed -i" in c][0]
        self.assertIn("/^# ipsec-vpn: keep the strongswan build with IKEv1 "
                      "(ipsecctl setup)$/", cmd)

    def test_installed_state(self):
        d = tempfile.mkdtemp(dir=self.tmp.name)
        src, dest = os.path.join(d, "src"), os.path.join(d, "dest")
        with open(src, "w") as f:
            f.write("v2")
        self.assertEqual(self.ctl.installed_state(src, dest), "missing")
        with open(dest, "w") as f:
            f.write("v1")
        self.assertEqual(self.ctl.installed_state(src, dest), "outdated")
        with open(dest, "w") as f:
            f.write("v2")
        self.assertEqual(self.ctl.installed_state(src, dest), "ok")

    def test_helper_connect_brings_other_tunnels_down(self):
        # One tunnel at a time, inside the same privileged call: the
        # connect branch terminates the other managed ids before initiate.
        with open(os.path.join(ROOT, "system", "ipsec-vpn-root")) as f:
            helper = f.read()
        branch = helper.split("  connect)")[1].split(";;")[0]
        self.assertIn('[ "$id" = "$CHILD" ] && continue', branch)
        self.assertLess(branch.index("--terminate --ike"),
                        branch.index("--initiate --child"))

    def test_sudoers_entry_is_validated_and_read_only(self):
        cmds = [c for _, _, c in self.ctl.setup_steps(True, True, "alice", "/home/alice",
                                                      features=self.DONE)]
        sudoers = [c for c in cmds if "sudoers" in c][0]
        self.assertIn("visudo -cqf", sudoers)
        # Exactly one command, the read-only status subcommand.
        self.assertIn("NOPASSWD: /usr/local/libexec/ipsec-vpn/ipsec-vpn-root "
                      "/home/alice status", sudoers)
        # Validation happens before the file goes live.
        self.assertLess(sudoers.index("visudo"), sudoers.index("install -o root"))

    @staticmethod
    def nobody_needs(pkg, removing):
        return ([], [])

    def plan(self, record, opts=None, present=None, required=None):
        present = present if present is not None else {
            "helper": True, "system": True, "config": True, "state": True,
            "data": True, "plugin": True}
        return self.ctl.uninstall_plan(record, opts or {}, present,
                                       required or self.nobody_needs)

    def test_uninstall_undoes_exactly_what_setup_recorded(self):
        steps = self.plan({"packages": ["strongswan"], "serviceEnabled": True,
                           "files": True})
        text = "\n".join(d + " :: " + (c or "") for d, c in steps)
        self.assertIn("disconnect", text)
        self.assertIn("undeploy", text)
        self.assertIn("sudo pacman -Rsu strongswan", text)
        self.assertIn("disable --now strongswan", text)
        self.assertIn("/etc/sudoers.d/ipsec-vpn", text)
        self.assertIn("Delete profiles", text)
        self.assertIn("Remove the plugin", text)
        # Tunnels go down before the helper that does it is removed, and
        # the service stops before its package is removed.
        idx = lambda needle: next(i for i, (d, c) in enumerate(steps)
                                  if needle in d + (c or ""))
        self.assertLess(idx("undeploy"), idx("sudo rm -f"))
        self.assertLess(idx("disable --now"), idx("pacman -Rsu"))

    def test_preexisting_strongswan_is_kept(self):
        steps = self.plan({"files": True})
        text = "\n".join(d + (c or "") for d, c in steps)
        self.assertNotIn("pacman", text)
        self.assertNotIn("disable --now", text)

    def test_all_packages_offers_preexisting_strongswan(self):
        steps = self.plan({"files": True}, {"allPackages": True})
        self.assertTrue(any(c and "pacman -Rsu strongswan" in c for _, c in steps))

    def test_package_needed_by_others_is_kept(self):
        steps = self.plan({"packages": ["strongswan"]},
                          required=lambda p, r: (["networkmanager-strongswan"], []))
        text = "\n".join(d + (c or "") for d, c in steps)
        self.assertNotIn("pacman -Rsu", text)
        self.assertIn("Keep strongswan: needed by networkmanager-strongswan", text)

    def test_keep_profiles(self):
        steps = self.plan({}, {"keepProfiles": True})
        self.assertFalse(any("Delete profiles" in d for d, _ in steps))

    def test_without_helper_configs_are_still_removed(self):
        steps = self.plan({}, present={"helper": False})
        self.assertIn("/etc/swanctl/conf.d/ipsec-vpn-*.conf", steps[0][1])


class ParseSas(unittest.TestCase):
    """Both `swanctl --list-sas` forms: the raw key=value shape strongSwan's
    own test suite asserts (xauth-psk evaltest.dat), and the default
    human-readable shape per src/swanctl/commands/list_sas.c."""

    RAW_SAS = (
        "corp version=1 state=ESTABLISHED local-host=192.168.1.10 local-port=500 "
        "local-id=branch remote-host=203.0.113.10 remote-port=500 remote-id=%any "
        "encr-alg=AES_CBC encr-keysize=128 integ-alg=HMAC_SHA2_256_128 "
        "dh-group=MODP_2048 "
        "child-sas corp reqid=1 state=INSTALLED mode=TUNNEL "
        "encr-alg=AES_CBC encr-keysize=128 "
        "local-ts=[10.212.134.200/32] remote-ts=[0.0.0.0/0]"
    )

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctl = load_ctl(os.path.join(cls.tmp.name, "c"), os.path.join(cls.tmp.name, "s"))

    def test_idle_when_empty(self):
        state = self.ctl.parse_sas("")
        self.assertEqual(state["state"], "idle")
        self.assertFalse(state["connected"])

    def test_active_with_client_ip(self):
        state = self.ctl.parse_sas(self.RAW_SAS, "corp")
        self.assertEqual(state["state"], "active")
        self.assertTrue(state["connected"])
        self.assertEqual(state["clientIp"], "10.212.134.200")
        self.assertEqual(state["remoteIp"], "203.0.113.10")
        # No counters in the fixture: they stay null, panel hides traffic.
        self.assertIsNone(state["bytesSent"])

    def test_match_id_filters_other_tunnels(self):
        # A box can run other strongSwan tunnels; only our connection id
        # may light up the bar.
        state = self.ctl.parse_sas(self.RAW_SAS, "other")
        self.assertFalse(state["connected"])
        state = self.ctl.parse_sas(self.RAW_SAS, "corp")
        self.assertTrue(state["connected"])

    def test_raw_byte_counters(self):
        # The raw vici dump carries bytes-in/bytes-out on child SAs.
        text = self.RAW_SAS + " bytes-in=456 bytes-out=123"
        state = self.ctl.parse_sas(text, "corp")
        self.assertTrue(state["connected"])
        self.assertEqual(state["bytesRecv"], 456)
        self.assertEqual(state["bytesSent"], 123)

    def test_multiline_raw_block(self):
        # Child-sas lines are indented beneath the connection line.
        text = (
            "corp version=1 state=ESTABLISHED local-host=192.168.1.10 "
            "local-id=branch remote-host=203.0.113.10 remote-id=%any child-sas\n"
            "  corp reqid=1 state=INSTALLED mode=TUNNEL "
            "local-ts=[10.212.134.200/32] remote-ts=[0.0.0.0/0] "
            "bytes-in=9 bytes-out=8\n"
            "other version=1 state=ESTABLISHED remote-host=10.9.9.9 child-sas\n"
            "  other reqid=2 state=INSTALLED mode=TUNNEL local-ts=[10.9.9.9/32]\n"
        )
        state = self.ctl.parse_sas(text, "corp")
        self.assertTrue(state["connected"])
        self.assertEqual(state["clientIp"], "10.212.134.200")
        self.assertEqual(state["remoteIp"], "203.0.113.10")
        self.assertEqual(state["bytesRecv"], 9)
        # The second tunnel's counters must not leak in.
        state = self.ctl.parse_sas(text, "other")
        self.assertTrue(state["connected"])
        self.assertEqual(state["clientIp"], "10.9.9.9")
        self.assertEqual(state["bytesRecv"], None)

    HUMAN_SAS = (
        "corp: #4294967295, ESTABLISHED, IKEv1, 0x9a8b7c6d* 0x1c2d3e4f\n"
        "  local  'branch' @ 192.168.1.10[4500]\n"
        "  remote '' @ 203.0.113.10[4500]\n"
        "  aes128/sha256_128/hmac(sha256)/modp1536\n"
        "  corp: #4294967300, reqid 1, INSTALLED, TUNNEL-in-UDP, "
        "esp:aes128/sha256_128/hmac(sha256)/modp1536\n"
        "    installed 5s ago\n"
        "    in  0xdeadbeef,      456 bytes,     10 packets\n"
        "    out 0xfeedc0de,      123 bytes,      9 packets\n"
        "    local  10.212.134.200/32\n"
        "    remote 0.0.0.0/0\n"
    )

    def test_human_readable_with_match_id(self):
        # The default (non-raw) form, per src/swanctl/commands/list_sas.c:
        # the connection line reads "<conn>: #<uid>, <STATE>, IKEv<N>"
        # (it is how match_id pinning works in this form too), the child
        # header ends ", <STATE>, TUNNEL[-in-UDP], <proto>:", counters are
        # "in  <spi>, <N> bytes" lines, selectors on "local <sel>" lines.
        # The NAT-T mode string (TUNNEL-in-UDP) must not defeat the child
        # state match.
        state = self.ctl.parse_sas(self.HUMAN_SAS, "corp")
        self.assertTrue(state["connected"])
        self.assertEqual(state["ikeState"], "ESTABLISHED")
        self.assertEqual(state["childState"], "INSTALLED")
        self.assertEqual(state["clientIp"], "10.212.134.200")
        self.assertEqual(state["remoteIp"], "203.0.113.10")
        self.assertEqual(state["bytesRecv"], 456)
        self.assertEqual(state["bytesSent"], 123)

    def test_human_readable_ignores_other_tunnels(self):
        state = self.ctl.parse_sas(self.HUMAN_SAS, "other")
        self.assertFalse(state["connected"])
        self.assertEqual(state["state"], "idle")

    def test_rekey_lists_both_sas(self):
        # During an IKE rekey the dump carries two SAs for one
        # connection; the ESTABLISHED one must win over the old
        # DELETING SA that precedes it.
        text = (
            "corp version=1 state=DELETING remote-host=203.0.113.10 child-sas\n"
            "  corp reqid=1 state=DELETING mode=TUNNEL local-ts=[10.0.0.1/32]\n"
            "corp version=1 state=ESTABLISHED remote-host=203.0.113.10 child-sas\n"
            "  corp reqid=1 state=INSTALLED mode=TUNNEL "
            "local-ts=[10.212.134.200/32]\n"
        )
        state = self.ctl.parse_sas(text, "corp")
        self.assertTrue(state["connected"])
        self.assertEqual(state["ikeState"], "ESTABLISHED")
        self.assertEqual(state["clientIp"], "10.212.134.200")

    def test_byte_counters_sum_across_child_sas(self):
        # A split-tunnel client can hold several child SAs; the panel
        # shows the total traffic of the kept block.
        text = (
            "corp version=1 state=ESTABLISHED remote-host=203.0.113.10 child-sas\n"
            "  corp-a reqid=1 state=INSTALLED mode=TUNNEL "
            "local-ts=[10.1.1.1/32] bytes-in=100 bytes-out=50\n"
            "  corp-b reqid=2 state=INSTALLED mode=TUNNEL "
            "local-ts=[10.1.1.2/32] bytes-in=30 bytes-out=7\n"
        )
        state = self.ctl.parse_sas(text, "corp")
        self.assertTrue(state["connected"])
        self.assertEqual(state["bytesRecv"], 130)
        self.assertEqual(state["bytesSent"], 57)

    def test_local_ts_multi_selector(self):
        # A v4+v6 client carries two selectors; wildcards stay hidden.
        text = (
            "corp version=1 state=ESTABLISHED child-sas\n"
            "  corp reqid=1 state=INSTALLED mode=TUNNEL "
            "local-ts=[0.0.0.0/0 ::/0]\n"
        )
        state = self.ctl.parse_sas(text, "corp")
        self.assertEqual(state["clientIp"], "")
        text = (
            "corp version=1 state=ESTABLISHED child-sas\n"
            "  corp reqid=1 state=INSTALLED mode=TUNNEL "
            "local-ts=[10.1.2.3/32 2001:db8::9/128]\n"
        )
        state = self.ctl.parse_sas(text, "corp")
        self.assertEqual(state["clientIp"], "10.1.2.3")


    def test_strongswan6_vici_event_line(self):
        # strongSwan 6.1 `swanctl --list-sas --raw`: one event line per SA.
        text = ("list-sa event {corp {uniqueid=3 version=1 state=ESTABLISHED "
                "local-host=192.0.2.10 local-port=4500 local-id=GROUP "
                "remote-host=203.0.113.10 remote-port=4500 "
                "remote-id=203.0.113.10 initiator=yes "
                "local-vips=[198.51.100.24] child-sas {corp-1 {name=corp "
                "uniqueid=1 reqid=1 state=INSTALLED mode=TUNNEL protocol=ESP "
                "encap=yes bytes-in=17106 packets-in=34 bytes-out=16294 "
                "packets-out=96 local-ts=[198.51.100.24/32] "
                "remote-ts=[0.0.0.0/0]}}}}\n"
                "list-sas reply {}\n")
        st = self.ctl.parse_sas(text, "corp")
        self.assertTrue(st["connected"])
        self.assertEqual(st["ikeState"], "ESTABLISHED")
        self.assertEqual(st["childState"], "INSTALLED")
        self.assertEqual(st["clientIp"], "198.51.100.24")
        self.assertEqual(st["remoteIp"], "203.0.113.10")
        self.assertEqual(st["bytesRecv"], 17106)
        self.assertEqual(st["bytesSent"], 16294)
        # Another profile's tunnel does not light this one.
        self.assertFalse(self.ctl.parse_sas(text, "other")["connected"])


class ExportImport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctl = load_ctl(os.path.join(cls.tmp.name, "c"), os.path.join(cls.tmp.name, "s"))

    def test_export_has_no_secrets_and_no_saved_login(self):
        p = self.ctl.normalize_profile(dict(BASE, xauth="save", token="123456"))
        doc = self.ctl.export_document(p)
        self.assertEqual(doc["format"], "ipsec-vpn-profile")
        for key in ("psk", "user", "pass", "token", "id"):
            self.assertNotIn(key, doc["profile"])
        self.assertEqual(doc["profile"]["xauth"], "prompt")
        self.assertEqual(doc["profile"]["gateway"], "203.0.113.10")
        self.assertEqual(doc["profile"]["dh"], ["modp2048"])

    def test_import_round_trip_gets_a_free_id_and_name(self):
        p = self.ctl.normalize_profile(BASE)
        doc = json.loads(json.dumps(self.ctl.export_document(p)))
        first = self.ctl.import_profiles(doc, {})[0]
        self.assertEqual((first["id"], first["name"]), ("corp", "Corp"))
        again = self.ctl.import_profiles(doc, {"corp": first})[0]
        self.assertEqual((again["id"], again["name"]), ("corp-2", "Corp (2)"))
        self.assertEqual(again["psk"], "")
        self.assertEqual(again["user"], "")

    def test_import_ignores_secrets_in_a_hand_made_file(self):
        doc = {"format": "ipsec-vpn-profile", "version": 1,
               "profile": {"name": "Lab", "gateway": "198.51.100.7",
                           "psk": "leaked", "user": "bob", "pass": "pw",
                           "token": "1", "xauth": "save"}}
        prof = self.ctl.import_profiles(doc, {})[0]
        self.assertEqual((prof["psk"], prof["user"], prof["pass"], prof["token"]),
                         ("", "", "", ""))
        self.assertEqual(prof["xauth"], "prompt")

    def test_import_rejects_other_files_and_bad_profiles(self):
        for doc in ({}, {"format": "forticlient"}, [],
                    {"format": "ipsec-vpn-profile", "version": 2, "profile": {}},
                    {"format": "ipsec-vpn-profile", "version": 1, "profiles": []},
                    {"format": "ipsec-vpn-profile", "version": 1,
                     "profile": {"name": "x", "gateway": "203.0.113.1; rm"}}):
            with self.assertRaises(SystemExit):
                self.ctl.import_profiles(doc, {})

    def test_export_and_import_commands_write_and_read_files(self):
        out = os.path.join(self.tmp.name, "dl")
        self.ctl.save_store({"active": "corp", "profiles": {
            "corp": self.ctl.normalize_profile(BASE)}})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit):
            self.ctl.cmd_export(["corp", "--dir", out])
        path = json.loads(buf.getvalue())["path"]
        self.assertEqual(os.path.basename(path), "Corp.swanlink.json")
        with open(path) as f:
            self.assertNotIn("secret-psk", f.read())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit):
            self.ctl.cmd_import([path])
        self.assertEqual(json.loads(buf.getvalue())["imported"],
                         [{"id": "corp-2", "name": "Corp (2)"}])
        self.assertIn("corp-2", self.ctl.load_store()["profiles"])


class ExplainFailure(unittest.TestCase):
    """Connect failures become one plain sentence (real log shapes, RFC 5737
    addresses)."""
    HEAD = ("[IKE] initiating Main Mode IKE_SA corp[1] to 192.0.2.10\n"
            "[ENC] generating ID_PROT request 0 [ SA V V V V V V ]\n"
            "[NET] sending packet: from 198.51.100.5[500] to 192.0.2.10[500] (244 bytes)\n")
    MAIN = (HEAD +
            "[NET] received packet: from 192.0.2.10[500] to 198.51.100.5[500] (224 bytes)\n"
            "[ENC] parsed ID_PROT response 0 [ SA V V V V V V V ]\n"
            "[ENC] generating ID_PROT request 0 [ KE No NAT-D NAT-D ]\n"
            "[ENC] parsed ID_PROT response 0 [ KE No NAT-D NAT-D ]\n"
            "[ENC] generating ID_PROT request 0 [ ID HASH ]\n")
    XAUTH = (MAIN + "[ENC] parsed ID_PROT response 0 [ ID HASH ]\n"
             "[ENC] parsed TRANSACTION request 1 [ HASH CPRQ(X_TYPE X_USER X_PWD) ]\n"
             "[ENC] generating TRANSACTION response 1 [ HASH CPRP(X_USER X_PWD) ]\n")
    MFA = {"mfa": True, "otpMode": "round"}

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctl = load_ctl(os.path.join(cls.tmp.name, "c"), os.path.join(cls.tmp.name, "s"))

    def reason(self, text, code=1, profile=None):
        return self.ctl.explain_failure(code, text, profile)[0]

    def test_wrong_password_is_named(self):
        text = (self.XAUTH + "[ENC] parsed TRANSACTION request 2 [ HASH CPRQ(X_TYPE X_USER X_PWD) ]\n"
                "[IKE] XAuth password rejected by the gateway\n"
                "initiate failed: establishing CHILD_SA 'corp' failed")
        self.assertEqual(self.reason(text, profile=self.MFA), "passwordRejected")
        # Append mode sent password and code together.
        self.assertEqual(self.reason(text, profile={"mfa": True, "otpMode": "append"}),
                         "passwordOrCodeRejected")

    def test_wrong_code_is_named(self):
        text = (self.XAUTH + "[CFG] XAuth message: Please enter the 6 digit code\n"
                "[IKE] XAuth asks for a password again, answering with the one-time code\n"
                "[IKE] XAuth one-time code rejected by the gateway\n")
        self.assertEqual(self.reason(text, profile=self.MFA), "codeRejected")
        # The gateway's own XAuth failure status after the code.
        text = (self.XAUTH + "[IKE] XAuth asks for a password again, answering with the one-time code\n"
                "[IKE] XAuth authentication of 'alice' (myself) failed\n")
        self.assertEqual(self.reason(text, profile=self.MFA), "codeRejected")

    def test_silence_from_the_start_is_no_answer(self):
        text = (self.HEAD + "[IKE] sending retransmit 1 of request message ID 0, seq 1\n"
                "[IKE] giving up after 5 retransmits\n")
        self.assertEqual(self.reason(text), "noAnswer")
        self.assertEqual(self.reason(self.HEAD, code=124), "noAnswer")

    def test_silence_after_our_identity_is_the_key(self):
        text = self.MAIN + "[IKE] sending retransmit 1 of request message ID 0, seq 3\n"
        self.assertEqual(self.reason(text, code=124), "pskRejected")

    def test_proposals_cancel_and_stale_daemon(self):
        self.assertEqual(self.reason(self.HEAD + "[IKE] received NO_PROPOSAL_CHOSEN error notify"),
                         "proposals")
        self.assertEqual(self.reason("Error executing command as another user: Request dismissed",
                                     code=126), "cancelled")
        self.assertEqual(self.reason("IKE version 1 not supported"), "staleDaemon")

    def test_unknown_failures_fall_back(self):
        self.assertEqual(self.ctl.explain_failure(1, "something new", {}), (None, None))

    def test_every_reason_has_panel_text(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "i18n", "en.json")) as f:
            strings = json.load(f)
        for reason, text in self.ctl.FAILURE_MESSAGES.items():
            self.assertEqual(strings.get("errors." + reason), text)


class Distros(unittest.TestCase):
    """Detection and the per-family setup/uninstall plans (pure)."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctl = load_ctl(os.path.join(cls.tmp.name, "c"), os.path.join(cls.tmp.name, "s"))
        cls.deb = cls.ctl.Distro("debian")
        cls.rhel = cls.ctl.Distro("rhel")

    def family(self, text):
        return self.ctl.family_of(self.ctl.parse_os_release(text))

    def test_detection_follows_id_like(self):
        self.assertEqual(self.family('ID=ubuntu\nID_LIKE=debian'), "debian")
        self.assertEqual(self.family('ID=linuxmint\nID_LIKE="ubuntu debian"'), "debian")
        self.assertEqual(self.family('ID="rocky"\nID_LIKE="rhel centos fedora"'), "rhel")
        self.assertEqual(self.family('ID="centos"\nID_LIKE="rhel fedora"'), "rhel")
        self.assertEqual(self.family('ID=endeavouros\nID_LIKE=arch'), "arch")
        self.assertIsNone(self.family('ID=opensuse-tumbleweed\nID_LIKE="opensuse suse"'))

    def test_paths_per_family(self):
        self.assertEqual(self.rhel.conf_glob, "/etc/strongswan/swanctl/conf.d/ipsec-vpn-*.conf")
        self.assertEqual(self.rhel.unity_dropin, "/etc/strongswan/strongswan.d/ipsec-vpn.conf")
        self.assertEqual(self.deb.conf_glob, "/etc/swanctl/conf.d/ipsec-vpn-*.conf")

    def steps(self, dist, installed, features=None, tools=()):
        return self.ctl.setup_steps(installed, False, "alice", "/home/alice",
                                    features=features, missing_tools=tools, dist=dist)

    def test_debian_fresh_installs_then_rebuilds_with_the_patch(self):
        steps = self.steps(self.deb, False, tools=["dpkg-dev"])
        keys = [k for k, _, _ in steps]
        self.assertEqual(keys[:5], ["package", "build", "hold", "unity", "service"])
        cmds = dict((k, c) for k, _, c in steps)
        self.assertIn("apt-get install -y --no-install-recommends charon-systemd", cmds["package"])
        self.assertIn("build-deb", cmds["build"])
        self.assertIn("apt-get install -y --allow-downgrades", cmds["build"])
        self.assertIn("apt-get install -y --no-install-recommends dpkg-dev", cmds["build"])
        self.assertIn("apt-get purge -y dpkg-dev", cmds["build"])
        self.assertIn("apt-mark hold", cmds["hold"])

    def test_a_failed_build_installs_nothing(self):
        # The install of the rebuilt packages runs only after the build
        # worked, and fails by itself when it finds none (apt-get install
        # with no packages would otherwise "succeed").
        for dist in (self.deb, self.rhel):
            cmd = dict((k, c) for k, _, c in self.steps(dist, True, {"ikev1": True}))["build"]
            self.assertIn("/strongswan-build && echo", cmd)
            self.assertIn("[ $# -gt 0 ] || { echo 'no rebuilt packages found'; exit 1; }", cmd)
            r = subprocess.run(["sh", "-c", dist.install_built_cmd("/nonexistent")],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("no rebuilt packages found", r.stdout)

    def test_debian_with_stock_strongswan_only_needs_the_patch(self):
        feat = {"ikev1": True, "otp": False, "unity": True, "hold": False}
        keys = [k for k, _, _ in self.steps(self.deb, True, feat)]
        self.assertEqual(keys[:2], ["build", "hold"])
        self.assertNotIn("package", keys)

    def test_rhel_fresh_enables_epel_and_rebuilds(self):
        cmds = dict((k, c) for k, _, c in self.steps(self.rhel, False))
        self.assertIn("epel-release", cmds["package"])
        self.assertIn("build-rpm", cmds["build"])
        self.assertIn("excludepkgs=strongswan*", cmds["hold"])
        self.assertIn("/etc/strongswan/strongswan.d/ipsec-vpn.conf", cmds["unity"])
        fedora = self.ctl.Distro("rhel", {"ID": "fedora"})
        self.assertNotIn("epel", dict((k, c) for k, _, c in self.steps(fedora, False))["package"])

    def test_rhel_hold_is_skipped_when_dnf_conf_has_excludes(self):
        keys = [k for k, _, _ in self.ctl.setup_steps(
            False, False, "alice", "/home/alice", dist=self.rhel, can_hold=False)]
        self.assertNotIn("hold", keys)

    def plan(self, dist, record):
        present = {"helper": True, "system": True, "config": True, "state": True, "data": True}
        steps = self.ctl.uninstall_plan(record, {}, present,
                                        lambda pkg, removing: ([], []), dist=dist)
        return "\n".join(f"{d} :: {c or ''}" for d, c in steps)

    def test_debian_uninstall_restores_the_archive_build(self):
        text = self.plan(self.deb, {"strongswanBuild": True, "replaced": "5.9.13-2",
                                    "hold": True, "unity": True, "files": True})
        self.assertIn("apt-mark unhold", text)
        self.assertIn("apt-cache madison", text)
        self.assertIn("--allow-downgrades", text)
        self.assertLess(text.index("apt-mark unhold"), text.index("apt-cache madison"))

    def test_debian_uninstall_removes_what_setup_installed(self):
        text = self.plan(self.deb, {"packages": list(self.deb.packages), "strongswanBuild": True,
                                    "hold": True, "serviceEnabled": True, "files": True})
        self.assertIn("apt-get purge -y charon-systemd strongswan-swanctl libcharon-extauth-plugins", text)
        self.assertNotIn("madison", text)

    def test_rhel_uninstall_releases_the_exclude_and_syncs_back(self):
        text = self.plan(self.rhel, {"strongswanBuild": True, "replaced": "6.0.6-1.el9",
                                     "hold": True, "files": True})
        self.assertIn("excludepkgs=strongswan", text)
        self.assertIn("dnf -y distro-sync 'strongswan*'", text)
        # Without the helper, our configs go from RHEL's swanctl tree.
        steps = self.ctl.uninstall_plan({"files": True}, {}, {"helper": False},
                                        lambda pkg, removing: None, dist=self.rhel)
        self.assertIn("rm -f /etc/strongswan/swanctl/conf.d/ipsec-vpn-*.conf", steps[0][1])


class SaveFlow(unittest.TestCase):
    """The store round-trip, including the empty-id new-profile path."""

    def run_main(self, ctl, argv, stdin=""):
        # emit() ends every command with sys.exit, so main() raising
        # SystemExit(0) is success, not failure.
        old_argv, old_stdin = sys.argv, sys.stdin
        sys.argv = ["fortivpnctl"] + argv
        sys.stdin = io.StringIO(stdin)
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                try:
                    ctl.main()
                except SystemExit as e:
                    self.assertIn(e.code, (0, None), f"exit code {e.code}")
            return json.loads(out.getvalue())
        finally:
            sys.argv, sys.stdin = old_argv, old_stdin

    def test_save_json_and_new_profile_do_not_clobber(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ctl = load_ctl(os.path.join(tmp.name, "c"), os.path.join(tmp.name, "s"))
        out = self.run_main(ctl, [
            "save", "--json",
            json.dumps({"name": "corp", "gateway": "203.0.113.10",
                        "localId": "branch", "psk": "x", "user": "u", "pass": "p"}),
        ])
        self.assertEqual(out["id"], "corp")
        self.assertEqual(out["active"], "corp")
        # A second profile with no id must not take over "corp".
        out2 = self.run_main(ctl, [
            "save", "--json",
            json.dumps({"name": "test", "gateway": "10.0.0.1", "psk": "y"}),
        ])
        self.assertEqual(out2["id"], "test")
        profiles = self.run_main(ctl, ["profiles"])
        ids = {p["id"] for p in profiles["profiles"]}
        self.assertIn("corp", ids)
        self.assertIn("test", ids)
        self.assertEqual(profiles["active"], "corp")

    def test_derived_id_collision_gets_a_suffix(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ctl = load_ctl(os.path.join(tmp.name, "c"), os.path.join(tmp.name, "s"))
        out = self.run_main(ctl, [
            "save", "--json",
            json.dumps({"name": "corp", "gateway": "203.0.113.10", "psk": "x",
                        "user": "u", "pass": "p"}),
        ])
        self.assertEqual(out["id"], "corp")
        out2 = self.run_main(ctl, [
            "save", "--json",
            json.dumps({"name": "corp", "gateway": "10.0.0.2", "psk": "y",
                        "user": "u", "pass": "p"}),
        ])
        # Same derived id, different profile: must not clobber the first.
        self.assertEqual(out2["id"], "corp-2")

    def test_connect_overrides_are_ephemeral(self):
        # --user/--pass/--token shape this attempt's staged config only;
        # the store keeps the saved credentials.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ctl = load_ctl(os.path.join(tmp.name, "c"), os.path.join(tmp.name, "s"))
        self.run_main(ctl, [
            "save", "--json",
            json.dumps({"name": "corp", "gateway": "203.0.113.10",
                        "psk": "x", "user": "u", "pass": "p"}),
        ])
        calls = []
        ctl.pkexec = lambda sub, *a: calls.append((sub, a)) or (0, "ok")
        self.run_main(ctl, [
            "connect", "corp",
            "--user", "u2", "--pass", "p2", "--token", "123456"])
        self.assertEqual(calls[0][0], "connect")
        self.assertIn("corp", calls[0][1])
        staged = open(os.path.join(tmp.name, "c", "ipsec-vpn",
                                   "swanctl.d", "corp.conf")).read()
        self.assertIn("xauth_id = u2", staged)
        self.assertIn("secret = p2123456", staged)
        profiles = self.run_main(ctl, ["profiles"])
        p = [x for x in profiles["profiles"] if x["id"] == "corp"][0]
        self.assertEqual(p["user"], "u")
        self.assertEqual(p["pass"], "p")
        self.assertEqual(p.get("token", ""), "")

    def _store_with(self, **fields):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ctl = load_ctl(os.path.join(tmp.name, "c"), os.path.join(tmp.name, "s"))
        profile = {"name": "corp", "gateway": "203.0.113.10"}
        profile.update(fields)
        self.run_main(ctl, ["save", "--json", json.dumps(profile)])
        calls = []
        ctl.pkexec = lambda sub, *a: calls.append(sub) or (0, "ok")
        return ctl, calls

    def run_fail(self, ctl, argv):
        old_argv = sys.argv
        sys.argv = ["fortivpnctl"] + argv
        out = io.StringIO()
        try:
            with redirect_stdout(out), self.assertRaises(SystemExit) as cm:
                ctl.main()
            self.assertEqual(cm.exception.code, 1)
            return json.loads(out.getvalue())
        finally:
            sys.argv = old_argv

    def test_connect_without_psk_fails_before_password_dialog(self):
        ctl, calls = self._store_with(psk="", user="u")
        out = self.run_fail(ctl, ["connect", "corp", "--pass", "p"])
        self.assertEqual(out["missing"], "psk")
        self.assertEqual(calls, [])

    def test_connect_with_user_but_no_password_fails_early(self):
        ctl, calls = self._store_with(psk="x", user="u")
        out = self.run_fail(ctl, ["connect", "corp"])
        self.assertEqual(out["missing"], "pass")
        self.assertEqual(calls, [])

    def test_summarize_error_keeps_the_cause(self):
        ctl, _ = self._store_with(psk="x")
        log = ("loaded xauth secret 'xauth-corp'\n"
               "no authorities found, 0 unloaded\n"
               "no pools found, 0 unloaded\n"
               "loading shared secret failed: shared key data missing\n"
               "loading connection 'corp' failed: unknown option: "
               "start_action, config discarded\n"
               "loaded 0 of 1 connections, 1 failed to load, 0 unloaded\n")
        msg = ctl.summarize_error(log)
        self.assertIn("shared key data missing", msg)
        self.assertIn("unknown option: start_action", msg)
        self.assertNotIn("no authorities", msg)


class Versions(unittest.TestCase):
    """The panel's compiled-in version against the files on disk, and the
    setup offer that repeats once per version."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ctl = load_ctl(os.path.join(cls.tmp.name, "c"), os.path.join(cls.tmp.name, "s"))

    def test_panel_version_matches_manifest(self):
        import re
        with open(os.path.join(ROOT, "manifest.json")) as f:
            manifest = json.load(f)["version"]
        with open(os.path.join(ROOT, "Panel.qml")) as f:
            m = re.search(r'panelVersion: "([^"]+)"', f.read())
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), manifest)
        self.assertEqual(self.ctl.app_version(), manifest)

    def first_run(self, doctor_ok=False):
        opened = []
        self.ctl.doctor = lambda: {"ok": doctor_ok, "checks": []}
        self.ctl.open_terminal = lambda args: opened.append(args)
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit):
            self.ctl.cmd_first_run([])
        return json.loads(out.getvalue()), opened

    def test_setup_offered_once_per_version(self):
        mark = self.ctl.FIRST_RUN_MARK
        if os.path.exists(mark):
            os.remove(mark)
        r, opened = self.first_run()
        self.assertTrue(r["launched"])
        r, opened = self.first_run()
        self.assertFalse(r["launched"])
        self.assertEqual(opened, [])
        # A marker from an older version (or the old timestamp-only
        # format) offers setup again when something is out of date.
        with open(mark, "w") as f:
            f.write("2026-11-30T10:00:00\n")
        r, opened = self.first_run()
        self.assertTrue(r["launched"])
        self.assertEqual(opened, [["setup"]])


if __name__ == "__main__":
    unittest.main(verbosity=2)
