#!/usr/bin/env python3
"""Tests of speakerguardd-provision and speakerguardd-gate, on a test root
with a stand-in tuning reader, device tree and speaker card.

    python3 -I packaging/session/test_provision.py
"""
import contextlib
import glob
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import re
import pwd
import shutil
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, file):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(HERE, file))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


prov = load("provision", "speakerguardd-provision")
gate = load("gate", "speakerguardd-gate")

# A stand-in for aurora-speaker-tuning: `identify` and `compile`, steered by
# a JSON file beside it.
FAKE_CLI = r'''#!/usr/bin/env python3
import hashlib, json, os, sys
ctl = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ctl.json")))
cmd = sys.argv[1]
log = os.path.join(os.path.dirname(os.path.abspath(__file__)), "calls")
with open(log, "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
if cmd == "identify":
    if ctl.get("no_bundle"):
        print(json.dumps({"error": "no speaker tuning bundle found"})); sys.exit(1)
    print(json.dumps({"source": "/lib/firmware/vendor/apple/audio-tuning", "verified": True, "aid": ctl.get("aid", "AID9"),
                      "macos_build": ctl.get("build", "25G83"), "digest": ctl.get("digest", "d1"), "reader": "1.0.0",
                      "kind": ctl.get("kind", "Installer"), "board": ctl.get("board", "j316s"),
                      "unit_bound": ctl.get("unit_bound", True),
                      "unit_id": ctl.get("unit_id", hashlib.sha256(b"aurora-speaker-unit-v1\0SYNTHETIC0A").hexdigest())}))
elif cmd == "compile":
    if ctl.get("compile_fails"):
        print("error[spp3-channel-count] NumChannels 6 but the graph feeds the unit 4 channels", file=sys.stderr)
        sys.exit(1)
    out = sys.argv[sys.argv.index("-o") + 1]
    open(out, "wb").write(("blob " + ctl.get("digest", "d1")).encode())
    print("wrote blob", file=sys.stderr)
    for w in ctl.get("warnings", []):
        print(w, file=sys.stderr)
elif cmd == "mic-compile":
    # The microphone blob's framing (crates/sgv2-core/src/mic/artifact.rs)
    # around a stand-in payload. Like the compiler, it refuses a design it
    # cannot carry whole unless asked for a partial blob.
    import zlib
    partial = "--allow-partial" in sys.argv
    if ctl.get("mic_refuses") or (ctl.get("mic_uncharacterised") and not partial):
        print("refused: stage 3 (blend): uncharacterised", file=sys.stderr)
        sys.exit(1)
    u32 = lambda v: v.to_bytes(4, "little")
    payload = ("mic " + ctl.get("digest", "d1")).encode()
    head = (b"SGV2MIC\0" + u32(ctl.get("mic_version", 2)) + u32(1 if partial or ctl.get("mic_partial") else 0)
            + u32(ctl.get("mic_rate", 48000)) + u32(ctl.get("mic_mics", 3)) + u32(1439)
            + ctl.get("mic_board", ctl.get("board", "j316s")).encode().ljust(8, b"\0") + u32(9) + bytes(32) + u32(len(payload)))
    blob = head + payload
    out = sys.argv[sys.argv.index("-o") + 1]
    open(out, "wb").write(blob + u32(zlib.crc32(blob)))
    print("wrote %s (%d bytes): %d microphones" % (out, len(blob) + 4, ctl.get("mic_mics", 3)), file=sys.stderr)
elif cmd == "spatial-compile":
    import struct, zlib
    if ctl.get("spatial_absent"):
        print("spatial-compile: absent", file=sys.stderr)
        sys.exit(4)
    if ctl.get("spatial_refuses"):
        print("spatial-compile: refused", file=sys.stderr)
        sys.exit(1)
    u32 = lambda v: v.to_bytes(4, "little")
    board = ctl.get("spatial_board", ctl.get("board", "j316s")).encode().ljust(8, b"\0")
    head = b"SGV2SPT\0" + u32(1) + u32(0) + u32(48000) + u32(12) + board + u32(9) + bytes(32) + u32(480)
    payload = b"".join(struct.pack("<5d", 0.0, 0.0, 1.0, 1.0, 0.0) for _ in range(12))
    blob = head + payload
    out = sys.argv[sys.argv.index("-o") + 1]
    open(out, "wb").write(blob + u32(zlib.crc32(blob)))
    print("wrote %s (556 bytes)" % out, file=sys.stderr)
elif cmd == "dump":
    t = {"protection": {"kind": ctl.get("unit", "spp3")}, "refusals": ctl.get("refusals", [])}
    if ctl.get("lsid"):
        t["lsid"] = {}
    print(json.dumps({"tuning": t}))
    sys.exit(ctl.get("dump_rc", 0))
'''

# Parity belongs to the build, never a per-board list.
GATE = {"units_at_parity": ["spp3"], "denied_boards": [], "board_overrides": {}}


def write_dt(root, board):
    """A synthetic device tree: the root compatible and one macaudio card
    with a speaker link (one back-end, one amp), whose machine key is the
    board without its s/c suffix and whose model ends in that key."""
    key = board.rstrip("sc")

    def node(path, props, phandle=None):
        d = os.path.join(root, path)
        os.makedirs(d, exist_ok=True)
        for k, v in props.items():
            with open(os.path.join(d, k), "wb") as f:
                f.write(v)
        if phandle:
            with open(os.path.join(d, "phandle"), "wb") as f:
                f.write(phandle.to_bytes(4, "big"))

    for d in ("sound", "soc"):
        shutil.rmtree(os.path.join(root, d), ignore_errors=True)
    node(".", {"compatible": f"apple,{board}\0apple,t6000\0".encode(), "serial-number": b"SYNTHETIC0A\0"})
    node("soc/be", {"compatible": b"apple,mca\0", "#sound-dai-cells": (1).to_bytes(4, "big")}, 0x10)
    node("soc/amp", {"compatible": b"ti,sn012776\0", "sound-name-prefix": b"Speaker\0"}, 0x11)
    node("sound", {"compatible": f"apple,{key}-macaudio\0apple,macaudio\0".encode(), "model": f"Test Mac {key.upper()}\0".encode()})
    node("sound/dai-link@0", {"link-name": b"Speakers\0"})
    node("sound/dai-link@0/cpu", {"sound-dai": (0x10).to_bytes(4, "big") + (0).to_bytes(4, "big")})
    node("sound/dai-link@0/codec", {"sound-dai": (0x11).to_bytes(4, "big")})

ME = pwd.getpwuid(os.getuid())


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="sgv2-provision-")
        self.root = os.path.join(self.t, "root")
        self.dt = os.path.join(self.t, "dt")
        os.makedirs(os.path.join(self.dt, "chosen"))
        self.board("j316s")
        bindir = os.path.join(self.t, "bin")
        os.makedirs(bindir)
        self.cli = os.path.join(bindir, "aurora-speaker-tuning")
        with open(self.cli, "w") as f:
            # Run by this test's own interpreter: a package build's sandbox
            # (Nix) has no /usr/bin/env.
            f.write(FAKE_CLI.replace("#!/usr/bin/env python3", "#!" + sys.executable, 1))
        os.chmod(self.cli, 0o755)
        self.ctl({})
        self.p = prov.Paths(self.root)
        self.saved = {}
        # graph-user migrates WirePlumber's remembered default: never the
        # real user's state
        self.old_state_home = os.environ.get("XDG_STATE_HOME")
        os.environ["XDG_STATE_HOME"] = os.path.join(self.t, "state")
        # The live machine's card, seat and users are stand-ins.
        self.patch(prov, "find_card", lambda hw, want, wait, **kw: (0, want))
        self.patch(prov.wiring, "speaker_devices", lambda idx, *args: {"speaker_dev": 1, "sense_dev": 2})
        self.patch(prov, "seat0_user", lambda rng: None)
        self.patch(prov, "autologin_user", lambda etc: None)
        self.patch(prov, "regular_users", lambda rng: [ME.pw_name])
        self.patch(prov, "regular", lambda pw, rng: True)
        self.patch(prov, "SEAT_QUIET_S", 0.0)

    def tearDown(self):
        for (mod, name), v in self.saved.items():
            setattr(mod, name, v)
        if self.old_state_home is None:
            os.environ.pop("XDG_STATE_HOME", None)
        else:
            os.environ["XDG_STATE_HOME"] = self.old_state_home
        shutil.rmtree(self.t)

    def patch(self, mod, name, value):
        self.saved.setdefault((mod, name), getattr(mod, name))
        setattr(mod, name, value)

    def board(self, b):
        write_dt(self.dt, b)

    def ctl(self, d):
        with open(os.path.join(os.path.dirname(self.cli), "ctl.json"), "w") as f:
            json.dump(d, f)

    def calls(self):
        try:
            with open(os.path.join(os.path.dirname(self.cli), "calls")) as f:
                return [l.split()[0] for l in f]
        except OSError:
            return []

    def call_lines(self):
        try:
            with open(os.path.join(os.path.dirname(self.cli), "calls")) as f:
                return f.read().splitlines()
        except OSError:
            return []

    def args(self, cmd="run", **kw):
        a = dict(seat_state=os.path.join(self.t, "no-seat-file"), cmd=cmd, bundle=None, force=False, unit="speakerguardd.service", graph_unit="speakerguardd-graph.service",
                 switch_test_wait=0.3, root=self.root,
                 tuning_cli=self.cli, dt=self.dt, etc=os.path.join(self.t, "etc"), card_wait=0)
        a.update(kw)
        return types.SimpleNamespace(**a)

    def run_(self, **kw):
        return prov.cmd_run(self.args(**kw), self.p)

    def targets(self, **kw):
        """What a deferred switch test must bind, as speakerguardd-selfcheck's
        deferral_text() writes it: the record version, every BOUND field and
        the card id."""
        rec = dict(board="j316", wiring="w1", audio="a1", card="AppleJ316", speaker_dev=1, sense_dev=2,
                   params_sha256=prov.sha256_file(self.p.params))
        rec.update({k: v for k, v in kw.items() if k in ("board", "wiring", "audio", *prov.wiring.SPEAKER_ENDPOINT_FIELDS, "params_sha256")})
        sc = load("sc", "speakerguardd-selfcheck")
        text = sc.deferral_text(rec, kw.get("kernel", os.uname().release))
        if "version" in kw:
            text = re.sub(r"^version=.*$", f"version={kw['version']}", text, flags=re.M)
        return text

    def pending(self, text):
        prov.write_atomic(self.p.deferred, text)

    def bound(self, text, result="pass", **kw):
        """selfcheck.bind as the self-check writes it for `text`'s values (kw
        overrides one field, None drops it)."""
        rec = dict(line.split("=", 1) for line in text.splitlines() if line)
        rec.update(result=result, **kw)
        prov.write_atomic(os.path.join(self.p.state, "selfcheck.bind"),
                          "".join(f"{k}={v}\n" for k, v in rec.items() if v is not None))

    def record(self):
        with open(self.p.report) as f:
            return json.load(f)


class Provision(Base):
    def test_voicing_gate_switch_recompiles_and_records_the_mode(self):
        import gen
        self.patch(gen, "voicing_enabled", lambda board: False)
        self.assertEqual(self.run_(), 0)
        self.assertEqual(prov.read_kv(self.p.bind)["voicing_pre"], "false")
        self.patch(gen, "voicing_enabled", lambda board: board == "j316s")
        self.assertEqual(self.run_(), 0)
        self.assertTrue(self.record()["compiled"])
        self.assertEqual(prov.read_kv(self.p.bind)["voicing_pre"], "true")
        with open(os.path.join(os.path.dirname(self.cli), "calls")) as f:
            self.assertIn("--voicing-pre", f.read())
        self.assertEqual(self.run_(), 0)
        self.assertFalse(self.record()["compiled"])
        self.patch(gen, "voicing_enabled", lambda board: False)
        self.assertEqual(self.run_(), 0)
        self.assertTrue(self.record()["compiled"])
        self.assertEqual(prov.read_kv(self.p.bind)["voicing_pre"], "false")


    def test_the_running_cards_own_id_names_the_card_for_both_writers(self):
        # The card bound to the sound node has an id other than the one
        # macaudio derives from the model: provisioning passes with the
        # running card's id, and the self-check's lookup (and so its
        # generated graph) names the same card.
        import gen
        import wiring
        sc = load("sc", "speakerguardd-selfcheck")
        sysfs, proc = os.path.join(self.t, "sys"), os.path.join(self.t, "proc")
        for n, of, ident in ((1, os.path.join(self.t, "jack"), "AppleJack"), (2, os.path.join(self.dt, "sound"), "AppleJ316Live")):
            os.makedirs(of, exist_ok=True)
            os.makedirs(os.path.join(sysfs, f"card{n}", "device"))
            os.symlink(of, os.path.join(sysfs, f"card{n}", "device", "of_node"))
            open(os.path.join(sysfs, f"card{n}", f"controlC{n}"), "w").close()
            os.makedirs(os.path.join(proc, f"card{n}"))
            with open(os.path.join(proc, f"card{n}", "id"), "w") as f:
                f.write(ident + "\n")
        self.patch(prov, "find_card", self.saved.get((prov, "find_card"), prov.find_card))
        real = wiring.live_card
        self.patch(wiring, "live_card", lambda hw, dt="/proc/device-tree", *a, **kw: real(hw, dt, sysfs, proc))
        self.assertEqual(self.run_(), 0)
        conf = prov.read_kv(self.p.conf)
        self.assertTrue(conf["SGV2_ARGS"].startswith("--card AppleJ316Live --pcm 1 "), conf["SGV2_ARGS"])
        hw = wiring.read_dt(self.dt)
        self.assertNotEqual(wiring.card_id(hw), "AppleJ316Live")
        live = sc.find_card(hw, self.dt)
        self.assertEqual(live, (2, "AppleJ316Live"))
        fx = gen.fixture("j316")
        w = wiring.derive(fx["hw"], fx["tuning"])
        text = gen.pipewire_conf(w["key"], dict(wiring.describe(fx["hw"], w, live), board="j316s", **gen.FIXTURE_DEVICES),
                                 (w["unit_channels"], w["sense_ports"], w["hash"]), "test", voicing_pre=False)
        self.assertIn("hw:CARD=AppleJ316Live,", text)

    def test_compiles_binds_and_configures(self):
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.calls(), ["identify", "dump", "compile"])
        conf = prov.read_kv(self.p.conf)
        self.assertEqual(conf["SGV2_MACHINE"], "j316")
        self.assertEqual(conf["SGV2_USER"], ME.pw_name)
        self.assertEqual(conf["SGV2_UID"], str(ME.pw_uid))
        self.assertEqual(conf["SGV2_ARGS"], f"--card AppleJ316 --pcm 1 --uid {ME.pw_uid} --params {self.p.params}")
        self.assertEqual(conf["SGV2_PARAMS"], self.p.params)
        self.assertEqual(conf["SGV2_TUNING"], "")
        bind = prov.read_kv(self.p.bind)
        self.assertEqual(bind["result"], "pass")
        self.assertEqual(bind["board"], "j316s")
        self.assertEqual(bind["kernel"], os.uname().release)
        self.assertEqual(bind["bundle_digest"], "d1")
        self.assertEqual(bind["macos_build"], "25G83")
        self.assertEqual(bind["params_sha256"], prov.sha256_file(self.p.params))
        self.assertTrue(prov.is_generated(self.p.conf))

    def full_disk(self):
        """No new file under /etc or /var/lib can be written (a rename needs
        one); /run is a tmpfs and still takes them."""
        real = os.write
        state = tuple(os.path.join(d, "") for d in (self.p.etc, self.p.state))

        def write(fd, data):
            if os.readlink(f"/proc/self/fd/{fd}").startswith(state):
                raise OSError(28, "No space left on device")
            return real(fd, data)
        return mock.patch.object(os, "write", write)

    def test_a_full_disk_keeps_a_provisioning_that_did_not_change(self):
        # Every wake provisions again, and nothing changed since the last run.
        self.patch(prov, "seat0_user", lambda rng: ME.pw_name)
        self.assertEqual(self.run_(), 0)
        files = (self.p.conf, self.p.params, self.p.bind, self.p.report, self.p.seat_last)

        def content():
            return [pathlib.Path(f).read_bytes() for f in files]
        before = content()
        with self.full_disk(), mock.patch.object(prov.time, "strftime", lambda *a: "later"):
            self.assertEqual(self.run_(), 0)
        self.assertEqual(content(), before)
        for d in (self.p.etc, self.p.state):
            self.assertEqual([n for n in os.listdir(d) if ".new" in n], [])
        self.assertEqual(self.run_(), 0)

    def test_full_disk_first_wake_after_login_autologin_and_single_user(self):
        # Boot -> login -> full disk -> wake on an autologin or single-user
        # desktop (no greeter handover): boot resolves seat_how before any
        # seat0 session exists, and wake sees seat0.
        for label, setup_boot, run_seat_before_fill in (
            ("first boot, only regular user, no seat-user yet", lambda: None, False),
            ("automatic login", lambda: self.patch(prov, "autologin_user", lambda etc: ME.pw_name), True),
            ("last seat0 user", lambda: (os.makedirs(self.p.state, exist_ok=True),
                                         prov.write_atomic(self.p.seat_last, ME.pw_name + "\n")), True),
        ):
            with self.subTest(label):
                for f in (self.p.conf, self.p.params, self.p.bind, self.p.report, self.p.seat_last):
                    prov.unlink(f)
                self.patch(prov, "seat0_user", lambda rng: None)
                self.patch(prov, "autologin_user", lambda etc: None)
                setup_boot()
                # 1. Boot (no seat0 session yet)
                self.assertEqual(self.run_(), 0)
                self.assertNotEqual(self.record()["seat_how"], "seat0")
                # 2. Login on seat0 (no handover needed: provisioned == user)
                self.patch(prov, "seat0_user", lambda rng: ME.pw_name)
                if run_seat_before_fill:
                    with mock.patch.object(prov, "refresh_seat_session"):
                        self.assertIs(prov.seat_round(self.args("seat"), self.p), False)
                files = (self.p.conf, self.p.params, self.p.bind, self.p.report)
                before = [pathlib.Path(f).read_bytes() for f in files]
                # 3. Disk fills, then 4. Wake
                with self.full_disk(), mock.patch.object(prov.time, "strftime", lambda *a: "later"):
                    self.assertEqual(self.run_(), 0)
                    # Seat refresh on an already-full disk must not fail on seat-user either
                    with mock.patch.object(prov, "refresh_seat_session"):
                        self.assertIs(prov.seat_round(self.args("seat"), self.p), False)
                self.assertEqual([pathlib.Path(f).read_bytes() for f in files], before)
                for d in (self.p.etc, self.p.state):
                    self.assertEqual([n for n in os.listdir(d) if ".new" in n], [])

    def test_full_disk_first_wake_after_login_greeter_handover(self):
        # Boot -> greeter handover login (including to a second user) -> full
        # disk -> wake on a display-manager desktop: handover updates
        # speakerguardd.conf via rehost_conf() without rewriting provision.json.
        users = {
            ME.pw_name: ME,
            "bob": types.SimpleNamespace(pw_name="bob", pw_uid=ME.pw_uid + 1, pw_gid=ME.pw_gid,
                                         pw_dir="/tmp", pw_shell="/bin/bash"),
            "gdm-greeter": types.SimpleNamespace(pw_name="gdm-greeter", pw_uid=60578, pw_gid=60578,
                                                 pw_dir="/nonexistent", pw_shell="/usr/bin/nologin"),
        }
        self.patch(prov, "by_name", lambda n: users.get(n))
        self.patch(prov.pwd, "getpwnam", lambda n: users[n])
        self.patch(prov, "regular_users", lambda rng: sorted([ME.pw_name, "bob"]))
        self.patch(prov, "starts_at_boot", lambda u: True)
        self.patch(prov, "unit_state", lambda u: ("active", False, 77))
        self.patch(prov, "session_stop", lambda *a, **k: {"stopped": [], "killed": [], "stuck": [], "seconds": 0.0})
        self.patch(prov, "session_start", lambda *a, **k: [])
        self.patch(prov, "refresh_session", lambda *a, **k: None)
        self.patch(prov, "restart_released", lambda *a, **k: None)
        self.patch(prov, "restore_stopped_sockets", lambda *a, **k: [])
        self.patch(prov, "ensure_pipewire_graph_requirement", lambda *a, **k: None)
        self.patch(prov, "late_session", lambda uid: os.path.join(self.t, "no-late"))
        real_run = prov.subprocess.run

        def fake_run(cmd, **kw):
            if cmd and cmd[0] == "systemctl":
                return prov.subprocess.CompletedProcess(cmd, 0, "", "")
            return real_run(cmd, **kw)
        self.patch(prov.subprocess, "run", fake_run)

        # 1. Boot with previous user ME
        os.makedirs(self.p.state, exist_ok=True)
        prov.write_atomic(self.p.seat_last, ME.pw_name + "\n")
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.record()["seat_user"], ME.pw_name)
        self.assertEqual(self.record()["seat_how"], "last seat0 user")
        os.makedirs(self.p.graph, exist_ok=True)
        prov.write_atomic(self.p.graph_state, f"result=pass\nuser={ME.pw_name}\n")

        # 2a. Greeter takes seat0; wake while still at the greeter on full disk
        self.patch(prov, "seat0_greeter", lambda: "gdm-greeter")
        self.assertIs(prov.seat_round(self.args("seat"), self.p), True)
        self.assertEqual(prov.read_kv(self.p.conf)["SGV2_USER"], "gdm-greeter")
        files = (self.p.conf, self.p.params, self.p.bind, self.p.report)
        before = [pathlib.Path(f).read_bytes() for f in files]
        with self.full_disk(), mock.patch.object(prov.time, "strftime", lambda *a: "later"):
            self.assertEqual(self.run_(), 0)
        self.assertEqual([pathlib.Path(f).read_bytes() for f in files], before)

        # 2b. Second user bob logs in through the greeter (handover updates
        # speakerguardd.conf and seat-user, leaves provision.json on boot's ME)
        self.patch(prov, "seat0_greeter", lambda: None)
        self.patch(prov, "seat0_user", lambda rng: "bob")
        self.assertIs(prov.seat_round(self.args("seat"), self.p), True)
        self.assertEqual(prov.read_kv(self.p.conf)["SGV2_USER"], "bob")
        self.assertEqual(self.record()["seat_user"], ME.pw_name)

        # 3. Disk fills, then 4. Wake as bob
        files_with_last = (*files, self.p.seat_last)
        before_bob = [pathlib.Path(f).read_bytes() for f in files_with_last]
        with self.full_disk(), mock.patch.object(prov.time, "strftime", lambda *a: "later2"):
            self.assertEqual(self.run_(), 0)
        self.assertEqual([pathlib.Path(f).read_bytes() for f in files_with_last], before_bob)
        for d in (self.p.etc, self.p.state):
            self.assertEqual([n for n in os.listdir(d) if ".new" in n], [])

        # 5. Another user on seat0 without handover still fails closed even
        # though provision.json still holds ME from boot.
        self.patch(prov, "seat0_user", lambda rng: ME.pw_name)
        with self.full_disk():
            self.assertEqual(self.run_(), 1)
        for f in (self.p.conf, self.p.params):
            self.assertFalse(os.path.exists(f), f)

    def test_a_full_disk_never_keeps_what_changed(self):
        # Another seat user, another blob, another model, or another tuning /
        # volume-limit configuration: the old files say something else, so the
        # speakers fail closed and never keep a stale limit.
        import gen
        for label, change, reset in (
            ("seat user", lambda: self.patch(prov, "regular_users", lambda rng: ["root"]),
             lambda: self.patch(prov, "regular_users", lambda rng: [ME.pw_name])),
            ("macos build", lambda: self.ctl({"build": "25H1"}), lambda: self.ctl({})),
            ("tuning digest / limits", lambda: self.ctl({"digest": "d2"}), lambda: self.ctl({})),
            ("speaker identity / aid", lambda: self.ctl({"aid": "AID10"}), lambda: self.ctl({})),
            ("model / board", lambda: (self.board("j314s"), self.ctl({"board": "j314s"})),
             lambda: (self.board("j316s"), self.ctl({}))),
            ("tampered blob", self.tamper, lambda: None),
        ):
            with self.subTest(label):
                self.assertEqual(self.run_(), 0)
                change()
                with self.full_disk():
                    # If recompilation is triggered on a real full disk, the
                    # compiler cannot write params.bin either; also test with
                    # compile_blob raising ENOSPC on blob tamper.
                    if label == "tampered blob":
                        with mock.patch.object(prov, "compile_blob",
                                               side_effect=OSError(28, "No space left on device")):
                            self.assertEqual(self.run_(), 1)
                    else:
                        self.assertEqual(self.run_(), 1)
                for f in (self.p.conf, self.p.params):
                    self.assertFalse(os.path.exists(f), f"{label}: {f}")
                reset()
        # Voicing / volume-curve policy flip: refused even if params.bin were unchanged
        self.patch(gen, "voicing_enabled", lambda board: False)
        self.assertEqual(self.run_(), 0)
        self.patch(gen, "voicing_enabled", lambda board: True)
        with self.full_disk():
            self.assertEqual(self.run_(), 1)
        self.patch(gen, "voicing_enabled", lambda board: False)

    def test_full_disk_edge_cases_malformed_files_and_rename_cleanup(self):
        # Non-dict provision.json fails cleanly (no uncaught AttributeError).
        for bad_json in ("[]", "null"):
            with self.subTest(bad_json=bad_json):
                self.assertEqual(self.run_(), 0)
                prov.write_atomic(self.p.report, bad_json, mode=0o600)
                with self.full_disk():
                    self.assertEqual(self.run_(), 1)
        # Single-line speakerguardd.conf fails closed cleanly (no IndexError).
        self.assertEqual(self.run_(), 0)
        prov.write_atomic(self.p.conf, prov.GENERATED + " on earlier")
        with self.full_disk():
            self.assertEqual(self.run_(), 1)
        for f in (self.p.conf, self.p.params):
            self.assertFalse(os.path.exists(f), f)
        # write_atomic cleans up its temporary file when os.rename fails.
        target = os.path.join(self.t, "atomic-target")
        with mock.patch.object(prov.os, "rename", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                prov.write_atomic(target, "hello\n")
        self.assertEqual([n for n in os.listdir(self.t) if ".new" in n], [])

    def test_recompiles_only_on_a_change(self):
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.calls().count("compile"), 1)
        # Another bundle, another macOS build, another kernel, a changed blob.
        for change in (lambda: self.ctl({"digest": "d2"}), lambda: self.ctl({"digest": "d2", "build": "25H1"}),
                       lambda: self.rebind(kernel="7.0.0-other"), lambda: self.rebind(speaker_id="00000001"),
                       lambda: self.rebind(compiler="0.9:feedface"), lambda: self.rebind(unit="0" * 64),
                       self.tamper):
            n = self.calls().count("compile")
            change()
            self.assertEqual(self.run_(), 0)
            self.assertEqual(self.calls().count("compile"), n + 1)
            self.assertEqual(prov.read_kv(self.p.bind)["params_sha256"], prov.sha256_file(self.p.params))
        n = self.calls().count("compile")
        self.assertEqual(self.run_(force=True), 0)
        self.assertEqual(self.calls().count("compile"), n + 1)

    def tamper(self):
        with open(self.p.params, "ab") as f:
            f.write(b"x")

    def rebind(self, **kw):
        b = prov.read_kv(self.p.bind)
        b.update(kw)
        prov.write_atomic(self.p.bind, "".join(f"{k}={v}\n" for k, v in b.items()))

    def test_binds_the_unit_not_the_serial(self):
        self.assertEqual(self.run_(), 0)
        want = hashlib.sha256(b"aurora-speaker-unit-v1\0SYNTHETIC0A").hexdigest()
        self.assertEqual(prov.read_kv(self.p.bind)["unit"], want)
        for path in (self.p.bind, self.p.report, self.p.conf):
            with open(path, "rb") as f:
                self.assertNotIn(b"SYNTHETIC0A", f.read())
        # The unit ID is root-only at rest, on a pass and on a failure alike.
        for path in (self.p.bind, self.p.report):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)
        # Another Mac's extraction and a missing/malformed local identity
        # must never reuse a blob or compile in open-loop fallback mode.
        with open(os.path.join(self.dt, "serial-number"), "wb") as f:
            f.write(b"SYNTHETIC0B\0")
        self.assertEqual(self.run_(), 1)
        self.assert_closed("provenance")
        for path in (self.p.bind, self.p.report):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)
        os.unlink(os.path.join(self.dt, "serial-number"))
        self.assertEqual(self.run_(), 1)
        self.assert_closed("provenance")
        with open(os.path.join(self.dt, "serial-number"), "wb") as f:
            f.write(b"NOT ONE\0")
        self.assertEqual(prov.unit_id(self.dt), "malformed")
        self.assertEqual(self.run_(), 1)

    def test_logs_the_compilers_warnings(self):
        warn = "warning[unit-unbound] compile: the tuning bundle does not name the Mac it was collected on"
        self.ctl({"warnings": ["note[x] compile: quiet", warn]})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.run_(), 0)
        self.assertIn(warn, err.getvalue())
        self.assertNotIn("quiet", err.getvalue())

    def test_another_board_recompiles(self):
        self.assertEqual(self.run_(), 0)
        self.board("j413")
        self.ctl({"board": "j413"})
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.calls().count("compile"), 2)
        self.assertEqual(prov.read_kv(self.p.conf)["SGV2_MACHINE"], "j413")

    def assert_closed(self, why):
        self.assertFalse(os.path.exists(self.p.params))
        self.assertFalse(os.path.exists(self.p.conf))
        rec = self.record()
        self.assertEqual(rec["result"], "fail")
        self.assertTrue(any(why in r for r in rec["reasons"]), rec["reasons"])
        self.assertEqual(prov.read_kv(self.p.bind)["result"], "fail")

    def test_fails_closed_when_the_bundle_does_not_compile(self):
        self.assertEqual(self.run_(), 0)
        self.ctl({"digest": "d3", "compile_fails": True})
        self.assertEqual(self.run_(), 1)
        self.assert_closed("does not compile")
        self.assertTrue(any("spp3-channel-count" in r for r in self.record()["reasons"]))

    def test_fails_closed_without_a_bundle(self):
        self.assertEqual(self.run_(), 0)
        self.ctl({"no_bundle": True})
        self.assertEqual(self.run_(), 1)
        self.assert_closed("no usable speaker tuning bundle")

    def assert_deferred(self, why):
        """Nothing granted, as on a failure, but recorded as deferred."""
        self.assertFalse(os.path.exists(self.p.params))
        self.assertFalse(os.path.exists(self.p.conf))
        self.assertNotEqual(prov.read_kv(self.p.graph_state).get("result"), "pass")
        # (the raw-PCM rules, which only hide the raw PCMs, may stay)
        for d in ("pipewire", "wireplumber"):
            self.assertEqual(glob.glob(os.path.join(self.p.graph, d, "*.conf")), [])
        rec = self.record()
        self.assertEqual(rec["result"], "deferred")
        self.assertEqual(len(rec["reasons"]), 1, rec["reasons"])
        self.assertIn(why, rec["reasons"][0])
        self.assertEqual(prov.read_kv(self.p.bind)["result"], "deferred")

    def test_defers_without_a_seat_user(self):
        # A fresh install's first boot (no regular user before the first-run
        # wizard), or several users and nobody on seat0 yet: deferred, not
        # failed. Nothing is granted: no blob, no configuration, no graph,
        # even where an earlier boot left them.
        self.patch(prov, "seat0_greeter", lambda: None)
        for users, desc in (([], "0 regular users (none)"), (["alice", "bob"], "2 regular users (alice, bob)")):
            self.patch(prov, "regular_users", lambda rng: [ME.pw_name])
            self.assertEqual(self.run_(), 0)
            self.assertTrue(os.path.exists(self.p.conf))
            self.patch(prov, "regular_users", lambda rng, u=users: u)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.run_(), prov.EXIT_NO_SEAT)
            self.assert_deferred(f"no seat user: {desc}")
            self.assertIn("deferred on j316s", err.getvalue())
            self.assertNotIn("FAILED", err.getvalue())
            # aurora-speaker-upgrade retries on the first login by this text
            self.assertIn("no seat user:", err.getvalue())

    def test_defers_before_waiting_for_the_card(self):
        # Nobody to provision for: said before the card wait, never granted.
        self.patch(prov, "regular_users", lambda rng: [])
        waited = []
        self.patch(prov, "find_card", lambda *a, **k: waited.append(1) or (0, "AppleJ316"))
        self.assertEqual(self.run_(), prov.EXIT_NO_SEAT)
        self.assertEqual(waited, [])
        self.assert_deferred("no seat user")

    def test_no_seat_user_with_another_error_fails_closed(self):
        # The deferral is only for the expected pre-user state: when failing
        # closed itself goes wrong too, it is a real failure (exit 1).
        self.patch(prov, "regular_users", lambda rng: [])
        real = prov.fail_closed

        def broken(p, rec, reasons):
            real(p, rec, reasons)
            reasons.append(f"removing {p.params}: Permission denied")
        self.patch(prov, "fail_closed", broken)
        self.assertEqual(self.run_(), 1)
        self.assert_closed("no seat user")
        self.assertTrue(any("Permission denied" in r for r in self.record()["reasons"]))

    def test_real_errors_still_fail_closed_with_a_seat_user_pending(self):
        # A bundle that does not compile fails (exit 1, "fail") whether or not
        # a seat user exists: the deferral never hides a real error.
        self.patch(prov, "regular_users", lambda rng: [])
        self.ctl({"compile_fails": True})
        self.assertEqual(self.run_(), 1)
        self.assert_closed("does not compile")

    def test_first_login_completes_a_deferred_provisioning(self):
        # Boot: no user yet, deferred. The first regular login on seat0: the
        # seat watcher restarts the supervisor (which requires provisioning),
        # and provisioning passes with every check for that user.
        self.patch(prov, "regular_users", lambda rng: [])
        self.assertEqual(self.run_(), prov.EXIT_NO_SEAT)
        self.assert_deferred("no seat user")
        self.patch(prov, "seat0_greeter", lambda: None)
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return prov.subprocess.CompletedProcess(cmd, 0, "", "")
        self.patch(prov, "regular_users", lambda rng: [ME.pw_name])
        self.patch(prov, "seat0_user", lambda rng: ME.pw_name)
        a = self.args("seat")
        a.seat_pending = os.path.join(self.t, "no-seat-pending")
        a.upgrade_unit = prov.UPGRADE_UNIT
        with mock.patch.object(prov.subprocess, "run", run):
            self.assertEqual(prov.cmd_seat(a, self.p), 0)
        self.assertIn(["systemctl", "restart", "--no-block", "speakerguardd.service"], calls)
        # That restart runs provisioning again first (Requires=, After=)
        self.assertEqual(self.run_(), 0)
        rec = self.record()
        self.assertEqual(rec["result"], "pass")
        self.assertEqual((rec["seat_user"], rec["seat_how"]), (ME.pw_name, "seat0"))
        conf = prov.read_kv(self.p.conf)
        self.assertEqual(conf["SGV2_USER"], ME.pw_name)
        self.assertTrue(os.path.exists(self.p.params))
        self.assertIn("compile", self.calls())

    def test_fails_closed_without_a_card(self):
        def nocard(hw, want, wait, **kw):
            raise prov.Failed("no ALSA card bound to the device tree's sound node after 0 s")
        self.patch(prov, "find_card", nocard)
        self.assertEqual(self.run_(), 1)
        self.assert_closed("no ALSA card bound")

    def test_a_hand_written_conf_is_kept_aside(self):
        os.makedirs(self.p.etc)
        with open(self.p.conf, "w") as f:
            f.write('SGV2_ARGS="--pcm 1 --uid 1000 --params /x"\n')
        self.assertEqual(self.run_(), 0)
        self.assertTrue(prov.is_generated(self.p.conf))
        with open(self.p.conf + ".hand") as f:
            self.assertIn("--uid 1000", f.read())

    def test_explicit_bundle(self):
        b = os.path.join(self.t, "bundle")
        os.makedirs(b)
        self.assertEqual(self.run_(bundle=b), 0)
        self.assertEqual(prov.read_kv(self.p.conf)["SGV2_TUNING"], b)
        self.assertEqual(self.run_(bundle=os.path.join(self.t, "absent")), 1)
        self.assertEqual(self.run_(bundle=os.path.join(self.t, "a b")), 1)


class SeatMovesMeanwhile(Base):
    def test_seat0_changing_during_the_wait_for_the_card(self):
        me = pwd.getpwuid(os.getuid()).pw_name
        who = ["nobody"]
        self.patch(prov, "resolve_seat_user", lambda *a, **k: (who[0], "seat0"))

        def card(hw, want, wait, **k):
            who[0] = me
            return 0, want
        self.patch(prov, "find_card", card)
        self.assertEqual(self.run_(), 0)
        self.assertEqual(prov.read_kv(self.p.conf)["SGV2_USER"], me)


class Seat(Base):
    def test_order(self):
        # Stand-in users, so the test means the same as root (a package
        # build) and as anyone else: root is never a seat user.
        users = {"alice": 1000, "bob": 1001, "root": 0}
        self.patch(prov, "by_name", lambda n: pwd.struct_passwd((n, "x", users[n], users[n], "", "/", "/bin/sh"))
                   if n in users else None)
        p, ov = self.p, {}
        os.makedirs(p.state)
        # The only regular user.
        self.patch(prov, "regular_users", lambda rng: ["alice"])
        self.assertEqual(prov.resolve_seat_user(p, ov, (1000, 60000), self.t), ("alice", "only regular user"))
        # Several: none, until something names one.
        self.patch(prov, "regular_users", lambda rng: ["alice", "bob"])
        with self.assertRaises(prov.Failed):
            prov.resolve_seat_user(p, ov, (1000, 60000), self.t)
        self.patch(prov, "autologin_user", lambda etc: "root")
        with self.assertRaises(prov.Failed):
            prov.resolve_seat_user(p, ov, (1000, 60000), self.t)
        self.patch(prov, "autologin_user", lambda etc: "bob")
        self.assertEqual(prov.resolve_seat_user(p, ov, (1000, 60000), self.t), ("bob", "automatic login"))
        prov.write_atomic(p.seat_last, "alice\n")
        self.assertEqual(prov.resolve_seat_user(p, ov, (1000, 60000), self.t), ("alice", "last seat0 user"))
        self.patch(prov, "seat0_user", lambda rng: "bob")
        self.assertEqual(prov.resolve_seat_user(p, ov, (1000, 60000), self.t), ("bob", "seat0"))
        self.assertEqual(prov.resolve_seat_user(p, {"SGV2_SEAT_USER": "alice"}, (1000, 60000), self.t), ("alice", "provision.conf"))
        for bad in ("no-such-user-sgv2", "root"):
            with self.assertRaises(prov.Failed):
                prov.resolve_seat_user(p, {"SGV2_SEAT_USER": bad}, (1000, 60000), self.t)

    def test_uid_is_resolved_by_name_never_fixed(self):
        # The name is what is kept; the uid comes from the user database.
        self.patch(prov, "seat0_user", lambda rng: ME.pw_name)
        self.assertEqual(self.run_(), 0)
        conf = prov.read_kv(self.p.conf)
        self.assertEqual(conf["SGV2_UID"], str(pwd.getpwnam(ME.pw_name).pw_uid))
        with open(self.p.seat_last) as f:
            self.assertEqual(f.read().strip(), ME.pw_name)

    def test_autologin_files(self):
        etc = os.path.join(self.t, "etc")
        os.makedirs(os.path.join(etc, "gdm"))
        prov.autologin_user = self.saved.get((prov, "autologin_user"), prov.autologin_user)
        with open(os.path.join(etc, "gdm", "custom.conf"), "w") as f:
            f.write("[daemon]\nAutomaticLoginEnable=True\nAutomaticLogin=ryan\n")
        self.assertEqual(prov.autologin_user(etc), "ryan")
        with open(os.path.join(etc, "gdm", "custom.conf"), "w") as f:
            f.write("[daemon]\nAutomaticLoginEnable=False\nAutomaticLogin=ryan\n")
        self.assertIsNone(prov.autologin_user(etc))
        os.makedirs(os.path.join(etc, "sddm.conf.d"))
        with open(os.path.join(etc, "sddm.conf.d", "kde_settings.conf"), "w") as f:
            f.write("[Autologin]\nSession=plasma\nUser=chloe\n")
        self.assertEqual(prov.autologin_user(etc), "chloe")

    def seat_change(self, is_enabled, show, seat_pending=False, symlink=False):
        """seat0 changes to a regular user nobody provisioned (the first
        login on a fresh install). `is_enabled` is `systemctl is-enabled`'s
        exit status, `show` the unit's `systemctl show` properties. The
        systemctl calls made, in order."""
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            if cmd[1] == "is-enabled":
                return prov.subprocess.CompletedProcess(cmd, is_enabled)
            if cmd[1] == "show":
                out = "".join(f"{k}={v}\n" for k, v in show.items())
                return prov.subprocess.CompletedProcess(cmd, 0, out, "")
            return prov.subprocess.CompletedProcess(cmd, 0)
        self.patch(prov, "seat0_user", lambda rng: "alice")
        self.patch(prov.subprocess, "run", run)
        os.makedirs(self.p.state, exist_ok=True)
        marker = os.path.join(self.t, "seat-pending")
        if os.path.lexists(marker):
            os.unlink(marker)
        if symlink:
            target = os.path.join(self.t, "seat-target")
            with open(target, "w") as f:
                f.write("pending\n")
            os.symlink(target, marker)
        elif seat_pending:
            with open(marker, "w") as f:
                f.write("pending\n")
        a = self.args("seat")
        a.seat_pending = marker
        a.upgrade_unit = prov.UPGRADE_UNIT
        self.assertEqual(prov.cmd_seat(a, self.p), 0)
        return calls

    def restarted(self, calls, unit="speakerguardd.service"):
        return ["systemctl", "restart", "--no-block", unit] in calls

    def test_seat_retries_pending_upgrade_on_first_login(self):
        # Enabled (Fedora preset) and WantedBy-only (Arch): retry the boot upgrade
        # rather than restarting the supervisor directly.
        calls = self.seat_change(0, {}, seat_pending=True)
        self.assertTrue(self.restarted(calls, prov.UPGRADE_UNIT))
        self.assertFalse(self.restarted(calls))
        calls = self.seat_change(1, {"LoadState": "loaded", "UnitFileState": "disabled",
                                     "WantedBy": "multi-user.target", "RequiredBy": ""}, seat_pending=True)
        self.assertTrue(self.restarted(calls, prov.UPGRADE_UNIT))
        self.assertFalse(self.restarted(calls))
        # Disabled or masked upgrade unit: never started.
        calls = self.seat_change(1, {"LoadState": "loaded", "UnitFileState": "disabled",
                                     "WantedBy": "", "RequiredBy": ""}, seat_pending=True)
        self.assertFalse(self.restarted(calls, prov.UPGRADE_UNIT))
        self.assertFalse(self.restarted(calls))
        # A symlink marker is ignored (falls back to normal supervisor restart).
        calls = self.seat_change(0, {}, symlink=True)
        self.assertFalse(self.restarted(calls, prov.UPGRADE_UNIT))
        self.assertTrue(self.restarted(calls))

    def first_login(self, before_active, changes):
        """The first login on a Mac whose upgrade waits for a seat user, with
        the tuning already fetched. seat0 has no active session for the first
        `before_active` looks; `changes`: logind's seat file is replaced when
        the login becomes active. The systemctl calls made."""
        calls, looks = [], []
        state = os.path.join(self.t, "seat0")
        prov.write_atomic(state, "ACTIVE=\n")
        marker = os.path.join(self.t, "seat-pending")
        prov.write_atomic(marker, "pending\n")

        def user(rng):
            looks.append(1)
            if len(looks) <= before_active:
                if changes and len(looks) == before_active:
                    # Active right after this look: the path unit misses it
                    prov.write_atomic(state, f"ACTIVE={len(looks)}\n")
                return None
            return "alice"
        self.patch(prov, "seat0_user", user)
        self.patch(prov, "seat0_greeter", lambda: None)
        self.patch(prov, "starts_at_boot", lambda u: True)
        self.patch(prov, "SEAT_QUIET_S", 0.3)
        self.patch(prov, "SEAT_POLL_S", 0.01)
        self.patch(prov.subprocess, "run", lambda c, **k: calls.append(c) or prov.subprocess.CompletedProcess(c, 0, "", ""))
        os.makedirs(self.p.state, exist_ok=True)
        a = self.args("seat", seat_pending=marker, upgrade_unit=prov.UPGRADE_UNIT, seat_state=state)
        self.assertEqual(prov.cmd_seat(a, self.p), 0)
        return calls, len(looks)

    def test_login_becoming_active_while_the_follower_runs(self):
        # K114s, Arch GNOME, 2026-12-22: the download ended before the first
        # login, and the login became active just after the follower had
        # looked. Nothing retried the switch until the next restart.
        calls, _ = self.first_login(1, True)
        self.assertEqual([c for c in calls if c[1] == "restart"],
                         [["systemctl", "restart", "--no-block", prov.UPGRADE_UNIT]])

    def test_a_run_for_the_same_user_is_not_restarted(self):
        """speakerguardd#493: the first-run wizard's session ended seconds
        after the login and restarted the switch that was already running."""
        marker = os.path.join(self.t, "seat-pending")
        for note, sub, restarts in (("switching=alice", "start", 0), ("switching=alice", "auto-restart", 1),
                                    ("switching=alice", "dead", 1), ("switching=alice", "", 1),
                                    ("switching=alic", "start", 1), ("switching=bob", "start", 1), ("", "start", 1)):
            with self.subTest(note=note, sub=sub):
                calls = []
                prov.write_atomic(marker, f"then\n{note}\n")
                self.patch(prov, "seat0_user", lambda rng: "alice")
                self.patch(prov, "starts_at_boot", lambda u: True)
                self.patch(prov, "SEAT_QUIET_S", 0.01)
                self.patch(prov.subprocess, "run", lambda c, **k: calls.append(c) or prov.subprocess.CompletedProcess(
                    c, 0, sub + "\n" if "show" in c else "", ""))
                os.makedirs(self.p.state, exist_ok=True)
                a = self.args("seat", seat_pending=marker, upgrade_unit=prov.UPGRADE_UNIT)
                self.assertEqual(prov.cmd_seat(a, self.p), 0)
                self.assertEqual([c for c in calls if "restart" in c],
                                 [["systemctl", "restart", "--no-block", prov.UPGRADE_UNIT]] * restarts)

    def test_follower_ends_when_seat0_stays_quiet(self):
        calls, looks = self.first_login(5, False)
        self.assertEqual((calls, looks), ([], 1))

    def test_follower_ends_at_the_limit_on_a_seat_that_never_rests(self):
        state = os.path.join(self.t, "seat0")
        n = []

        def look(args, p):
            n.append(1)
            prov.write_atomic(state, f"{len(n)}\n")
            return False
        self.patch(prov, "seat_round", look)
        self.patch(prov, "SEAT_LIMIT_S", 0.3)
        self.patch(prov, "SEAT_QUIET_S", 0.2)
        self.patch(prov, "SEAT_POLL_S", 0.01)
        t0 = prov.time.monotonic()
        self.assertEqual(prov.cmd_seat(self.args("seat", seat_state=state), self.p), 0)
        self.assertLess(prov.time.monotonic() - t0, 5)
        self.assertGreater(len(n), 2)

    def test_seat_restarts_a_unit_the_package_wants_without_enabling_it(self):
        # Arch (alarm-aurora): pacman applies no presets, so the package ships
        # its multi-user.target.wants link in /usr/lib. `is-enabled` says
        # "disabled", but multi-user.target starts the unit every boot: the
        # first login must provision, not wait for the next boot.
        calls = self.seat_change(1, {"LoadState": "loaded", "UnitFileState": "disabled",
                                     "WantedBy": "multi-user.target", "RequiredBy": ""})
        self.assertTrue(self.restarted(calls))

    def test_seat_restarts_an_enabled_unit(self):
        # Fedora (presets) and `systemctl enable`: the link is in /etc.
        calls = self.seat_change(0, {})
        self.assertTrue(self.restarted(calls))

    def test_seat_leaves_a_unit_nothing_starts(self):
        # Disabled by the administrator where the link was in /etc: nothing
        # pulls the unit in, so nothing is provisioned.
        calls = self.seat_change(1, {"LoadState": "loaded", "UnitFileState": "disabled",
                                     "WantedBy": "", "RequiredBy": ""})
        self.assertFalse(self.restarted(calls))

    def test_seat_leaves_a_masked_unit(self):
        # Masked over the package's own link (the only way to turn it off on
        # Arch): the target still lists it, but it never starts.
        for load, state in (("masked", "masked"), ("loaded", "masked-runtime")):
            calls = self.seat_change(1, {"LoadState": load, "UnitFileState": state,
                                         "WantedBy": "multi-user.target", "RequiredBy": ""})
            self.assertFalse(self.restarted(calls))

    def test_seat_leaves_a_unit_systemctl_cannot_show(self):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return prov.subprocess.CompletedProcess(cmd, 1 if cmd[1] in ("is-enabled", "show") else 0, "", "")
        self.patch(prov, "seat0_user", lambda rng: "alice")
        self.patch(prov.subprocess, "run", run)
        os.makedirs(self.p.state, exist_ok=True)
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertFalse(self.restarted(calls))

    def test_uid_range(self):
        f = os.path.join(self.t, "login.defs")
        with open(f, "w") as fh:
            fh.write("# x\nUID_MIN                  1000\nUID_MAX 59999\n")
        self.assertEqual(prov.uid_range(f), (1000, 59999))
        self.assertEqual(prov.uid_range(os.path.join(self.t, "absent")), (1000, 60000))


REAL_SEAT0_USER = prov.seat0_user
REAL_REFRESH_SEAT = prov.refresh_seat_session


class Handover(Base):
    """The speakers move between the login screen's greeter and the login on
    seat0, without provisioning again."""

    def setUp(self):
        super().setUp()
        self.calls, self.session = [], []
        self.seat = ["gdm-greeter", "greeter", 5]
        self.users = {"gdm-greeter": 60578, "alice": 1000, "bob": 1001}
        self.patch(prov, "by_name", lambda n: types.SimpleNamespace(
            pw_name=n, pw_uid=self.users[n], pw_gid=1, pw_dir="/x",
            pw_shell="/usr/bin/nologin" if n == "gdm-greeter" else "/bin/bash") if n in self.users else None)
        self.patch(prov, "_seat0_active_session", lambda: tuple(self.seat) if self.seat else None)
        self.patch(prov, "seat0_user", REAL_SEAT0_USER)
        self.patch(prov, "starts_at_boot", lambda u: True)
        self.unit = ("active", False, 77)
        self.patch(prov, "unit_state", lambda u: self.unit)
        self.patch(prov.subprocess, "run", lambda c, **k: self.calls.append(c) or
                   prov.subprocess.CompletedProcess(c, 0, "", ""))
        self.stuck = []
        self.patch(prov, "session_stop", lambda p, u, *a: self.session.append(("stop", u, self.conf()["SGV2_USER"])) or
                   {"stopped": [], "killed": [], "stuck": self.stuck, "seconds": 0.0})
        self.patch(prov, "session_start", lambda p, g, wait=0: self.session.append(("start",)) or [])
        self.patch(prov, "refresh_session", lambda p, u, c, g: self.session.append(("refresh", u)))
        self.patch(prov, "session_restart", lambda p, u, g: self.session.append(("session-restart", u)))
        self.late = os.path.join(self.t, "late")
        self.patch(prov, "late_session", lambda uid: self.late)
        self.patch(prov, "refresh_seat_session", lambda *a, **k: self.session.append(("seat-refresh", a[1])))
        for d in (self.p.etc, self.p.state, self.p.graph, self.p.mic_graph, self.p.spatial_graph):
            os.makedirs(d, exist_ok=True)
        rec = {"time": "now", "board": "j413", "kernel": "k", "aid": "AID13", "macos_build": "B",
               "params_sha256": "0" * 64, "seat_how": "last seat0 user"}
        prov.write_atomic(self.p.conf, prov.conf_text(rec, "j413", "alice", 1000, "AppleJ413", 1, self.p, ""))
        prov.write_atomic(self.p.graph_state, "result=pass\nuser=alice\ndigest=d\nchanged_us=1\nvoicing_pre=true\n")
        prov.write_atomic(self.p.mic_state, "result=pass\nuser=alice\nuid=1000\nchain=c\n")
        prov.write_atomic(self.p.spatial_state, "result=pass\nuser=alice\nuid=1000\nsha256=s\n")

    def conf(self):
        return prov.read_kv(self.p.conf)

    def restarts(self):
        return [c for c in self.calls if c[:2] == ["systemctl", "restart"]]

    def seat_event(self, pinned=None):
        if pinned:
            prov.write_atomic(self.p.override, f"SGV2_SEAT_USER={pinned}\n")
        self.calls.clear()
        self.session.clear()
        self.assertEqual(prov.cmd_seat(self.args("seat", unit="speakerguardd-v2.service"), self.p), 0)

    ONLY_SUPERVISOR = ["systemctl", "restart", "--job-mode=ignore-dependencies", "speakerguardd-v2.service"]

    def test_greeter_login_logout(self):
        before = open(self.p.conf).read()
        self.seat_event()
        c = self.conf()
        self.assertEqual((c["SGV2_USER"], c["SGV2_UID"]), ("gdm-greeter", "60578"))
        self.assertEqual(c["SGV2_ARGS"], f"--card AppleJ413 --pcm 1 --uid 60578 --params {self.p.params}")
        self.assertEqual(self.restarts(), [self.ONLY_SUPERVISOR])
        # the old host let go while the configuration was still its own
        self.assertEqual(self.session[0], ("stop", "alice", "alice"))
        self.assertIn(("refresh", "gdm-greeter"), self.session)
        st = prov.read_kv(self.p.graph_state)
        self.assertEqual((st["result"], st["user"], st["digest"], st["voicing_pre"]), ("pass", "gdm-greeter", "d", "true"))
        self.assertGreater(int(st["changed_us"]), 1)
        self.assertEqual(prov.read_kv(self.p.spatial_state)["uid"], "60578")
        # the microphone stays the last login's, and the greeter is never remembered as one
        self.assertEqual(prov.read_kv(self.p.mic_state)["uid"], "1000")
        self.assertFalse(os.path.exists(self.p.seat_last))
        self.assertFalse(os.path.exists(self.p.handover))
        self.seat[:] = ["alice", "user", 9]
        self.seat_event()
        self.assertEqual(self.session[0], ("stop", "gdm-greeter", "gdm-greeter"))
        self.assertEqual(self.restarts(), [self.ONLY_SUPERVISOR])
        strip = lambda t: prov.re.sub(r"(?m)seat user .*$", "", t)  # noqa: E731
        self.assertEqual(strip(open(self.p.conf).read()), strip(before))
        self.assertEqual(open(self.p.seat_last).read(), "alice\n")
        self.seat[:] = ["gdm-greeter", "greeter", 12]
        self.seat_event()
        self.assertEqual(self.conf()["SGV2_UID"], "60578")

    def test_the_host_that_has_them_keeps_them(self):
        self.seat[:] = ["alice", "user", 9]
        self.seat_event()
        self.assertEqual((self.restarts(), self.session), ([], [("seat-refresh", "alice")]))

    def test_a_second_login_takes_the_microphone_too(self):
        self.seat[:] = ["bob", "user", 9]
        self.seat_event()
        self.assertEqual(prov.read_kv(self.p.mic_state)["uid"], "1001")
        self.assertEqual(prov.read_kv(self.p.mic_state)["chain"], "c")

    def test_a_greeter_with_another_dynamic_uid(self):
        self.seat_event()
        self.users["gdm-greeter"] = 60579
        self.seat_event()
        self.assertEqual(self.conf()["SGV2_UID"], "60579")

    def test_unprovisioned_greeter_gets_nothing(self):
        for state, conf in (("fail", True), ("off", True), ("pass", False)):
            prov.write_atomic(self.p.graph_state, f"result={state}\nuser=alice\n")
            if not conf:
                prov.unlink(self.p.conf)
            before = os.path.exists(self.p.conf) and open(self.p.conf).read()
            self.seat_event()
            self.assertEqual((self.restarts(), self.session), ([], []))
            self.assertEqual(os.path.exists(self.p.conf) and open(self.p.conf).read(), before)
        # a regular user's login there provisions, as before
        self.seat[:] = ["bob", "user", 9]
        self.seat_event()
        self.assertEqual(self.restarts(), [["systemctl", "restart", "--no-block", "speakerguardd-v2.service"]])

    def test_a_pinned_seat_user_keeps_the_speakers(self):
        self.seat_event(pinned="alice")
        self.assertEqual((self.conf()["SGV2_USER"], self.restarts()), ("alice", []))

    def test_boot_before_the_switch_test(self):
        # the supervisor's own start is queued behind the test: it reads the new configuration
        prov.write_atomic(self.p.graph_state, "result=pending\n")
        self.unit = ("inactive", True, 0)
        self.seat_event()
        self.assertEqual(self.conf()["SGV2_USER"], "gdm-greeter")
        self.assertEqual(self.restarts(), [])
        self.assertNotIn(("refresh", "gdm-greeter"), self.session)

    def test_boot_with_the_supervisor_in_its_start(self):
        # in its start checks (no main process yet) it reads the new configuration; past them it must restart
        self.unit = ("activating", True, 0)
        self.seat_event()
        self.assertEqual((self.conf()["SGV2_USER"], self.restarts()), ("gdm-greeter", []))
        self.seat[:] = ["alice", "user", 9]
        self.unit = ("activating", True, 77)
        self.seat_event()
        self.assertEqual(self.restarts(), [self.ONLY_SUPERVISOR])

    def test_an_old_host_that_will_not_stop_keeps_them(self):
        self.stuck = ["pipewire.service"]
        self.seat_event()
        self.assertEqual(self.conf()["SGV2_USER"], "alice")
        self.assertEqual(self.restarts(), [])
        self.assertEqual(self.session, [("stop", "alice", "alice"), ("start",)])
        self.assertFalse(os.path.exists(self.p.handover))

    def test_seat0_changing_meanwhile_is_seen(self):
        real = prov.refresh_session
        self.patch(prov, "refresh_session", lambda *a: (real(*a), self.seat.__setitem__(slice(None), ["alice", "user", 9])))
        self.seat_event()
        self.assertEqual(self.conf()["SGV2_USER"], "alice")

    def test_conf_that_is_not_the_generated_shape_is_refused(self):
        for bad in ("SGV2_USER=a\nSGV2_UID=1\n", 'SGV2_USER=a\nSGV2_USER=b\nSGV2_UID=1\nSGV2_ARGS="--uid 1 --params x"\n'):
            with self.assertRaises(prov.Failed):
                prov.rehost_conf(bad, "alice", 1000)
        with self.assertRaises(prov.Failed):
            prov.rehost_conf(open(self.p.conf).read(), 'x" y', 1000)

    def test_greeters_by_session_class(self):
        self.assertEqual(prov.seat0_greeter(), "gdm-greeter")
        self.assertIsNone(prov.seat0_user((1000, 60000)))
        self.seat[:] = ["root", "greeter", 1]
        self.users["root"] = 0
        self.assertIsNone(prov.seat0_greeter())
        self.seat[:] = ["alice", "user", 1]
        self.assertIsNone(prov.seat0_greeter())

    def test_the_new_session_waits_for_the_move(self):
        me = os.getuid()
        self.users["alice"], self.users["zed"] = 424242, me
        prov.write_atomic(self.p.conf, self.conf_for("alice", 424242))
        self.seat[:] = ["zed", "user", 9]
        naps = []

        def nap(s):
            naps.append(s)
            if len(naps) == 3:
                prov.write_atomic(self.p.handover, "zed\n")
                prov.write_atomic(self.p.conf, self.conf_for("zed", me))
            if len(naps) == 6:
                prov.unlink(self.p.handover)
        self.patch(prov.time, "sleep", nap)
        prov.wait_handover(self.p)
        self.assertEqual(len(naps), 6)
        # nobody else waits: another seat0 user, a pin, no v2 in this boot, the pre-start check
        prov.write_atomic(self.p.conf, self.conf_for("alice", 424242))
        for seat, state, pin, limit in ((["alice", "user", 9], "pass", "", 5), (["zed", "user", 9], "fail", "", 5),
                                        (["zed", "user", 9], "pass", "alice", 5), (["zed", "user", 9], "pass", "", 0)):
            naps.clear()
            self.seat[:] = seat
            prov.write_atomic(self.p.graph_state, f"result={state}\n")
            prov.write_atomic(self.p.override, f"SGV2_SEAT_USER={pin}\n" if pin else "")
            prov.wait_handover(self.p, limit)
            self.assertEqual(naps, [])

    def test_moves_and_provisioning_take_turns(self):
        import threading
        got, held = threading.Event(), threading.Event()

        def move():
            got.set()
            prov.handover(self.args("seat"), self.p, "gdm-greeter")
            held.set()
        with prov.host_lock(self.p):
            t = threading.Thread(target=move)
            t.start()
            got.wait()
            self.assertFalse(held.wait(0.2))
            # provisioning writes its answer before it lets go
            prov.write_atomic(self.p.conf, prov.rehost_conf(open(self.p.conf).read(), "bob", 1001))
        t.join(5)
        self.assertEqual(self.conf()["SGV2_USER"], "gdm-greeter")
        self.assertEqual(self.session[0], ("stop", "bob", "bob"))

    def test_activate_names_the_user_of_now(self):
        # seat0 changed while the graph was being generated
        prov.unlink(self.p.graph_state)

        def generate(p):
            prov.write_atomic(self.p.conf, prov.rehost_conf(open(self.p.conf).read(), "bob", 1001))
        self.patch(prov, "generate_graph", generate)
        self.patch(prov, "publish_voicing_parameters", lambda p, **k: None)
        self.assertEqual(prov.cmd_activate(self.args("activate"), self.p), 0)
        self.assertEqual(prov.read_kv(self.p.graph_state)["user"], "bob")

    def graph_user(self, wait=0):
        """graph-user as this test's own user: the speaker graph's links."""
        home = os.path.join(self.t, "home")
        dirs = {d: os.path.join(home, d) for d in ("pipewire", "wireplumber")}
        self.patch(prov, "user_conf_dirs", lambda: dirs)
        for d, n in (("pipewire", "sgv2-j413.conf"), ("wireplumber", "60-sgv2-j413.conf")):
            os.makedirs(os.path.join(self.p.graph, d), exist_ok=True)
            prov.write_atomic(os.path.join(self.p.graph, d, n), "x")
        os.makedirs(self.p.raw, exist_ok=True)
        import gen
        prov.write_atomic(os.path.join(self.p.raw, gen.RAW_RULES), "x")
        self.assertEqual(prov.cmd_graph_user(types.SimpleNamespace(switch_test_wait=wait), self.p), 0)
        d = dirs["pipewire"]
        return [n for n in (os.listdir(d) if os.path.isdir(d) else []) if n.startswith("sgv2")]

    def test_a_login_without_the_speaker_graph_starts_the_notice(self):
        import pwd
        calls = []
        self.patch(prov.subprocess, "run", lambda argv, **kw: calls.append(argv))
        person = types.SimpleNamespace(pw_uid=1000, pw_shell="/bin/bash")
        self.patch(pwd, "getpwuid", lambda uid: person)
        self.patch(prov, "regular", lambda pw, rng: pw.pw_uid >= 1000)
        prov.start_notice()
        self.assertEqual(calls[0][0], "systemd-run")
        self.assertEqual(calls[0][-2:], [os.path.join(prov.HERE, "speakerguardd-session"), "notice"])
        person.pw_uid = 120  # a login screen
        prov.start_notice()
        self.assertEqual(len(calls), 1)

        started = []
        self.patch(prov, "start_notice", lambda: started.append(1))
        self.patch(prov, "migrate_speaker_default", lambda *a: None)
        self.patch(prov, "user_conf_dirs", lambda: {d: os.path.join(self.t, "home", d) for d in ("pipewire", "wireplumber")})
        self.p.root = ""  # as on a Mac; every path stays in the test's tree
        prov.write_atomic(self.p.graph_state, "result=refused\n")
        prov.cmd_graph_user(types.SimpleNamespace(switch_test_wait=1), self.p)
        self.assertEqual(started, [1])
        prov.cmd_graph_user(types.SimpleNamespace(switch_test_wait=0), self.p)  # PipeWire's own pre-start check
        self.assertEqual(started, [1])
        prov.write_atomic(self.p.conf, f"SGV2_UID={os.getuid()}\n")
        prov.write_atomic(self.p.graph_state, "result=pass\n")
        prov.cmd_graph_user(types.SimpleNamespace(switch_test_wait=1), self.p)
        self.assertEqual(started, [1])

    def test_no_graph_while_the_move_is_under_way(self):
        # conf and state already name this user, the supervisor does not run for it yet
        me = os.getuid()
        self.users["zed"] = me
        self.seat[:] = ["zed", "user", 9]
        prov.write_atomic(self.p.conf, self.conf_for("zed", me))
        self.assertEqual(self.graph_user(), ["sgv2-j413.conf"])
        prov.write_atomic(self.p.handover, "zed\n")
        clock = [0.0]
        self.patch(prov.time, "monotonic", lambda: clock[0])
        self.patch(prov.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
        self.assertEqual(self.graph_user(wait=1), [])
        self.assertGreaterEqual(clock[0], prov.HANDOVER_WAIT_S)
        self.assertTrue(os.path.exists(self.late))
        # done: the next start of the session has it, and no note is left
        prov.unlink(self.p.handover)
        self.assertEqual(self.graph_user(wait=1), ["sgv2-j413.conf"])
        self.assertFalse(os.path.exists(self.late))
        # a session that never waited is held back too
        prov.write_atomic(self.p.handover, "zed\n")
        self.assertEqual(self.graph_user(), [])
        self.assertTrue(os.path.exists(self.late))

    def test_a_session_that_gave_up_waiting_is_restarted(self):
        # it starts between the new configuration and the end of the move
        run = prov.subprocess.run

        def restart(c, **k):
            if c[:2] == ["systemctl", "restart"]:
                prov.write_atomic(self.late, "")
            return run(c, **k)
        self.patch(prov.subprocess, "run", restart)
        self.seat_event()
        self.assertIn(("session-restart", "gdm-greeter"), self.session)
        self.assertNotIn(("refresh", "gdm-greeter"), self.session)

    def test_a_killed_move_is_made_again(self):
        prov.write_atomic(self.p.conf, self.conf_for("gdm-greeter", 60578))
        prov.write_atomic(self.p.handover, "gdm-greeter\n")
        self.seat_event()
        self.assertEqual(self.restarts(), [self.ONLY_SUPERVISOR])
        self.assertFalse(os.path.exists(self.p.handover))

    def conf_for(self, user, uid):
        return prov.rehost_conf(open(self.p.conf).read(), user, uid)


class HandoverStoppedSockets(Base):
    """Sockets stopped on a closing user (logout -> greeter handover) must be
    re-opened if the user logs back in before systemd --user exits."""

    def setUp(self):
        super().setUp()
        self.calls, self.session = [], []
        self.seat = ["gdm-greeter", "greeter", 5]
        self.users = {"gdm-greeter": 60578, "alice": 1000, "bob": 1001}
        self.managers = {
            "alice": FakeUserManager(active={"pipewire.socket", "pipewire-pulse.socket"}),
            "gdm-greeter": FakeUserManager(active=prov.SESSION_UNITS),
            "bob": FakeUserManager(active=prov.SESSION_UNITS),
        }
        self.user_states = {"alice": "closing", "gdm-greeter": "active", "bob": "active"}
        self.patch(prov, "by_name", lambda n: types.SimpleNamespace(
            pw_name=n, pw_uid=self.users[n], pw_gid=1, pw_dir="/x",
            pw_shell="/usr/bin/nologin" if n == "gdm-greeter" else "/bin/bash") if n in self.users else None)
        self.patch(prov, "_seat0_active_session", lambda: tuple(self.seat) if self.seat else None)
        self.patch(prov, "seat0_user", REAL_SEAT0_USER)
        self.patch(prov, "starts_at_boot", lambda u: True)
        self.patch(prov, "unit_state", lambda u: ("active", False, 77))
        self.patch(prov, "refresh_session", lambda p, u, c, g: self.session.append(("refresh", u)))
        self.patch(prov, "session_restart", lambda p, u, g: self.session.append(("session-restart", u)))
        self.patch(prov, "late_session", lambda uid: os.path.join(self.t, f"late-{uid}"))
        self.patch(prov, "refresh_seat_session", lambda *a, **k: self.session.append(("seat-refresh", a[1])))
        self.patch(prov, "user_systemctl", lambda u, *a, timeout=60: self.managers[u](u, *a, timeout=timeout))
        self.patch(prov.time, "monotonic", lambda: self.managers["alice"].now)
        self.patch(prov.time, "sleep", lambda s: setattr(self.managers["alice"], "now", self.managers["alice"].now + s))
        self.patch(prov.subprocess, "run", self._run)
        for d in (self.p.etc, self.p.state, self.p.graph, self.p.mic_graph, self.p.spatial_graph):
            os.makedirs(d, exist_ok=True)
        rec = {"time": "now", "board": "j413", "kernel": "k", "aid": "AID13", "macos_build": "B",
               "params_sha256": "0" * 64, "seat_how": "last seat0 user"}
        prov.write_atomic(self.p.conf, prov.conf_text(rec, "j413", "alice", 1000, "AppleJ413", 1, self.p, ""))
        prov.write_atomic(self.p.graph_state, "result=pass\nuser=alice\ndigest=d\nchanged_us=1\nvoicing_pre=true\n")
        prov.write_atomic(self.p.mic_state, "result=pass\nuser=alice\nuid=1000\nchain=c\n")
        prov.write_atomic(self.p.spatial_state, "result=pass\nuser=alice\nuid=1000\nsha256=s\n")

    def _run(self, cmd, **kw):
        self.calls.append(cmd)
        if cmd[:2] == ["loginctl", "show-user"]:
            return prov.subprocess.CompletedProcess(cmd, 0, self.user_states.get(cmd[2], "closing") + "\n", "")
        return prov.subprocess.CompletedProcess(cmd, 0, "", "")

    def seat_event(self):
        self.calls.clear()
        self.session.clear()
        self.assertEqual(prov.cmd_seat(self.args("seat", unit="speakerguardd-v2.service"), self.p), 0)

    def test_closing_logout_restores_stopped_sockets_on_quick_relogin(self):
        # alice logs out (State=closing); greeter takes seat0 and stops alice's sockets
        self.seat_event()
        alice = self.managers["alice"]
        self.assertEqual(alice.state["pipewire.socket"], "inactive")
        self.assertEqual(alice.state["pipewire-pulse.socket"], "inactive")
        self.assertFalse(os.path.exists(self.p.session_stopped))
        self.assertEqual(prov.read_kv(self.p.sockets_stopped), {"1000": "pipewire.socket,pipewire-pulse.socket"})
        # alice logs back in within UserStopDelaySec: pipewire.service pulls in
        # pipewire.socket, while pipewire-pulse.socket stays inactive.
        alice.state["pipewire.socket"] = "active"
        alice.calls.clear()
        self.user_states["alice"] = "active"
        self.seat[:] = ["alice", "user", 9]
        self.seat_event()
        starts = [c[1] for c in alice.calls if c[1][0] == "start"]
        self.assertEqual(starts, [("start", "--no-block", "pipewire-pulse.socket")])
        self.assertEqual(alice.state["pipewire-pulse.socket"], "active")
        self.assertFalse(os.path.exists(self.p.sockets_stopped))

    def test_closing_logout_fresh_user_manager_is_noop(self):
        self.seat_event()
        self.assertEqual(prov.read_kv(self.p.sockets_stopped), {"1000": "pipewire.socket,pipewire-pulse.socket"})
        # systemd --user exited and restarted fresh on a later login: both sockets are already active
        alice = self.managers["alice"]
        alice.state["pipewire.socket"] = "active"
        alice.state["pipewire-pulse.socket"] = "active"
        alice.calls.clear()
        self.user_states["alice"] = "active"
        self.seat[:] = ["alice", "user", 9]
        self.seat_event()
        self.assertEqual([c[1] for c in alice.calls if c[1][0] == "start"], [])
        self.assertFalse(os.path.exists(self.p.sockets_stopped))

    def test_closing_logout_does_not_enable_unused_pulse_socket(self):
        self.managers["alice"] = FakeUserManager(active={"pipewire.socket"})
        self.seat_event()
        self.assertEqual(prov.read_kv(self.p.sockets_stopped), {"1000": "pipewire.socket"})
        alice = self.managers["alice"]
        alice.state["pipewire.socket"] = "active"
        alice.calls.clear()
        self.user_states["alice"] = "active"
        self.seat[:] = ["alice", "user", 9]
        self.seat_event()
        self.assertEqual([c[1] for c in alice.calls if c[1][0] == "start"], [])
        self.assertEqual(alice.state["pipewire-pulse.socket"], "inactive")
        self.assertFalse(os.path.exists(self.p.sockets_stopped))

    def test_stopped_sockets_prunes_dead_uids_and_retries_after_unreachable_bus(self):
        # Simulate /run/user with alice (1000) alive and an old greeter (60578) gone
        os.makedirs(os.path.join(self.p.run_user, "1000"), exist_ok=True)
        prov.write_atomic(self.p.sockets_stopped, "60578=pipewire.socket,pipewire-pulse.socket\n")
        self.seat_event()
        self.assertEqual(prov.read_kv(self.p.sockets_stopped), {"1000": "pipewire.socket,pipewire-pulse.socket"})
        # On quick re-login while alice's user bus is momentarily unreachable, keep the record
        alice = self.managers["alice"]
        alice.session = False
        self.user_states["alice"] = "active"
        self.seat[:] = ["alice", "user", 9]
        self.seat_event()
        self.assertEqual(prov.read_kv(self.p.sockets_stopped), {"1000": "pipewire.socket,pipewire-pulse.socket"})
        # Once the bus is reachable, refresh_seat_session restores the socket and clears the record
        alice.session = True
        alice.state["pipewire.socket"] = "active"
        alice.calls.clear()
        self.patch(prov, "refresh_seat_session", REAL_REFRESH_SEAT)
        self.patch(prov, "expected_seat_alsa_nodes", lambda *a, **k: [])
        self.seat_event()
        self.assertEqual([c[1] for c in alice.calls if c[1][0] == "start"],
                         [("start", "--no-block", "pipewire-pulse.socket")])
        self.assertEqual(alice.state["pipewire-pulse.socket"], "active")
        self.assertFalse(os.path.exists(self.p.sockets_stopped))

    def test_logout_while_still_online_retries_only_the_socket_that_failed(self):
        # logind still sees a live session when the greeter takes over.
        # The background restart succeeds for PipeWire but loses Pulse.
        self.user_states["alice"] = "online"
        alice = self.managers["alice"]
        alice.start_states["pipewire-pulse.socket"] = "failed"
        self.seat_event()
        self.assertEqual(prov.read_kv(self.p.sockets_stopped), {"1000": "pipewire-pulse.socket"})
        self.assertFalse(os.path.exists(self.p.session_stopped))
        alice.start_states.clear()
        alice.calls.clear()
        self.user_states["alice"] = "active"
        self.seat[:] = ["alice", "user", 9]
        self.seat_event()
        self.assertEqual([args for _, args in alice.calls if args[0] == "start"],
                         [("start", "--no-block", "pipewire-pulse.socket")])
        self.assertEqual(alice.state["pipewire-pulse.socket"], "active")
        self.assertFalse(os.path.exists(self.p.sockets_stopped))

    def test_queued_socket_restore_is_retried_if_the_job_fails(self):
        self.seat_event()
        alice = self.managers["alice"]
        self.user_states["alice"] = "active"
        self.seat[:] = ["alice", "user", 9]
        alice.start_states["pipewire-pulse.socket"] = "activating"
        self.seat_event()
        self.assertEqual(prov.read_kv(self.p.sockets_stopped), {"1000": "pipewire-pulse.socket"})
        alice.state["pipewire-pulse.socket"] = "failed"
        alice.start_states.clear()
        self.patch(prov, "refresh_seat_session", REAL_REFRESH_SEAT)
        self.patch(prov, "expected_seat_alsa_nodes", lambda *a: [])
        self.seat_event()
        self.assertEqual(alice.state["pipewire-pulse.socket"], "active")
        self.assertFalse(os.path.exists(self.p.sockets_stopped))

    def test_active_background_user_restarts_without_sockets_record(self):
        self.user_states["alice"] = "active"
        self.seat[:] = ["bob", "user", 9]
        self.seat_event()
        alice = self.managers["alice"]
        self.assertEqual(alice.state["pipewire.socket"], "active")
        self.assertEqual(alice.state["pipewire-pulse.socket"], "active")
        self.assertFalse(os.path.exists(self.p.sockets_stopped))


class SeatSessionRefresh(Base):
    """When the already-provisioned seat user's PipeWire started before seat0
    login (lingered boot or pre-login SSH, before uaccess granted /dev/snd
    ACLs), nofail ALSA adapters were skipped and must be recovered on login."""

    SPK_CONF = (
        'context.objects = [\n'
        '    {   factory = adapter\n'
        '        flags = [ nofail ]\n'
        '        args = {\n'
        '            factory.name = api.alsa.pcm.sink\n'
        '            node.name    = "sgv2.speaker.j616"\n'
        '            api.alsa.path = "hw:CARD=AppleJ616,DEV=1"\n'
        '        }\n'
        '    }\n'
        '    {   factory = adapter\n'
        '        flags = [ nofail ]\n'
        '        args = {\n'
        '            factory.name = api.alsa.pcm.source\n'
        '            node.name    = "sgv2.sense.j616"\n'
        '            api.alsa.path = "hw:CARD=AppleJ616,DEV=2"\n'
        '        }\n'
        '    }\n'
        '    {   factory = adapter\n'
        '        flags = [ nofail ]\n'
        '        args = {\n'
        '            factory.name = support.null-audio-sink\n'
        '            node.name    = "sgv2.hold.j616"\n'
        '        }\n'
        '    }\n'
        ']\n'
    )
    MIC_CONF = (
        'context.objects = [\n'
        '    {   factory = adapter\n'
        '        flags = [ nofail ]\n'
        '        args = {\n'
        '            factory.name = api.alsa.pcm.source\n'
        '            node.name    = "sgv2.mic.raw.j616"\n'
        '            api.alsa.path = "hw:CARD=AppleJ616HPAI,DEV=0"\n'
        '        }\n'
        '    }\n'
        ']\n'
    )

    def setup_lingered_seat(self, user="alice", pw_state="active", pw_us=7_400_000, seat_us=10_727_468,
                            live_nodes=None, link_spk=True, link_mic=True, acl_ok=True,
                            installed_unit="speakerguardd-v2-graph.service"):
        os.makedirs(self.p.etc, exist_ok=True)
        os.makedirs(self.p.state, exist_ok=True)
        os.makedirs(os.path.join(self.p.graph, "pipewire"), exist_ok=True)
        os.makedirs(os.path.join(self.p.mic_graph, "pipewire"), exist_ok=True)
        os.makedirs(self.p.proc_asound, exist_ok=True)
        os.makedirs(self.p.dev_snd, exist_ok=True)
        prov.write_atomic(self.p.conf, f"SGV2_USER={user}\nSGV2_UID=1000\nSGV2_MACHINE=j616\n")
        spk_path = os.path.join(self.p.graph, "pipewire", "60-sgv2-j616.conf")
        mic_path = os.path.join(self.p.mic_graph, "pipewire", "sgv2-mic-j616.conf")
        prov.write_atomic(spk_path, self.SPK_CONF)
        prov.write_atomic(mic_path, self.MIC_CONF)
        prov.write_atomic(self.p.graph_state, f"result=pass\nuser={user}\ndigest=d1\nchanged_us=7376969\n")
        prov.write_atomic(self.p.mic_state, f"result=pass\nuser={user}\nuid=1000\npipewire=sgv2-mic-j616.conf\n")
        os.symlink("card1", os.path.join(self.p.proc_asound, "AppleJ616"))
        os.symlink("card0", os.path.join(self.p.proc_asound, "AppleJ616HPAI"))
        for dev in ("controlC0", "controlC1"):
            with open(os.path.join(self.p.dev_snd, dev), "w") as f:
                f.write("")
        if installed_unit:
            udir = os.path.join(self.root, "usr", "lib", "systemd", "user")
            os.makedirs(udir, exist_ok=True)
            with open(os.path.join(udir, installed_unit), "w") as f:
                f.write("[Unit]\n")
        conf_dir = os.path.join(self.t, "user-conf", "pipewire", "pipewire.conf.d")
        os.makedirs(conf_dir, exist_ok=True)
        if link_spk:
            os.symlink(spk_path, os.path.join(conf_dir, "60-sgv2-j616.conf"))
        if link_mic:
            os.symlink(mic_path, os.path.join(conf_dir, "sgv2-mic-j616.conf"))
        restarts = []
        pw_queries = []

        def fake_user_systemctl(u, *a, timeout=60):
            if a[:2] == ("show", "pipewire.service"):
                out = f"ActiveState={pw_state}\nActiveEnterTimestampMonotonic={pw_us}\n"
                return types.SimpleNamespace(returncode=0, stdout=out, stderr="")
            if a[:1] == ("show-environment",):
                return types.SimpleNamespace(returncode=0, stdout=f"XDG_CONFIG_HOME={os.path.join(self.t, 'user-conf')}\n", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_pw_nodes(u, timeout=10):
            pw_queries.append(u)
            return set(live_nodes) if live_nodes is not None else {"sgv2.hold.j616", "sgv2.voicing.j616"}

        self.patch(prov, "seat0_user", lambda rng: user)
        self.patch(prov, "seat0_session_start_us", lambda u: seat_us if u == user else None)
        self.patch(prov, "user_systemctl", fake_user_systemctl)
        self.patch(prov, "user_pipewire_conf_dir", lambda u: conf_dir)
        self.patch(prov, "user_pw_nodes", fake_pw_nodes)
        self.patch(prov, "user_can_access_devices", acl_ok if callable(acl_ok) else (lambda u, devs: bool(acl_ok)))
        self.patch(prov, "session_restart", lambda p, u, g: restarts.append((u, g)))
        self.patch(prov.time, "sleep", lambda s: None)
        return restarts, pw_queries, conf_dir

    def test_seat_restarts_lingered_pipewire_missing_alsa_nodes(self):
        restarts, pw_queries, _ = self.setup_lingered_seat()
        sys_calls = []
        self.patch(prov.subprocess, "run", lambda cmd, **kw: sys_calls.append(cmd) or prov.subprocess.CompletedProcess(cmd, 0, "", ""))
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [("alice", "speakerguardd-v2-graph.service")])
        self.assertEqual(pw_queries, ["alice"])
        # Supervisor itself was not restarted: the provisioned user did not change.
        self.assertEqual(sys_calls, [])

    def test_seat_skips_restart_when_alsa_nodes_already_present(self):
        # E.g. VT switch to a second session of the same user, or user in group audio.
        restarts, pw_queries, _ = self.setup_lingered_seat(
            live_nodes={"sgv2.speaker.j616", "sgv2.sense.j616", "sgv2.hold.j616", "sgv2.mic.raw.j616"},
        )
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [])
        self.assertEqual(pw_queries, ["alice"])

    def test_seat_skips_restart_when_pipewire_started_after_seat_login(self):
        restarts, pw_queries, _ = self.setup_lingered_seat(pw_us=11_000_000, seat_us=10_727_468)
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [])
        self.assertEqual(pw_queries, [])

    def test_seat_skips_restart_when_pipewire_inactive(self):
        # Never connects to pipewire-0 (and never socket-activates it) when inactive.
        restarts, pw_queries, _ = self.setup_lingered_seat(pw_state="inactive")
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [])
        self.assertEqual(pw_queries, [])

    def test_seat_skips_restart_when_conf_not_linked(self):
        # User conflict or unwritable wireplumber.conf.d left the fragments unlinked.
        restarts, pw_queries, conf_dir = self.setup_lingered_seat(link_spk=False, link_mic=False)
        with open(os.path.join(conf_dir, "60-sgv2-j616.conf"), "w") as f:
            f.write("# user's own file\n")
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [])
        self.assertEqual(pw_queries, [])

    def test_seat_waits_for_acl(self):
        seen = []
        answers = iter([False, True])

        def flaky_acl(u, devs):
            seen.append(list(devs))
            return next(answers, True)

        restarts, _, _ = self.setup_lingered_seat(acl_ok=flaky_acl)
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [("alice", "speakerguardd-v2-graph.service")])
        self.assertEqual(len(seen), 2)

    def test_seat_skips_when_devices_inaccessible(self):
        restarts, _, _ = self.setup_lingered_seat(acl_ok=False)
        self.assertFalse(prov.refresh_seat_session(self.p, "alice", acl_wait=0.0))
        self.assertEqual(restarts, [])

    def test_seat0_session_start_us_checks_user_and_class(self):
        def fake_run(name, cls, ts):
            def run(cmd, **kw):
                if "show-seat" in cmd:
                    return prov.subprocess.CompletedProcess(cmd, 0, "4\n", "")
                return prov.subprocess.CompletedProcess(cmd, 0, f"Name={name}\nClass={cls}\nTimestampMonotonic={ts}\n", "")
            return run
        self.patch(prov.subprocess, "run", fake_run("alice", "user", 10727468))
        self.assertEqual(prov.seat0_session_start_us("alice"), 10727468)
        self.assertIsNone(prov.seat0_session_start_us("bob"))
        self.patch(prov.subprocess, "run", fake_run("alice", "greeter", 10727468))
        self.assertEqual(prov.seat0_session_start_us("alice"), 10727468)
        self.patch(prov.subprocess, "run", fake_run("alice", "background", 10727468))
        self.assertIsNone(prov.seat0_session_start_us("alice"))
        self.patch(prov.subprocess, "run", fake_run("alice", "user", 0))
        self.assertIsNone(prov.seat0_session_start_us("alice"))

    def test_seat_refreshes_pinned_override_user_without_rewriting_seat_last(self):
        restarts, _, _ = self.setup_lingered_seat(user="alice")
        prov.write_atomic(self.p.override, "SGV2_SEAT_USER=alice\n")
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [("alice", "speakerguardd-v2-graph.service")])
        self.assertFalse(os.path.exists(self.p.seat_last))

        # A different user logging in on seat0 does not trigger a restart for the pinned user.
        restarts.clear()
        self.patch(prov, "seat0_user", lambda rng: "bob")
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [])

    def test_seat_mic_only_missing_node_restarts(self):
        restarts, _, _ = self.setup_lingered_seat(
            live_nodes={"sgv2.speaker.j616", "sgv2.sense.j616", "sgv2.hold.j616"},
        )
        self.assertEqual(prov.cmd_seat(self.args("seat"), self.p), 0)
        self.assertEqual(restarts, [("alice", "speakerguardd-v2-graph.service")])

    def test_graph_alsa_nodes_parses_all_packaged_configs(self):
        pw_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pipewire")
        j616 = prov.graph_alsa_nodes(os.path.join(pw_dir, "sgv2-j616.conf"))
        self.assertEqual(j616, [("sgv2.speaker.j616", "AppleJ616"), ("sgv2.sense.j616", "AppleJ616")])
        j274 = prov.graph_alsa_nodes(os.path.join(pw_dir, "sgv2-j274.conf"))
        self.assertEqual(j274, [("sgv2.speaker.j274", "AppleJ274")])
        mic = prov.graph_alsa_nodes(os.path.join(pw_dir, "sgv2-mic-j616.conf"))
        self.assertEqual(mic, [("sgv2.mic.raw.j616", "AppleJ616Mic")])

    def test_user_pw_nodes_uses_setpriv_and_parses_json(self):
        calls = []
        payload = json.dumps([
            {"id": 34, "info": {"props": {"node.name": "sgv2.speaker.j616"}}},
            {"id": 36, "info": {"props": {"node.name": "sgv2.hold.j616"}}},
        ])
        real_exists = prov.os.path.exists
        self.patch(prov.os.path, "exists", lambda p: p == f"/run/user/{ME.pw_uid}/pipewire-0" or real_exists(p))
        self.patch(prov.subprocess, "run", lambda cmd, **kw: calls.append((cmd, kw)) or prov.subprocess.CompletedProcess(cmd, 0, payload, ""))
        self.assertEqual(prov.user_pw_nodes(ME.pw_name), {"sgv2.speaker.j616", "sgv2.hold.j616"})
        cmd, kw = calls[0]
        self.assertEqual(cmd[:2], ["setpriv", f"--reuid={ME.pw_uid}"])
        self.assertEqual(cmd[-3:], ["pw-dump", "--no-colors", "Node"])
        self.assertEqual(kw["env"]["XDG_RUNTIME_DIR"], f"/run/user/{ME.pw_uid}")
        # Missing pipewire-0 socket returns None without calling pw-dump.
        calls.clear()
        self.patch(prov.os.path, "exists", lambda p: False if p.endswith("/pipewire-0") else real_exists(p))
        self.assertIsNone(prov.user_pw_nodes(ME.pw_name))
        self.assertEqual(calls, [])


class Graph(Base):
    def test_checked_voicing_blob_is_published_before_graph_start(self):
        self.provisioned()
        digest = prov.sha256_file(self.p.params)
        prov.write_atomic(self.p.bind, f"voicing_pre=true\nparams_sha256={digest}\n")
        prov.write_atomic(os.path.join(self.p.state, "selfcheck.bind"), f"result=pass\nparams_sha256={digest}\n")
        prov.publish_voicing_parameters(self.p)
        with open(self.p.published, "rb") as f:
            self.assertEqual(f.read(), b"blob d1")
        with open(self.p.params, "ab") as f:
            f.write(b"changed")
        with self.assertRaises(prov.Failed):
            prov.publish_voicing_parameters(self.p)
        with open(self.p.published, "rb") as f:
            self.assertEqual(f.read(), b"blob d1")


    def test_rollback_publishes_checked_interim_parameters_before_restarting_graph(self):
        self.provisioned()
        digest = prov.sha256_file(self.p.params)
        prov.write_atomic(self.p.bind, f"voicing_pre=false\nparams_sha256={digest}\n")
        prov.write_atomic(os.path.join(self.p.state, "selfcheck.bind"), f"result=pass\nparams_sha256={digest}\n")
        prov.publish_voicing_parameters(self.p, previous_voicing=True)
        with open(self.p.published, "rb") as f:
            self.assertEqual(f.read(), b"blob d1")

    def test_voicing_only_parameter_update_changes_graph_digest(self):
        self.provisioned()
        prov.write_atomic(self.p.bind, "voicing_pre=true\nparams_sha256=aaa\n")
        first = prov.graph_digest(self.p)
        prov.write_atomic(self.p.bind, "voicing_pre=true\nparams_sha256=bbb\n")
        self.assertNotEqual(first, prov.graph_digest(self.p))

    def test_speaker_target_hook_tracked_in_digest_and_cleared(self):
        import gen

        self.provisioned()
        hook = os.path.join(self.p.graph, "wireplumber", gen.SPEAKER_TARGET)
        prov.write_atomic(hook, gen.speaker_target_hook())
        first = prov.graph_digest(self.p)
        prov.write_atomic(hook, gen.speaker_target_hook() + "-- changed\n")
        self.assertNotEqual(first, prov.graph_digest(self.p))
        prov.clear_graph(self.p)
        self.assertFalse(os.path.exists(hook))


    def provisioned(self):
        self.assertEqual(self.run_(), 0)
        for d, n in (("pipewire", "sgv2-j316.conf"), ("wireplumber", "60-sgv2-j316.conf")):
            os.makedirs(os.path.join(self.p.graph, d), exist_ok=True)
            with open(os.path.join(self.p.graph, d, n), "w") as f:
                f.write("# graph\n")
        prov.write_atomic(self.p.graph_state, "result=pass\n")
        home = os.path.join(self.t, "home")
        os.environ["XDG_CONFIG_HOME"] = home
        return home

    def tearDown(self):
        os.environ.pop("XDG_CONFIG_HOME", None)
        super().tearDown()

    def test_links_for_the_seat_user_only(self):
        home = self.provisioned()
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        pw = os.path.join(home, "pipewire", "pipewire.conf.d", "sgv2-j316.conf")
        wp = os.path.join(home, "wireplumber", "wireplumber.conf.d", "60-sgv2-j316.conf")
        self.assertEqual(os.readlink(pw), os.path.join(self.p.graph, "pipewire", "sgv2-j316.conf"))
        self.assertTrue(os.path.islink(wp))
        self.assertEqual(prov.cmd_is_seat(self.args("is-seat"), self.p), 0)
        # Another seat user: the links go, and the helper does not start.
        conf = open(self.p.conf).read().replace(f"SGV2_UID={ME.pw_uid}", f"SGV2_UID={ME.pw_uid + 1}")
        prov.write_atomic(self.p.conf, conf)
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertFalse(os.path.lexists(pw) or os.path.lexists(wp))
        self.assertEqual(prov.cmd_is_seat(self.args("is-seat"), self.p), 1)

    def _cards(self, idx, card, name, pcms):
        a = self.p.proc_asound
        os.makedirs(a, exist_ok=True)
        with open(os.path.join(a, "cards"), "a") as f:
            f.write(f"{idx:2d} [{card:<15s}]: macaudio - {name}\n                      {name}\n")
        for d in pcms:
            os.makedirs(os.path.join(a, f"card{idx}", d), exist_ok=True)

    def test_card_layout(self):
        import gen
        self._cards(0, "AppleJ616HPAI", "MacBook Pro J616 HPAI", ["pcm0c"])
        self._cards(1, "AppleJ616", "MacBook Pro J616", ["pcm1p", "pcm2c"])
        self._cards(2, "AppleJ413", "MacBook Air J413", ["pcm0p", "pcm0c", "pcm1p", "pcm2c"])
        a = self.p.proc_asound
        self.assertEqual(prov.card_layout(1, gen.FIXTURE_DEVICES, a), ("MacBook Pro J616", True))
        self.assertEqual(prov.card_layout(2, gen.FIXTURE_DEVICES, a), ("MacBook Air J413", False))
        self.assertEqual(prov.card_layout(7, gen.FIXTURE_DEVICES, a), (None, False))

    def test_raw_rules_name_the_card_and_mark_ucm(self):
        """The speaker card's device loses its pro-audio profile; a card of
        speakers and sense alone is hidden from clients too; the UCM marker
        is written beside the rules."""
        import gen
        self._cards(0, "AppleJ316", "MacBook Pro J316", ["pcm0p", "pcm0c", "pcm1p", "pcm2c"])
        self.provisioned()
        text = open(os.path.join(self.p.raw, gen.RAW_RULES)).read()
        self.assertIn('api.alsa.card.name = "MacBook Pro J316"', text)
        self.assertIn("api.acp.disable-pro-audio = true", text)
        self.assertNotIn("asahi.hide-device", text)
        self.assertEqual(open(os.path.join(self.p.graph, gen.UCM_MARKER)).read(), "AppleJ316\n")
        only = gen.wireplumber_raw_conf("AppleJ616", {"speaker_dev": 7, "sense_dev": 9}, "MacBook Pro J616", True)
        self.assertIn("asahi.hide-device = true", only)
        self.assertIn("node.disabled = true", only)
        self.assertNotIn("api.alsa.card.name", gen.wireplumber_raw_conf("AppleJ616", {"speaker_dev": 7, "sense_dev": None}))

    def test_early_and_generated_rules_distinguish_duplex_pcm_directions(self):
        import gen

        card = "AppleJ316"
        devices = {"speaker_dev": 7, "sense_dev": 12}
        self._cards(0, card, "MacBook Pro J316", ["pcm7p", "pcm7c", "pcm12c"])
        self.assertEqual(prov.card_layout(0, devices, self.p.proc_asound), ("MacBook Pro J316", False))
        desc, _ = gen.machine("j316")
        for text in (gen.wireplumber_raw_conf(card, devices), gen.wireplumber_conf("j316", dict(desc, **devices))):
            rules = re.findall(r"\{ ([^{}]*api\.alsa\.pcm\.stream[^{}]*) \}", text)
            self.assertEqual(len(rules), 8)
            for direction, dev in (("playback", 7), ("capture", 12)):
                matching = [rule for rule in rules if f'api.alsa.pcm.stream = "{direction}"' in rule]
                self.assertEqual(len(matching), 4)
                self.assertTrue(any(f'hw:{card},{dev}"' in rule for rule in matching))
                self.assertTrue(any(f"alsa.device = {dev}," in rule for rule in matching))
                self.assertTrue(any(f'api.alsa.path = "~^hw:[0-9]+,{dev}(,|$)"' in rule for rule in matching))
                self.assertTrue(any(f'api.alsa.card.id = "{card}", api.alsa.pcm.device = {dev},' in rule for rule in matching))

    def test_raw_matches_cover_busy_pro_audio_and_non_acp_nodes(self):
        import gen

        def parse_rules(text):
            parsed = []
            for body in re.findall(r"\{ ([^{}]*api\.alsa\.pcm\.stream[^{}]*) \}", text):
                clause = {}
                for key, raw in re.findall(r'([A-Za-z0-9._-]+)\s*=\s*("[^"]*"|\d+)', body):
                    clause[key] = raw.strip('"')
                parsed.append(clause)
            return parsed

        def matches_any(rules, props):
            for clause in rules:
                ok = True
                for key, pat in clause.items():
                    val = props.get(key)
                    if val is None:
                        ok = False
                        break
                    if pat.startswith("~"):
                        if re.search(pat[1:], val) is None:
                            ok = False
                            break
                    elif val != pat:
                        ok = False
                        break
                if ok:
                    return True
            return False

        card = "AppleJ316"
        devices = {"speaker_dev": 1, "sense_dev": 2}
        desc, _ = gen.machine("j316")
        for text in (gen.wireplumber_raw_conf(card, devices), gen.wireplumber_conf("j316", dict(desc, **devices))):
            rules = parse_rules(text)
            self.assertTrue(matches_any(rules, {
                "api.alsa.path": "hw:AppleJ316,1", "api.alsa.pcm.stream": "playback",
            }))
            self.assertTrue(matches_any(rules, {
                "alsa.id": "AppleJ316", "alsa.device": "1",
                "api.alsa.path": "hw:0,1", "api.alsa.pcm.stream": "playback",
            }))
            # Pro Audio busy at probe: PipeWire omits alsa.device.
            self.assertTrue(matches_any(rules, {
                "alsa.id": "AppleJ316", "api.alsa.path": "hw:0,1",
                "api.alsa.pcm.stream": "playback", "device.profile.name": "pro-output-1",
            }))
            self.assertTrue(matches_any(rules, {
                "alsa.id": "AppleJ316", "api.alsa.path": "hw:3,1,0",
                "api.alsa.pcm.stream": "playback",
            }))
            self.assertTrue(matches_any(rules, {
                "alsa.id": "AppleJ316", "api.alsa.path": "hw:0,2",
                "api.alsa.pcm.stream": "capture", "device.profile.name": "pro-input-2",
            }))
            # Non-ACP nodes (api.alsa.use-acp = false): api.alsa.card.id + api.alsa.pcm.device.
            self.assertTrue(matches_any(rules, {
                "api.alsa.card.id": "AppleJ316", "api.alsa.pcm.device": "1",
                "api.alsa.path": "hw:0,1", "api.alsa.pcm.stream": "playback",
            }))
            self.assertTrue(matches_any(rules, {
                "api.alsa.card.id": "AppleJ316", "api.alsa.pcm.device": "2",
                "api.alsa.path": "hw:0,2", "api.alsa.pcm.stream": "capture",
            }))
            # Negative cases: wrong device number, wrong direction, wrong card.
            self.assertFalse(matches_any(rules, {
                "alsa.id": "AppleJ316", "api.alsa.path": "hw:0,10", "api.alsa.pcm.stream": "playback",
            }))
            self.assertFalse(matches_any(rules, {
                "alsa.id": "AppleJ316", "api.alsa.path": "hw:0,1", "api.alsa.pcm.stream": "capture",
            }))
            self.assertFalse(matches_any(rules, {
                "api.alsa.card.id": "AppleJ316", "api.alsa.pcm.device": "0",
                "api.alsa.path": "hw:0,0", "api.alsa.pcm.stream": "playback",
            }))
            self.assertFalse(matches_any(rules, {
                "api.alsa.card.id": "AppleJ316HPAI", "api.alsa.pcm.device": "1",
                "api.alsa.path": "hw:1,1", "api.alsa.pcm.stream": "playback",
            }))

    def test_mic_wireplumber_conf_covers_busy_pro_audio_and_non_acp_nodes(self):
        import gen

        def parse_matches(text):
            block = re.search(r"matches\s*=\s*\[\n(.*?)\n\s*\]", text, re.S)
            self.assertIsNotNone(block)
            parsed = []
            for body in re.findall(r"\{ ([^{}]+) \}", block.group(1)):
                clause = {}
                for key, raw in re.findall(r'([A-Za-z0-9._-]+)\s*=\s*("[^"]*"|\d+)', body):
                    clause[key] = raw.strip('"')
                parsed.append(clause)
            return parsed

        def matches_any(rules, props):
            for clause in rules:
                ok = True
                for key, pat in clause.items():
                    val = props.get(key)
                    if val is None:
                        ok = False
                        break
                    if pat.startswith("~"):
                        if re.search(pat[1:], val) is None:
                            ok = False
                            break
                    elif val != pat:
                        ok = False
                        break
                if ok:
                    return True
            return False

        desc = gen.mic_machine("j413")
        with_lp = dict(desc, lpmic_dev=1)
        with open(os.path.join(gen.PKG, "wireplumber", "61-sgv2-mic-j413.conf")) as f:
            shipped = f.read()
        for text, has_lp in ((gen.mic_wireplumber_conf(desc), False),
                             (shipped, False),
                             (gen.mic_wireplumber_conf(with_lp), True)):
            rules = parse_matches(text)
            # UCM and normal ACP/Pro Audio.
            self.assertTrue(matches_any(rules, {
                "api.alsa.path": "hw:AppleJ413Mic,0", "api.alsa.pcm.stream": "capture",
            }))
            self.assertTrue(matches_any(rules, {
                "alsa.id": "AppleJ413Mic", "alsa.device": "0",
                "api.alsa.path": "hw:0,0", "api.alsa.pcm.stream": "capture",
            }))
            # Pro Audio busy at probe: PipeWire omits alsa.device.
            self.assertTrue(matches_any(rules, {
                "alsa.id": "AppleJ413Mic", "api.alsa.path": "hw:0,0",
                "api.alsa.pcm.stream": "capture", "device.profile.name": "pro-input-0",
            }))
            self.assertTrue(matches_any(rules, {
                "alsa.id": "AppleJ413Mic", "api.alsa.path": "hw:3,0,0",
                "api.alsa.pcm.stream": "capture",
            }))
            # Non-ACP nodes (api.alsa.use-acp = false): api.alsa.card.id + api.alsa.pcm.device.
            self.assertTrue(matches_any(rules, {
                "api.alsa.card.id": "AppleJ413Mic", "api.alsa.pcm.device": "0",
                "api.alsa.path": "hw:0,0", "api.alsa.pcm.stream": "capture",
            }))
            # Low-power microphone PCM (lpai) when present.
            for props in (
                {"alsa.id": "AppleJ413Mic", "api.alsa.path": "hw:0,1",
                 "api.alsa.pcm.stream": "capture", "device.profile.name": "pro-input-1"},
                {"api.alsa.card.id": "AppleJ413Mic", "api.alsa.pcm.device": "1",
                 "api.alsa.path": "hw:0,1", "api.alsa.pcm.stream": "capture"},
            ):
                self.assertEqual(matches_any(rules, props), has_lp)
            # Negative cases: adjacent device number, opposite direction, wrong card.
            self.assertFalse(matches_any(rules, {
                "alsa.id": "AppleJ413Mic", "api.alsa.path": "hw:0,10", "api.alsa.pcm.stream": "capture",
            }))
            self.assertFalse(matches_any(rules, {
                "alsa.id": "AppleJ413Mic", "api.alsa.path": "hw:0,0", "api.alsa.pcm.stream": "playback",
            }))
            self.assertFalse(matches_any(rules, {
                "api.alsa.path": "hw:AppleJ413Mic,0", "api.alsa.pcm.stream": "playback",
            }))
            self.assertFalse(matches_any(rules, {
                "api.alsa.card.id": "AppleJ413", "api.alsa.pcm.device": "0",
                "api.alsa.path": "hw:0,0", "api.alsa.pcm.stream": "capture",
            }))

    def test_raw_rules_for_every_user_from_the_start(self):
        """Provisioning writes the raw-PCM rules; every user's session links
        them, before the self-check has passed and when not the seat user."""
        home = self.provisioned()
        raw = os.path.join(self.p.raw, "59-sgv2-raw.conf")
        self.assertTrue(os.path.exists(raw))
        text = open(raw).read()
        self.assertIn("node.disabled = true", text)
        self.assertNotIn("software-dsp", text)
        wpd = os.path.join(home, "wireplumber", "wireplumber.conf.d")
        # the self-check has not passed yet: the raw rules, not the graph
        prov.write_atomic(self.p.graph_state, "result=fail\n")
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertEqual(os.readlink(os.path.join(wpd, "59-sgv2-raw.conf")), raw)
        self.assertFalse(os.path.lexists(os.path.join(wpd, "60-sgv2-j316.conf")))
        # another user (a greeter): the raw rules too
        conf = open(self.p.conf).read().replace(f"SGV2_UID={ME.pw_uid}", f"SGV2_UID={ME.pw_uid + 1}")
        prov.write_atomic(self.p.conf, conf)
        prov.write_atomic(self.p.graph_state, "result=pass\n")
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertTrue(os.path.islink(os.path.join(wpd, "59-sgv2-raw.conf")))
        self.assertFalse(os.path.lexists(os.path.join(wpd, "60-sgv2-j316.conf")))

    def test_no_graph_in_this_boot(self):
        home = self.provisioned()
        prov.cmd_graph_user(self.args("graph-user"), self.p)
        # A boot without v2: the configuration stays in /etc, /run is empty.
        shutil.rmtree(self.p.graph)
        self.assertEqual(prov.cmd_is_seat(self.args("is-seat"), self.p), 1)
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertEqual(os.listdir(os.path.join(home, "pipewire", "pipewire.conf.d")), [])

    def test_the_seat_user_without_v2_this_boot_is_told_so(self):
        """A boot without v2 (no /run graph) or before the self-check passed:
        the seat user's session is told v2 is not provisioned in this boot,
        never that it is not the seat user."""
        self.provisioned()

        def said(cmd):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                getattr(prov, cmd)(self.args("graph-user"), self.p)
            return err.getvalue()

        shutil.rmtree(self.p.graph)
        out = said("cmd_graph_user")
        self.assertNotIn("is not the seat user", out)
        self.assertIn(f"uid {ME.pw_uid} is the seat user, but speakerguardd v2 is not provisioned in this boot", out)
        os.makedirs(self.p.graph)
        prov.write_atomic(self.p.graph_state, "result=pending\n")
        out = said("cmd_graph_user")
        self.assertNotIn("is not the seat user", out)
        self.assertIn("graph is not ready in this boot (result=pending)", out)
        out = said("cmd_is_seat")
        self.assertIn("not provisioned in this boot", out)
        # another user: told it is not the seat user, by name
        conf = open(self.p.conf).read().replace(f"SGV2_UID={ME.pw_uid}", f"SGV2_UID={ME.pw_uid + 1}")
        prov.write_atomic(self.p.conf, conf)
        for cmd in ("cmd_graph_user", "cmd_is_seat"):
            self.assertIn(f"uid {ME.pw_uid} is not the seat user ({ME.pw_name})", said(cmd))
        # nothing provisioned at all
        prov.write_atomic(self.p.conf, "# empty\n")
        self.assertIn("speakerguardd v2 is not provisioned (no seat user)", said("cmd_graph_user"))

    def test_a_foreign_file_is_left_alone(self):
        home = self.provisioned()
        d = os.path.join(home, "pipewire", "pipewire.conf.d")
        os.makedirs(d)
        with open(os.path.join(d, "sgv2-j316.conf"), "w") as f:
            f.write("# the user's own\n")
        with open(os.path.join(d, "10-mine.conf"), "w") as f:
            f.write("# the user's own\n")
        os.symlink("/usr/share/x.conf", os.path.join(d, "20-link.conf"))
        prov.cmd_graph_user(self.args("graph-user"), self.p)
        self.assertFalse(os.path.islink(os.path.join(d, "sgv2-j316.conf")))
        self.assertTrue(os.path.islink(os.path.join(d, "20-link.conf")))
        self.assertTrue(os.path.exists(os.path.join(d, "10-mine.conf")))

    def test_unwritable_home_does_not_fail(self):
        """A greeter or system user with an unwritable HOME (such as HOME=/)
        cannot create ~/.config, so graph-user logs the error and exits 0
        instead of crashing speakerguardd-v2-graph.service."""
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        self.provisioned()
        # Non-seat user (like a display-manager greeter with HOME=/).
        conf = open(self.p.conf).read().replace(f"SGV2_UID={ME.pw_uid}", f"SGV2_UID={ME.pw_uid + 1}")
        prov.write_atomic(self.p.conf, conf)
        ro_root = os.path.join(self.t, "ro-home")
        os.makedirs(ro_root)
        os.chmod(ro_root, 0o555)
        old_xdg = os.environ.pop("XDG_CONFIG_HOME", None)
        old_home = os.environ.get("HOME")
        os.environ["HOME"] = ro_root
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = prov.cmd_graph_user(self.args("graph-user"), self.p)
            self.assertEqual(rc, 0)
            self.assertIn("cannot link", err.getvalue())
            self.assertIn("no speaker graph here", err.getvalue())
            self.assertFalse(os.path.exists(os.path.join(ro_root, ".config")))
        finally:
            os.chmod(ro_root, 0o755)
            if old_xdg is not None:
                os.environ["XDG_CONFIG_HOME"] = old_xdg
            if old_home is not None:
                os.environ["HOME"] = old_home
            else:
                os.environ.pop("HOME", None)

    def test_unwritable_existing_dir_handles_stale_link_removal(self):
        """If an existing user conf.d directory becomes read-only, failing to
        remove a stale link logs and exits 0 rather than raising."""
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        home = self.provisioned()
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        conf = open(self.p.conf).read().replace(f"SGV2_UID={ME.pw_uid}", f"SGV2_UID={ME.pw_uid + 1}")
        prov.write_atomic(self.p.conf, conf)
        pwd = os.path.join(home, "pipewire", "pipewire.conf.d")
        os.chmod(pwd, 0o555)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = prov.cmd_graph_user(self.args("graph-user"), self.p)
            self.assertEqual(rc, 0)
            self.assertIn("cannot remove", err.getvalue())
        finally:
            os.chmod(pwd, 0o755)

    def test_seat_user_skips_graph_when_raw_rule_cannot_link(self):
        """For the seat user, link the WirePlumber raw-PCM rule before the
        PipeWire speaker graph, and skip (and clean up) the speaker graph if
        the raw rule cannot be linked so the session never gets a speaker
        graph without the raw-PCM hide rule."""
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        home = self.provisioned()
        pwd = os.path.join(home, "pipewire", "pipewire.conf.d")
        wpd = os.path.join(home, "wireplumber", "wireplumber.conf.d")
        os.makedirs(pwd)
        os.makedirs(wpd)
        # Seed a previously linked speaker graph in pipewire.conf.d to ensure
        # it is also removed if wireplumber.conf.d is now read-only without
        # the raw rule linked.
        pw_graph = os.path.join(pwd, "sgv2-j316.conf")
        os.symlink(os.path.join(self.p.graph, "pipewire", "sgv2-j316.conf"), pw_graph)
        os.chmod(wpd, 0o555)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = prov.cmd_graph_user(self.args("graph-user"), self.p)
            self.assertEqual(rc, 0)
            self.assertIn("cannot link", err.getvalue())
            self.assertIn("skipping speaker graph", err.getvalue())
            self.assertFalse(os.path.lexists(os.path.join(wpd, "59-sgv2-raw.conf")))
            self.assertFalse(os.path.lexists(pw_graph))
        finally:
            os.chmod(wpd, 0o755)
        # With wireplumber.conf.d writable again and pipewire.conf.d read-only,
        # the raw rule still links cleanly even though the PipeWire graph fails.
        os.chmod(pwd, 0o555)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = prov.cmd_graph_user(self.args("graph-user"), self.p)
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.islink(os.path.join(wpd, "59-sgv2-raw.conf")))
            self.assertFalse(os.path.lexists(pw_graph))
            self.assertIn("cannot link", err.getvalue())
        finally:
            os.chmod(pwd, 0o755)

    def test_seat_user_skips_graph_when_raw_rule_source_missing(self):
        """If the generated raw-PCM WirePlumber rule source is missing or
        unreadable, graph-user skips the speaker graph and removes any stale
        managed speaker-graph symlinks rather than leaving the graph active
        without the raw-PCM hide rule."""
        home = self.provisioned()
        pwd = os.path.join(home, "pipewire", "pipewire.conf.d")
        wpd = os.path.join(home, "wireplumber", "wireplumber.conf.d")
        os.makedirs(pwd)
        os.makedirs(wpd)
        pw_graph = os.path.join(pwd, "sgv2-j316.conf")
        wp_graph = os.path.join(wpd, "60-sgv2-j316.conf")
        os.symlink(os.path.join(self.p.graph, "pipewire", "sgv2-j316.conf"), pw_graph)
        os.symlink(os.path.join(self.p.graph, "wireplumber", "60-sgv2-j316.conf"), wp_graph)
        os.unlink(os.path.join(self.p.raw, "59-sgv2-raw.conf"))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = prov.cmd_graph_user(self.args("graph-user"), self.p)
        self.assertEqual(rc, 0)
        self.assertIn("source is unavailable", err.getvalue())
        self.assertIn("skipping speaker graph", err.getvalue())
        self.assertFalse(os.path.lexists(os.path.join(wpd, "59-sgv2-raw.conf")))
        self.assertFalse(os.path.lexists(pw_graph))
        self.assertFalse(os.path.lexists(wp_graph))

    def test_seat_user_fails_closed_when_unprotected_speaker_link_cannot_be_removed(self):
        """When raw-PCM protection is unavailable and a stale managed
        speaker-graph symlink cannot be removed, graph-user exits non-zero
        instead of returning success with an unprotected speaker graph."""
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        home = self.provisioned()
        pwd = os.path.join(home, "pipewire", "pipewire.conf.d")
        wpd = os.path.join(home, "wireplumber", "wireplumber.conf.d")
        os.makedirs(pwd)
        os.makedirs(wpd)
        pw_graph = os.path.join(pwd, "sgv2-j316.conf")
        os.symlink(os.path.join(self.p.graph, "pipewire", "sgv2-j316.conf"), pw_graph)
        os.chmod(wpd, 0o555)
        os.chmod(pwd, 0o555)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = prov.cmd_graph_user(self.args("graph-user"), self.p)
            self.assertEqual(rc, 1)
            self.assertIn("skipping speaker graph", err.getvalue())
            self.assertIn("cannot remove", err.getvalue())
            self.assertIn("raw-PCM protection is unavailable", err.getvalue())
            self.assertFalse(os.path.lexists(os.path.join(wpd, "59-sgv2-raw.conf")))
            self.assertTrue(os.path.islink(pw_graph))
        finally:
            os.chmod(pwd, 0o755)
            os.chmod(wpd, 0o755)

    def test_seat_user_fails_closed_when_raw_source_missing_and_speaker_link_stuck(self):
        """Missing raw rule source combined with an unremovable managed
        speaker-graph symlink also exits non-zero."""
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        home = self.provisioned()
        pwd = os.path.join(home, "pipewire", "pipewire.conf.d")
        os.makedirs(pwd)
        pw_graph = os.path.join(pwd, "sgv2-j316.conf")
        os.symlink(os.path.join(self.p.graph, "pipewire", "sgv2-j316.conf"), pw_graph)
        os.unlink(os.path.join(self.p.raw, "59-sgv2-raw.conf"))
        os.chmod(pwd, 0o555)
        try:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = prov.cmd_graph_user(self.args("graph-user"), self.p)
            self.assertEqual(rc, 1)
            self.assertIn("source is unavailable", err.getvalue())
            self.assertIn("cannot remove", err.getvalue())
            self.assertTrue(os.path.islink(pw_graph))
        finally:
            os.chmod(pwd, 0o755)

    def test_activate_while_the_switch_test_is_deferred(self):
        """Before login with the switch test deferred: no graph (an earlier
        one is removed), the seat user's session gets the raw-PCM rules
        alone, the session helper does not start, and nothing fails."""
        home = self.provisioned()
        prov.write_atomic(self.p.deferred, "kernel=k\n")
        self.assertEqual(prov.cmd_activate(self.args("activate"), self.p), 0)
        self.assertEqual(prov.read_kv(self.p.graph_state)["result"], "pending")
        self.assertEqual(os.listdir(os.path.join(self.p.graph, "pipewire")), [])
        self.assertEqual(os.listdir(os.path.join(self.p.graph, "wireplumber")), [])
        # The switch test passed after login: its activate generates the
        # graph while the test is still marked pending (until ExecStopPost).
        t = self.targets()
        self.pending(t)  # the run after login rewrote it with what it binds
        self.bound(t)
        from unittest import mock
        with mock.patch.object(prov, "generate_graph") as gen_fn,                 mock.patch.object(prov.subprocess, "run") as sub_run:
            self.assertEqual(prov.cmd_activate(self.args("activate"), self.p), 0)
        gen_fn.assert_called_once_with(self.p)
        sub_run.assert_not_called()
        self.assertEqual(prov.read_kv(self.p.graph_state)["result"], "pass")
        # The passing activate ends the pending state itself.
        self.assertFalse(os.path.exists(self.p.deferred))
        # A failed test: no pass, the graph stays down; the session starts
        # with the raw rules alone, and the helper does not start.
        prov.write_atomic(self.p.deferred, "kernel=k\n")
        prov.write_atomic(os.path.join(self.p.state, "selfcheck.bind"), "result=fail\n")
        self.assertEqual(prov.cmd_activate(self.args("activate"), self.p), 0)
        self.assertEqual(prov.read_kv(self.p.graph_state)["result"], "pending")
        os.unlink(self.p.deferred)
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        wpd = os.path.join(home, "wireplumber", "wireplumber.conf.d")
        self.assertEqual(os.listdir(wpd), ["59-sgv2-raw.conf"])
        self.assertEqual(prov.cmd_is_seat(self.args("is-seat"), self.p), 1)

    def test_activate_keeps_the_switch_test_pending_for_a_stale_record(self):
        """speakerguardd-selfcheck.service's ExecStartPost activate, after a
        `run --defer` that found no current pass: the pending file names what
        the next pass must bind, and a record that differs in any of it (the
        audio stack, the wiring derivation, the record version, the board, the
        card id: a card that came up under another id makes the deferring run
        name the new id while the old record still names the old one) or
        lacks a field (a 0.48 record has no "audio") is not current. No
        graph, and the file stays, so speakerguardd-switchtest runs the test.
        A pending file from an older self-check (no version) is never
        satisfied either."""
        self.provisioned()
        t = self.targets()
        from unittest import mock
        for name, kw in (("audio", dict(audio="a0")), ("no audio", dict(audio=None)), ("wiring", dict(wiring="w0")),
                         ("version", dict(version="2")), ("board", dict(board="j999")), ("card", dict(card="AppleJ316old")),
                         ("failed", dict(result="fail"))):
            with self.subTest(stale=name):
                self.pending(t)
                self.bound(t, **kw)
                with mock.patch.object(prov, "generate_graph") as gen_fn:
                    self.assertEqual(prov.cmd_activate(self.args("activate"), self.p), 0)
                gen_fn.assert_not_called()
                self.assertEqual(prov.read_kv(self.p.graph_state)["result"], "pending")
                self.assertTrue(os.path.exists(self.p.deferred))
        with self.subTest(stale="old pending file"):
            old = "".join(line + "\n" for line in t.splitlines() if not line.startswith(("version=", "audio=")))
            self.pending(old)
            self.bound(t)
            with mock.patch.object(prov, "generate_graph") as gen_fn:
                self.assertEqual(prov.cmd_activate(self.args("activate"), self.p), 0)
            gen_fn.assert_not_called()
            self.assertTrue(os.path.exists(self.p.deferred))

    def test_switch_test_activate_does_not_wait_on_the_session(self):
        """The switch test passed while the seat user's PipeWire runs (a
        switch in a live session): activate starts the user's graph unit and
        waits for it. That unit waits while the switch test is pending, so
        activate must end the pending state first, or the two wait on each
        other until the user manager's timeout and the switch test fails."""
        home = self.provisioned()
        t = self.targets()
        self.pending(t)
        self.bound(t)
        started = []

        def refresh(p, user, changed_us, unit):
            # systemctl --user start <unit>: runs graph-user to completion
            t = time.monotonic()
            self.assertEqual(prov.cmd_graph_user(self.args("graph-user", switch_test_wait=5), self.p), 0)
            started.append(time.monotonic() - t)
        self.patch(prov, "refresh_session", refresh)
        self.p.root = ""  # the paths stay under the test root; take the live-session branch
        from unittest import mock
        with mock.patch.object(prov, "generate_graph"):
            self.assertEqual(prov.cmd_activate(self.args("activate"), self.p), 0)
        self.assertEqual(len(started), 1)
        self.assertLess(started[0], 1.0)
        self.assertTrue(os.path.islink(os.path.join(home, "pipewire", "pipewire.conf.d", "sgv2-j316.conf")))

    def test_sessions_wait_for_a_pending_switch_test(self):
        """No session's PipeWire (and so WirePlumber, whose device probe opens
        the raw PCMs) starts while the switch test is pending; it starts with
        the graph once the test passed."""
        import threading
        home = self.provisioned()
        prov.write_atomic(self.p.deferred, "kernel=k\n")
        prov.write_atomic(self.p.graph_state, "result=pending\n")
        done = []

        def finish():
            time.sleep(0.4)
            prov.write_atomic(self.p.graph_state, "result=pass\n")
            os.unlink(self.p.deferred)
            done.append(time.monotonic())
        th = threading.Thread(target=finish)
        th.start()
        t = time.monotonic()
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user", switch_test_wait=10), self.p), 0)
        th.join()
        self.assertGreaterEqual(time.monotonic(), done[0])
        self.assertGreater(time.monotonic() - t, 0.35)
        self.assertTrue(os.path.islink(os.path.join(home, "pipewire", "pipewire.conf.d", "sgv2-j316.conf")))
        # bounded: a test that never ends does not keep PipeWire down forever
        prov.write_atomic(self.p.deferred, "kernel=k\n")
        t = time.monotonic()
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user", switch_test_wait=0.3), self.p), 0)
        self.assertLess(time.monotonic() - t, 2)

    def test_a_failed_run_clears_the_graph(self):
        self.provisioned()
        self.ctl({"digest": "d9", "compile_fails": True})
        self.assertEqual(self.run_(), 1)
        self.assertEqual(prov.read_kv(self.p.graph_state)["result"], "fail")
        self.assertEqual(os.listdir(os.path.join(self.p.graph, "pipewire")), [])



class Sleep(Base):
    """The sleep hold: set before sleep, cleared after the resume."""

    def test_hold_set_and_cleared(self):
        self.assertEqual(prov.cmd_sleep(self.args("sleep", sleep_wait=0), self.p), 0)
        self.assertTrue(os.path.exists(self.p.hold))
        self.assertTrue(self.p.hold.startswith(self.root))
        self.assertEqual(prov.cmd_wake(self.args("wake"), self.p), 0)
        self.assertFalse(os.path.exists(self.p.hold))
        # A resume without a hold (a sleep v2 did not see) is fine too
        self.assertEqual(prov.cmd_wake(self.args("wake"), self.p), 0)

    def test_wake_resets_every_unit_the_supervisor_starts(self):
        """Quick aborted sleeps start the supervisor, and with it each unit it
        requires, several times in a few seconds: one of them left at its
        start limit keeps the supervisor down."""
        with open(os.path.join(HERE, "..", "systemd", "speakerguardd.service")) as f:
            required = [u for line in f if line.startswith("Requires=") for u in line.strip().split("=", 1)[1].split()]
        self.assertTrue(required)
        self.p.root = ""  # the hold's path is already the test root's
        for unit in ("speakerguardd.service", "speakerguardd-v2.service"):
            with mock.patch.object(prov.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(prov.cmd_wake(self.args("wake", unit=unit), self.p), 0)
            reset, start = [c.args[0] for c in run.call_args_list]
            want = {u.replace("speakerguardd", unit.removesuffix(".service"), 1) for u in required} | {unit}
            self.assertEqual(reset[:2], ["systemctl", "reset-failed"])
            self.assertEqual(set(reset[2:]), want)
            self.assertEqual(start, ["systemctl", "start", "--no-block", unit])

    def test_session_helper_honours_the_hold(self):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("sgv2_session", os.path.join(HERE, "speakerguardd-session"))
        spec = importlib.util.spec_from_loader("sgv2_session", loader)
        ses = importlib.util.module_from_spec(spec)
        loader.exec_module(ses)
        self.assertEqual(ses.SLEEP_HOLD, prov.Paths().hold)

    def test_helper_amps_needs_a_fresh_report(self):
        self.assertIsNone(prov.helper_amps({}, 0))
        self.assertIsNone(prov.helper_amps({"SGV2_UID": "999999999"}, 0))

    def _helper_report(self):
        d = os.path.join(self.root, "run", "1000", "helper")
        os.makedirs(d, exist_ok=True)
        return os.path.join(d, "session")

    def _helper_amps(self):
        return prov.helper_amps({"SGV2_UID": "1000"}, 5, run=os.path.join(self.root, "run"))

    def test_helper_amps_reads_a_regular_report(self):
        with open(self._helper_report(), "w") as f:
            f.write("mono_ns=10 amps=0\n")
        self.assertIs(self._helper_amps(), False)

    def test_helper_amps_read_with_the_supervisors_limits(self):
        """Not following a link, not blocking on a FIFO, at most 255 bytes."""
        import threading
        path = self._helper_report()
        good = os.path.join(self.root, "report")
        with open(good, "w") as f:
            f.write("mono_ns=10 amps=1\n")
        os.symlink(good, path)
        self.assertIsNone(self._helper_amps())
        os.unlink(path)
        with open(path, "w") as f:
            f.write("mono_ns=10 amps=1" + " " * 300 + "\n")
        self.assertIsNone(self._helper_amps())
        os.unlink(path)
        os.mkfifo(path)
        out = []
        t = threading.Thread(target=lambda: out.append(self._helper_amps()), daemon=True)
        t.start()
        t.join(5)
        blocked = t.is_alive()
        if blocked:
            os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
            t.join(5)
        self.assertFalse(blocked, "blocked opening a FIFO report")
        self.assertEqual(out, [None])

    def _pcm(self, card, name, first):
        d = os.path.join(self.p.proc_asound, card, name, "sub0")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "status"), "w") as f:
            f.write(first + "\n")
        return os.path.join(d, "status")

    def test_open_pcms_are_the_graph_ones(self):
        gd = os.path.join(self.p.graph, "pipewire")
        os.makedirs(gd, exist_ok=True)
        with open(os.path.join(gd, "sgv2-j413.conf"), "w") as f:
            f.write('api.alsa.path          = "hw:CARD=AppleJ413,DEV=1"\n'
                    'api.alsa.path          = "hw:CARD=AppleJ413,DEV=2"\n')
        spk = self._pcm("AppleJ413", "pcm1p", "state: RUNNING")
        sense = self._pcm("AppleJ413", "pcm2c", "state: SETUP")
        # the headphone PCM is not the graph's: never waited for
        self._pcm("AppleJ413", "pcm0p", "state: RUNNING")
        self.assertEqual(prov.graph_pcms(self.p), [spk, sense])
        self.assertEqual(prov.open_pcms(self.p), [spk, sense])
        self._pcm("AppleJ413", "pcm1p", "closed")
        self.assertEqual(prov.open_pcms(self.p), [sense])
        self._pcm("AppleJ413", "pcm2c", "closed")
        self.assertEqual(prov.open_pcms(self.p), [])

    def test_open_pcms_without_a_graph(self):
        self.assertEqual(prov.open_pcms(self.p), [])

    def test_helper_suspends_under_the_hold_only_when_unlinked(self):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("sgv2_session", os.path.join(HERE, "speakerguardd-session"))
        spec = importlib.util.spec_from_loader("sgv2_session", loader)
        ses = importlib.util.module_from_spec(spec)
        loader.exec_module(ses)

        class G:
            def __init__(self, states, links):
                self.states, self._links = states, links
                self.objs = {}

            def node_id(self, name):
                return {"sgv2.speaker.j413": 10, "sgv2.sense.j413": 20}.get(name)

            def node_state(self, nid):
                return self.states.get(nid)

            def of_type(self, t):
                return [{"id": 11, "info": {"props": {"node.id": 10}}},
                        {"id": 21, "info": {"props": {"node.id": 20}}}] if t == "Port" else []

            def links(self):
                return self._links

            def ports(self, nid, d):
                return {}

        s = ses.Session("j413", {"card": "AppleJ413", "amps": 4, "sense": 8})
        spawned = []
        s._spawn = lambda key, argv: spawned.append(argv)
        # unlinks as pw-link -d (no persistent connection here)
        s.cli = None
        os.makedirs(self.p.sleep, exist_ok=True)
        hold = self.p.hold
        ses.SLEEP_HOLD = hold
        # no hold: a withdrawal unlinks, never suspends
        s.reconcile(G({10: "idle", 20: "running"}, []), False)
        self.assertEqual(spawned, [])
        open(hold, "w").close()
        # still linked: unlink first
        s.reconcile(G({10: "running", 20: "running"}, [(99, 5, 11)]), False)
        self.assertEqual(spawned, [["pw-link", "-d", "99"]])
        spawned.clear()
        s.reconcile(G({10: "idle", 20: "running"}, []), False)
        self.assertEqual(spawned, [["pw-cli", "send-command", "10", "Suspend", "{}"], ["pw-cli", "send-command", "20", "Suspend", "{}"]])
        spawned.clear()
        s.last_suspend = -10.0
        s.reconcile(G({10: "suspended", 20: "suspended"}, []), False)
        self.assertEqual(spawned, [])


class SpeakerIdRaw(unittest.TestCase):
    """speaker_id_raw reads aurora,speaker-id, else the legacy asahi name
    (LEGACY-ASAHI(2027-02-28))."""

    def test_aurora_name_then_legacy(self):
        with tempfile.TemporaryDirectory() as dt:
            os.mkdir(os.path.join(dt, "chosen"))
            self.assertEqual(prov.speaker_id_raw(dt), "-")
            with open(os.path.join(dt, "chosen", "asahi,speaker-id"), "wb") as f:
                f.write(b"\0\0\0\5")
            self.assertEqual(prov.speaker_id_raw(dt), "00000005")
            with open(os.path.join(dt, "chosen", "aurora,speaker-id"), "wb") as f:
                f.write(b"\0\0\0\3")
            self.assertEqual(prov.speaker_id_raw(dt), "00000003")


class UserManager(unittest.TestCase):
    """refresh_session reaches the seat user's own manager on the user's bus,
    as that user, never through machined (which fails from a system unit)."""

    def test_reaches_the_user_bus_as_the_user(self):
        me = pwd.getpwuid(os.getuid())
        rt = tempfile.mkdtemp()
        calls = []
        real_run, real_exists = prov.subprocess.run, prov.os.path.exists
        try:
            prov.subprocess.run = lambda cmd, **kw: calls.append((cmd, kw)) or prov.subprocess.CompletedProcess(cmd, 0, "", "")
            prov.os.path.exists = lambda p: p == f"/run/user/{me.pw_uid}/bus" or real_exists(p)
            r = prov.user_systemctl(me.pw_name, "show", "pipewire.service")
        finally:
            prov.subprocess.run, prov.os.path.exists = real_run, real_exists
            shutil.rmtree(rt)
        self.assertEqual(r.returncode, 0)
        cmd, kw = calls[0]
        self.assertNotIn("--machine", " ".join(cmd))
        self.assertEqual(cmd[:2], ["setpriv", f"--reuid={me.pw_uid}"])
        self.assertEqual(cmd[-4:], ["systemctl", "--user", "show", "pipewire.service"])
        self.assertEqual(kw["env"]["XDG_RUNTIME_DIR"], f"/run/user/{me.pw_uid}")
        self.assertEqual(kw["env"]["DBUS_SESSION_BUS_ADDRESS"], f"unix:path=/run/user/{me.pw_uid}/bus")

    def test_no_user_bus_is_no_session(self):
        me = pwd.getpwuid(os.getuid())
        real_exists = prov.os.path.exists
        try:
            prov.os.path.exists = lambda p: False if p.startswith("/run/user/") else real_exists(p)
            r = prov.user_systemctl(me.pw_name, "show", "pipewire.service")
        finally:
            prov.os.path.exists = real_exists
        self.assertNotEqual(r.returncode, 0)



class FakeUserManager:
    """A stand-in for the seat user's systemd --user (user_systemctl), on a
    fake clock: units stop at once, or (hung) ignore SIGTERM and stay
    "deactivating" until SIGKILL, as WirePlumber did on a swapping j414s."""

    def __init__(self, active, hung=(), unkillable=(), session=True):
        self.now = 0.0
        self.state = {u: ("active" if u in active else "inactive") for u in prov.SESSION_UNITS}
        self.start_states = {}
        self.hung, self.unkillable, self.session = set(hung), set(unkillable), session
        self.calls = []
        self.killed = []

    def monotonic(self):
        return self.now

    def sleep(self, t):
        self.now += t

    def __call__(self, user, *a, timeout=60):
        self.calls.append((self.now, a))
        self.now += 0.05
        if not self.session:
            return types.SimpleNamespace(returncode=1, stdout="", stderr="no user bus")
        if a[0] == "show":
            # PipeWire's stop waits for WirePlumber's (WirePlumber is ordered after it)
            for u in ("pipewire.service", "pipewire.socket"):
                if self.state.get(u) == "stopping" and self.state["wireplumber.service"] in ("inactive", "failed"):
                    self.state[u] = "inactive"
            units = [x for x in a[1:] if not x.startswith("--")]
            shown = lambda u: "active" if self.state[u] == "stopping" else self.state[u]  # noqa: E731
            out = "\n\n".join(f"Id={u}\nLoadState=loaded\nActiveState={shown(u)}" for u in units if u in self.state)
            return types.SimpleNamespace(returncode=0, stdout=out + "\n", stderr="")
        units = [x for x in a[1:] if not x.startswith("--")]
        if a[0] == "stop":
            for u in units:
                if u in self.hung:
                    self.state[u] = "deactivating"
                elif u in ("pipewire.service", "pipewire.socket") and "wireplumber.service" in self.hung:
                    self.state[u] = "stopping"  # queued behind WirePlumber, shown as active
                else:
                    self.state[u] = "inactive"
        elif a[0] == "kill":
            assert "--signal=SIGKILL" in a
            self.killed += units
            for u in units:
                if u not in self.unkillable:
                    self.state[u] = "failed"
        elif a[0] == "reset-failed":
            for u in units:
                if self.state.get(u) == "failed":
                    self.state[u] = "inactive"
        elif a[0] == "start":
            for u in units:
                if u in self.state:
                    self.state[u] = self.start_states.get(u, "active")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def verbs(self):
        return [c[1][0] for c in self.calls if c[1][0] != "show"]


class SessionStopStart(unittest.TestCase):
    """aurora-speaker-upgrade stops the seat user's audio session before the
    kernel's speaker interface switches and starts it after: bounded, with
    SIGKILL for a unit still stopping after the grace."""

    ALL = prov.SESSION_UNITS

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.p = prov.Paths(self.t)

    def tearDown(self):
        shutil.rmtree(self.t)

    @contextlib.contextmanager
    def manager(self, m):
        from unittest import mock
        with mock.patch.object(prov, "user_systemctl", m), mock.patch.object(prov.time, "monotonic", m.monotonic), \
                mock.patch.object(prov.time, "sleep", m.sleep), mock.patch.object(prov, "log", lambda *a: None):
            yield m

    def test_normal_stop_then_start(self):
        m = FakeUserManager(active=self.ALL)
        with self.manager(m):
            out = prov.session_stop(self.p, "u")
            self.assertEqual(out["stopped"], list(self.ALL))
            self.assertEqual((out["killed"], out["stuck"]), ([], []))
            self.assertLess(out["seconds"], 2)
            self.assertTrue(all(m.state[u] == "inactive" for u in self.ALL))
            self.assertEqual(prov.read_session_record(self.p), ("u", list(self.ALL)))
            self.assertNotIn("kill", m.verbs())
            self.assertEqual(prov.session_start(self.p, "speakerguardd-graph.service"), [])
        self.assertTrue(all(m.state[u] == "active" for u in self.ALL))
        self.assertFalse(os.path.exists(self.p.session_stopped))
        starts = [c[1] for c in m.calls if c[1][0] == "start"]
        # the graph unit links the graph before PipeWire reads its configuration
        self.assertEqual(starts[0], ("start", "speakerguardd-graph.service"))
        self.assertEqual(starts[1][:2], ("start", "--no-block"))
        self.assertNotIn("try-restart", m.verbs())

    def test_partial_start_retries_only_the_failed_unit(self):
        m = FakeUserManager(active=self.ALL)
        args = types.SimpleNamespace(graph_unit="speakerguardd-graph.service", start_wait=1.0)
        with self.manager(m):
            prov.session_stop(self.p, "u")
            m.start_states["wireplumber.service"] = "failed"
            self.assertEqual(prov.cmd_session_start(args, self.p), 1)
            self.assertEqual(prov.read_session_record(self.p), ("u", ["wireplumber.service"]))

            m.calls.clear()
            m.start_states.clear()
            self.assertEqual(prov.cmd_session_start(args, self.p), 0)
            starts = [a for _, a in m.calls if a[0] == "start"]
            self.assertEqual(starts, [("start", args.graph_unit), ("start", "--no-block", "wireplumber.service")])
        self.assertTrue(all(m.state[u] == "active" for u in self.ALL))
        self.assertFalse(os.path.exists(self.p.session_stopped))

    def test_pending_switch_test_queues_the_start(self):
        # A move at login while the switch test is pending holds the host
        # lock; the graph unit waits for the switch test, which ends only
        # after its activate takes that lock. A blocking start here held
        # both until the switch test timed out (J413, 120 s, speakers off).
        m = FakeUserManager(active=self.ALL)
        with self.manager(m):
            prov.session_stop(self.p, "u")
            os.makedirs(self.p.graph, exist_ok=True)
            prov.write_atomic(self.p.deferred, "")
            t0 = m.now
            self.assertEqual(prov.session_start(self.p, "speakerguardd-graph.service", wait=3.0), [])
            self.assertLess(m.now - t0, 0.5)
        starts = [c[1] for c in m.calls if c[1][0] == "start"]
        self.assertEqual(len(starts), 1)
        self.assertEqual(starts[0][:3], ("start", "--no-block", "speakerguardd-graph.service"))
        self.assertEqual(set(starts[0][3:]), set(self.ALL))
        self.assertFalse(os.path.exists(self.p.session_stopped))

    def test_pending_switch_test_failed_queue_keeps_the_record(self):
        m = FakeUserManager(active=self.ALL)
        real = m.__call__

        def mgr(user, *a, timeout=60):
            if a[0] == "start":
                m.calls.append((m.now, a))
                return types.SimpleNamespace(returncode=1, stdout="", stderr="no user bus")
            return real(user, *a, timeout=timeout)
        mgr.monotonic, mgr.sleep = m.monotonic, m.sleep
        with self.manager(mgr):
            prov.session_stop(self.p, "u")
            os.makedirs(self.p.graph, exist_ok=True)
            prov.write_atomic(self.p.deferred, "")
            down = prov.session_start(self.p, "g.service")
        self.assertEqual(down[0], "g.service")
        self.assertEqual(prov.read_session_record(self.p)[0], "u")

    def test_session_start_resets_failed_session_helper(self):
        self.assertEqual(prov.session_helper_unit("speakerguardd-graph.service"), "speakerguardd-session.service")
        self.assertEqual(prov.session_helper_unit("speakerguardd-v2-graph.service"), "speakerguardd-v2-session.service")
        self.assertIsNone(prov.session_helper_unit("g.service"))
        m = FakeUserManager(active=self.ALL)
        with self.manager(m):
            prov.session_stop(self.p, "u")
            self.assertEqual(prov.session_start(self.p, "speakerguardd-v2-graph.service"), [])
        resets = [c[1] for c in m.calls if c[1][0] == "reset-failed"]
        self.assertIn(("reset-failed", "speakerguardd-v2-session.service"), resets)
        # reset-failed runs before starting PipeWire so Wants= can bring it back up.
        reset_i = next(i for i, c in enumerate(m.calls) if c[1] == ("reset-failed", "speakerguardd-v2-session.service"))
        pw_start_i = next(i for i, c in enumerate(m.calls) if c[1][0] == "start" and "pipewire.service" in c[1])
        self.assertLess(reset_i, pw_start_i)

    def test_hung_wireplumber_is_killed_after_the_grace(self):
        m = FakeUserManager(active=self.ALL, hung={"wireplumber.service"})
        with self.manager(m):
            out = prov.session_stop(self.p, "u", grace=15, kill_wait=10)
        # only the unit that ignored SIGTERM; PipeWire, queued behind it, stops by itself
        self.assertEqual(out["killed"], ["wireplumber.service"])
        self.assertEqual(m.killed, ["wireplumber.service"])
        self.assertEqual(out["stuck"], [])
        self.assertTrue(all(m.state[u] == "inactive" for u in self.ALL))
        kill_at = [c[0] for c in m.calls if c[1][0] == "kill"]
        self.assertEqual(len(kill_at), 1)
        self.assertGreaterEqual(kill_at[0], 15)
        self.assertLess(kill_at[0], 17)
        self.assertLess(out["seconds"], 15 + 10 + prov.CALL_SLACK_S)
        self.assertEqual(m.state["wireplumber.service"], "inactive")  # reset-failed after the kill
        self.assertIn("reset-failed", m.verbs())

    def test_unkillable_is_bounded_and_fails(self):
        m = FakeUserManager(active=self.ALL, hung={"wireplumber.service"}, unkillable={"wireplumber.service"})
        with self.manager(m):
            out = prov.session_stop(self.p, "u", grace=15, kill_wait=10)
            self.assertEqual(out["stuck"], ["wireplumber.service"])
            self.assertLessEqual(m.now, 15 + 10 + prov.CALL_SLACK_S + 1)
            a = types.SimpleNamespace(user="u", stop_grace=15, kill_wait=10, etc="/etc")
            self.assertEqual(prov.cmd_session_stop(a, self.p), 1)

    def test_only_what_ran_starts_again(self):
        m = FakeUserManager(active={"pipewire.socket", "pipewire.service", "wireplumber.service"})
        with self.manager(m):
            prov.session_stop(self.p, "u")
            self.assertEqual(prov.read_session_record(self.p)[1], ["pipewire.socket", "wireplumber.service", "pipewire.service"])
            prov.session_start(self.p, "g.service")
        self.assertEqual(m.state["pipewire-pulse.service"], "inactive")
        self.assertEqual(m.state["pipewire-pulse.socket"], "inactive")
        self.assertEqual(m.state["wireplumber.service"], "active")

    def test_a_second_stop_keeps_the_first_record(self):
        # the rollback stops again (nothing runs any more) and must still
        # start what ran before the first stop
        m = FakeUserManager(active=self.ALL)
        with self.manager(m):
            prov.session_stop(self.p, "u")
            out = prov.session_stop(self.p, "u")
            self.assertEqual(out["stopped"], [])
            self.assertEqual(prov.read_session_record(self.p), ("u", list(self.ALL)))
            prov.session_start(self.p, "g.service")
        self.assertTrue(all(m.state[u] == "active" for u in self.ALL))

    def test_no_session(self):
        m = FakeUserManager(active=self.ALL, session=False)
        with self.manager(m):
            self.assertIsNone(prov.session_stop(self.p, "u"))
            self.assertEqual(prov.session_start(self.p, "g.service"), [])
        self.assertFalse(os.path.exists(self.p.session_stopped))
        self.assertEqual(m.verbs(), [])

    def test_failed_graph_unit_blocks_session_start_and_preserves_retry(self):
        m = FakeUserManager(active=self.ALL)
        real = m.__call__
        fail_graph = [True]

        def mgr(user, *a, timeout=60):
            if a[:2] == ("start", "speakerguardd-graph.service") and fail_graph[0]:
                m.calls.append((m.now, a))
                return types.SimpleNamespace(returncode=1, stdout="", stderr="stale speaker graph link could not be removed")
            return real(user, *a, timeout=timeout)
        mgr.monotonic, mgr.sleep = m.monotonic, m.sleep
        args = types.SimpleNamespace(graph_unit="speakerguardd-graph.service", start_wait=1.0)
        with self.manager(mgr):
            prov.session_stop(self.p, "u")
            # First attempt fails: PipeWire stays down, exit code is 1, record stays for retry.
            rc1 = prov.cmd_session_start(args, self.p)
            self.assertEqual(rc1, 1)
            self.assertTrue(os.path.exists(self.p.session_stopped))
            self.assertEqual(prov.read_session_record(self.p)[0], "u")
            starts = [c[1] for c in m.calls if c[1][0] == "start"]
            self.assertEqual(starts, [("start", "speakerguardd-graph.service")])
            self.assertTrue(all(m.state[u] == "inactive" for u in self.ALL))
            # Transient error clears: second attempt retries from preserved record and succeeds.
            fail_graph[0] = False
            rc2 = prov.cmd_session_start(args, self.p)
        self.assertEqual(rc2, 0)
        self.assertFalse(os.path.exists(self.p.session_stopped))
        self.assertTrue(all(m.state[u] == "active" for u in self.ALL))

    def test_pipewire_requires_dropin_uses_installed_v2_unit_name(self):
        # Without any installed graph unit file, no broken Requires= drop-in is written.
        self.assertIsNone(prov.ensure_pipewire_graph_requirement(self.p))
        self.assertFalse(os.path.exists(self.p.pipewire_graph_dropin))

        # Fedora/ALARM install speakerguardd-v2-graph.service while keeping
        # speakerguardd-provision unchanged: auto-detect and name that unit.
        udir = os.path.join(self.p.root, "usr/lib/systemd/user")
        os.makedirs(udir, exist_ok=True)
        v2_unit = os.path.join(udir, "speakerguardd-v2-graph.service")
        with open(v2_unit, "w") as f:
            f.write("[Unit]\nDescription=test\n")
        stub = os.path.join(self.p.root, "fake-provision")
        with open(stub, "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(stub, 0o755)
        self.assertEqual(
            prov.ensure_pipewire_graph_requirement(
                self.p, preferred="speakerguardd-graph.service", provision_bin=stub
            ),
            "speakerguardd-v2-graph.service",
        )
        with open(self.p.pipewire_graph_dropin) as f:
            text = f.read()
        self.assertNotIn("Requires=", text)
        self.assertIn("After=speakerguardd-v2-graph.service", text)
        self.assertIn(f'''ExecStartPre=/bin/sh -c 'test ! -x "$1" || exec "$1" graph-user --switch-test-wait 0' _ {stub}''', text)

        # While installed, a failing graph-user blocks PipeWire (ExecStartPre exits 1).
        import subprocess
        cmd = ["/bin/sh", "-c", 'test ! -x "$1" || exec "$1" graph-user --switch-test-wait 0', "_", stub]
        self.assertEqual(subprocess.run(cmd).returncode, 1)

        # With a deferred self-check marker still present after the ordered graph
        # unit already spent its wait, the pre-start check returns 0 immediately
        # without re-waiting or hitting PipeWire's 90s start timeout.
        os.makedirs(self.p.graph, exist_ok=True)
        with open(self.p.deferred, "w") as f:
            f.write("version=1\n")
        t0 = time.monotonic()
        real_prov = os.path.join(HERE, "speakerguardd-provision")
        xdg = os.path.join(self.p.root, "xdg")
        env = dict(os.environ, SGV2_PROVISION_ROOT=self.p.root, XDG_CONFIG_HOME=xdg)
        r_def = subprocess.run(
            ["/bin/sh", "-c", 'test ! -x "$1" || exec "$1" graph-user --switch-test-wait 0', "_", real_prov],
            env=env, capture_output=True, text=True, timeout=10,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(r_def.returncode, 0, r_def.stderr)
        self.assertLess(elapsed, 5.0)
        os.unlink(self.p.deferred)

        # If the package is erased without running any uninstall hook (both
        # unit and provision executable vanish while the runtime drop-in stays),
        # ExecStartPre self-disarms (exits 0) and has no dangling Requires=.
        os.unlink(stub)
        self.assertEqual(subprocess.run(cmd).returncode, 0)

        # When the unsuffixed upstream unit is installed and preferred, prefer it.
        os.unlink(v2_unit)
        with open(os.path.join(udir, "speakerguardd-graph.service"), "w") as f:
            f.write("[Unit]\nDescription=test\n")
        self.assertEqual(
            prov.ensure_pipewire_graph_requirement(self.p, preferred="speakerguardd-graph.service"),
            "speakerguardd-graph.service",
        )
        with open(self.p.pipewire_graph_dropin) as f:
            text = f.read()
        self.assertNotIn("Requires=", text)
        self.assertIn("After=speakerguardd-graph.service", text)

        # Explicit cleanup still removes the drop-in when invoked without a unit.
        os.unlink(os.path.join(udir, "speakerguardd-graph.service"))
        self.assertIsNone(prov.ensure_pipewire_graph_requirement(self.p, preferred="speakerguardd-graph.service"))
        self.assertFalse(os.path.exists(self.p.pipewire_graph_dropin))

    def test_pipewire_requires_dropin_retries_failed_daemon_reload(self):
        udir = os.path.join(self.p.root, "usr/lib/systemd/user")
        os.makedirs(udir, exist_ok=True)
        v2_unit = os.path.join(udir, "speakerguardd-v2-graph.service")
        with open(v2_unit, "w") as f:
            f.write("[Unit]\nDescription=test\n")
        os.makedirs(self.p.graph, exist_ok=True)
        rcs = [124, 0, 0]
        calls = []

        def mgr(user, *a, timeout=60):
            calls.append((user, a))
            return types.SimpleNamespace(returncode=rcs.pop(0), stdout="", stderr="")
        mgr.monotonic, mgr.sleep = lambda: 0.0, lambda _: None

        with self.manager(mgr):
            # Pass 1: drop-in written, daemon-reload times out (rc=124).
            self.assertEqual(
                prov.ensure_pipewire_graph_requirement(self.p, user="u", reload_live=True),
                "speakerguardd-v2-graph.service",
            )
            self.assertEqual(len(calls), 1)
            self.assertFalse(os.path.exists(self.p.pipewire_graph_reloaded))
            # Pass 2: identical drop-in content still retries daemon-reload and succeeds.
            self.assertEqual(
                prov.ensure_pipewire_graph_requirement(self.p, user="u", reload_live=True),
                "speakerguardd-v2-graph.service",
            )
            self.assertEqual(len(calls), 2)
            self.assertTrue(os.path.exists(self.p.pipewire_graph_reloaded))
            # Pass 3: already reloaded for this user+unit, no redundant reload.
            self.assertEqual(
                prov.ensure_pipewire_graph_requirement(self.p, user="u", reload_live=True),
                "speakerguardd-v2-graph.service",
            )
            self.assertEqual(len(calls), 2)
            # Removing the unit removes the drop-in and reloads the live manager.
            os.unlink(v2_unit)
            self.assertIsNone(
                prov.ensure_pipewire_graph_requirement(self.p, user="u", reload_live=True),
            )
            self.assertFalse(os.path.exists(self.p.pipewire_graph_dropin))
            self.assertFalse(os.path.exists(self.p.pipewire_graph_reloaded))
            self.assertEqual(len(calls), 3)

    def test_start_without_a_record_does_nothing(self):
        m = FakeUserManager(active=())
        with self.manager(m):
            self.assertEqual(prov.session_start(self.p, "g.service"), [])
        self.assertEqual(m.calls, [])

    def test_refresh_restarts_bounded_never_try_restart(self):
        m = FakeUserManager(active=self.ALL, hung={"wireplumber.service"})
        real = m.__call__

        def mgr(user, *a, timeout=60):
            if a[0] == "show" and "--property=ActiveEnterTimestampMonotonic" in a:
                m.calls.append((m.now, a))
                return types.SimpleNamespace(returncode=0, stdout="ActiveState=active\nActiveEnterTimestampMonotonic=5\n", stderr="")
            return real(user, *a, timeout=timeout)
        mgr.monotonic, mgr.sleep = m.monotonic, m.sleep
        with self.manager(mgr):
            prov.refresh_session(self.p, "u", 10, "g.service")
        self.assertNotIn("try-restart", m.verbs())
        self.assertIn("kill", m.verbs())
        self.assertTrue(all(m.state[u] == "active" for u in self.ALL))
        self.assertLess(m.now, 15 + 10 + prov.CALL_SLACK_S + prov.START_WAIT_S)

class LV2Shadow(unittest.TestCase):
    """The self-check fails on any sgv2 plugin a session could load instead
    of the packaged one."""

    def setUp(self):
        self.sc = load("selfcheck", "speakerguardd-selfcheck")
        self.root = tempfile.mkdtemp()
        self.home = os.path.join(self.root, "home", "u")
        self.etc = os.path.join(self.root, "etc")
        os.makedirs(self.home); os.makedirs(self.etc)

    def tearDown(self):
        shutil.rmtree(self.root)

    def bundle(self, d, uri="https://aurora-silicon.org/lv2/sgv2#4ch-vi"):
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "manifest.ttl"), "w") as f:
            f.write(f"<{uri}> a lv2:Plugin .\n")

    def scan(self, environ=None):
        return self.sc.lv2_shadows(users=[("u", self.home)], etc=self.etc, environ=environ or {})

    def test_clean(self):
        self.bundle(os.path.join(self.home, ".lv2", "other.lv2"), "urn:other#x")
        self.assertEqual(self.scan(), [])

    def test_user_lv2(self):
        self.bundle(os.path.join(self.home, ".lv2", "sgv2.lv2"))
        found = self.scan()
        self.assertEqual(len(found), 1)
        self.assertIn("~/.lv2", found[0][1])

    def test_renamed_bundle_is_found_by_uri(self):
        self.bundle(os.path.join(self.home, ".lv2", "old-copy.lv2"))
        self.assertEqual(len(self.scan()), 1)

    def test_lv2_path_overrides(self):
        d = os.path.join(self.root, "opt", "lv2")
        self.bundle(os.path.join(d, "sgv2.lv2"))
        os.makedirs(os.path.join(self.home, ".config", "environment.d"))
        with open(os.path.join(self.home, ".config", "environment.d", "50-lv2.conf"), "w") as f:
            f.write(f"LV2_PATH={d}:/usr/lib64/lv2\n")
        self.assertEqual([w for _, w in self.scan()], [f"LV2_PATH in {self.home}/.config/environment.d/50-lv2.conf"])
        with open(os.path.join(self.etc, "environment"), "w") as f:
            f.write(f'export LV2_PATH="{d}"\n')
        self.assertEqual(len(self.scan()), 1)
        self.assertEqual(len(self.scan(environ={"LV2_PATH": d})), 1)

    def test_system_dirs_are_the_packaged_ones(self):
        self.assertEqual(self.scan(environ={"LV2_PATH": "/usr/lib64/lv2:/usr/lib/lv2"}), [])

    def test_only_the_seat_users_home_is_looked_at(self):
        """Root runs this before logins: another user's home is not read, and
        with no seat user provisioned no home is."""
        from unittest import mock
        other = os.path.join(self.root, "home", "o")
        self.bundle(os.path.join(other, ".lv2", "sgv2.lv2"))
        pw = lambda name, home, uid: types.SimpleNamespace(pw_name=name, pw_dir=home, pw_uid=uid)
        accounts = {1000: pw("u", self.home, 1000), 1001: pw("o", other, 1001)}

        def getpwuid(uid):
            if uid not in accounts:
                raise KeyError(uid)
            return accounts[uid]

        for conf, want in (({"SGV2_UID": "1000"}, 0), ({}, 0), ({"SGV2_UID": "1001"}, 1)):
            with mock.patch.object(self.sc, "read_conf", return_value=conf), \
                    mock.patch.object(pwd, "getpwall", return_value=list(accounts.values())), \
                    mock.patch.object(pwd, "getpwuid", side_effect=getpwuid):
                self.assertEqual(len(self.sc.lv2_shadows(etc=self.etc, environ={})), want, conf)

    def _no_block(self, fifo, call):
        """`call()` returns at once although `fifo` has no writer."""
        import threading
        out = []
        t = threading.Thread(target=lambda: out.append(call()), daemon=True)
        t.start()
        t.join(5)
        blocked = t.is_alive()
        if blocked:  # let the reader go
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            t.join(5)
        self.assertFalse(blocked, f"blocked opening {fifo}")
        return out[0]

    def test_a_fifo_in_the_users_files_does_not_block(self):
        envd = os.path.join(self.home, ".config", "environment.d")
        os.makedirs(envd)
        os.mkfifo(os.path.join(envd, "50-lv2.conf"))
        self.assertEqual(self._no_block(os.path.join(envd, "50-lv2.conf"), self.scan), [])
        os.makedirs(os.path.join(self.home, ".lv2", "x.lv2"))
        man = os.path.join(self.home, ".lv2", "x.lv2", "manifest.ttl")
        os.mkfifo(man)
        self.assertEqual(self._no_block(man, self.scan), [])

    def test_links_reach_only_regular_files_and_reads_are_bounded(self):
        # A linked manifest (dotfile managers, per-file profiles) still counts
        target = os.path.join(self.root, "elsewhere")
        self.bundle(target)
        os.makedirs(os.path.join(self.home, ".lv2", "x.lv2"))
        os.symlink(os.path.join(target, "manifest.ttl"), os.path.join(self.home, ".lv2", "x.lv2", "manifest.ttl"))
        self.assertEqual(len(self.scan()), 1)
        os.unlink(os.path.join(self.home, ".lv2", "x.lv2", "manifest.ttl"))
        # A link to a FIFO is not opened for a blocking read
        fifo = os.path.join(self.root, "fifo")
        os.mkfifo(fifo)
        os.symlink(fifo, os.path.join(self.home, ".lv2", "x.lv2", "manifest.ttl"))
        self.assertEqual(self.scan(), [])
        big = os.path.join(self.home, ".lv2", "big.lv2")
        os.makedirs(big)
        with open(os.path.join(big, "manifest.ttl"), "w") as f:
            f.write(" " * self.sc.USER_FILE_MAX + f"<{self.sc.PLUGIN_URI}x> a lv2:Plugin .\n")
        self.assertEqual(self.scan(), [])

    def test_a_link_to_a_device_is_never_opened_for_reading(self):
        from unittest import mock
        os.makedirs(os.path.join(self.home, ".lv2", "d.lv2"))
        os.symlink("/dev/null", os.path.join(self.home, ".lv2", "d.lv2", "manifest.ttl"))
        real, opened = os.open, []

        def spy(path, flags, *a, **k):
            fd = real(path, flags, *a, **k)
            if not flags & os.O_PATH:
                opened.append(os.path.realpath(f"/proc/self/fd/{fd}"))
            return fd
        with mock.patch.object(os, "open", spy):
            self.assertEqual(self.scan(), [])
        self.assertNotIn("/dev/null", opened)

class Umask(Base):
    def test_graph_dirs_are_readable_whatever_the_callers_umask(self):
        """RC8 E2E B4: aurora-speaker-upgrade runs with umask 077; the graph
        directories it made were 0700 and the seat user's session could not
        read them, so v2 never granted in the same boot."""
        import stat
        shutil.rmtree(self.p.graph, ignore_errors=True)
        old = os.umask(0o077)
        try:
            prov.write_raw_rules(self.p, "AppleJ316", {"speaker_dev": 1, "sense_dev": 2})
        finally:
            os.umask(old)
        for d in (self.p.graph, self.p.raw):
            self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o755, d)


    def test_an_unreadable_config_dir_is_repaired(self):
        """J815: /etc/speakerguardd left 0700 by aurora-speaker-upgrade's
        umask 077; systemd only warns about it. The seat user's session read
        no speakerguardd.conf ("none provisioned") and linked no graph."""
        import stat
        os.makedirs(self.p.etc, exist_ok=True)
        os.chmod(self.p.etc, 0o700)
        self.assertEqual(self.run_(force=True), 0)
        self.assertEqual(stat.S_IMODE(os.stat(self.p.etc).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.stat(self.p.conf).st_mode), 0o644)

    def test_the_blob_from_the_macs_own_tuning_stays_root_only(self):
        """The graph directories open up for the session; the compiled blob
        at rest does not, under the units' umask or the upgrade tool's."""
        import stat
        for mask in (0o022, 0o077):
            old = os.umask(mask)
            try:
                self.assertEqual(self.run_(force=True), 0)
            finally:
                os.umask(old)
            self.assertEqual(stat.S_IMODE(os.stat(self.p.params).st_mode), 0o600, oct(mask))


class Deactivate(Base):
    def test_deactivate_removes_the_v2_graph(self):
        os.makedirs(os.path.join(self.p.graph, "pipewire"), exist_ok=True)
        f = os.path.join(self.p.graph, "pipewire", "sgv2-j316.conf")
        prov.write_atomic(f, "context.modules = []\n")
        prov.write_atomic(self.p.graph_state, "result=pass\nuser=ryan\n")
        prov.write_raw_rules(self.p, "AppleJ316", {"speaker_dev": 1, "sense_dev": 2})
        raw = glob.glob(os.path.join(self.p.raw, "*.conf"))
        self.assertTrue(raw)
        a = types.SimpleNamespace(graph_unit="speakerguardd-graph.service")
        self.assertEqual(prov.cmd_deactivate(a, self.p), 0)
        self.assertFalse(os.path.exists(f))
        self.assertFalse(any(os.path.exists(r) for r in raw))
        self.assertFalse(os.path.exists(os.path.join(self.p.graph, "speakerguardd-owns-speakers")))
        self.assertEqual(prov.read_kv(self.p.graph_state)["result"], "off")


class Gate(Base):
    def decide(self, iface="v2", gate_data=None, cmd="v2", card=None, seat_pending=None):
        g = os.path.join(self.t, "gate.json")
        with open(g, "w") as f:
            json.dump(GATE if gate_data is None else gate_data, f)
        self.patch(gate, "kernel_interface", lambda wait, **kw: (iface, "AppleX") if iface else (None, card))
        self.patch(gate, "PROVISION_CONF", os.path.join(self.t, "provision.conf"))
        a = types.SimpleNamespace(gate=g, dt=self.dt, tuning_cli=self.cli, wait=0, state=self.p.state, cmd=cmd,
                                  setting=os.path.join(self.t, "upgrade-interface"),
                                  seat_pending=seat_pending or os.path.join(self.t, "absent-seat-pending"))
        v2, why = gate.decide(a)
        self.why = why
        if not v2:
            # whenever v2 does not run, nothing runs: never an older daemon
            self.assertIn(gate.FLOOR, why)
        return v2

    def test_prepare_admits_seat_pending_upgrade_while_v2_stays_closed(self):
        self.board("j999")
        # Simulate an unswitched dual-kernel Mac whose IPSW bundle is not yet
        # wired into provision.conf (back_to_floor restored provision.conf).
        self.ctl({"dump_rc": 1})
        marker = os.path.join(self.t, "seat-pending")
        self.assertFalse(self.decide(iface="dual", cmd="prepare", seat_pending=marker))
        self.assertFalse(self.decide(iface="dual", cmd="v2", seat_pending=marker))
        with open(marker, "w") as f:
            f.write("2026-11-28T00:00:00+0000\n")
        # Seat follower (prepare) may run on dual or v2-only kernels; supervisor (v2) stays closed.
        self.assertTrue(self.decide(iface="dual", cmd="prepare", seat_pending=marker))
        self.assertTrue(self.decide(iface="v2", cmd="prepare", seat_pending=marker))
        self.assertFalse(self.decide(iface="dual", cmd="v2", seat_pending=marker))
        self.assertFalse(self.decide(iface="v2", cmd="v2", seat_pending=marker))
        # Legacy kernel or missing speaker card stays closed even with the marker.
        self.assertFalse(self.decide(iface="legacy", cmd="prepare", seat_pending=marker))
        self.assertFalse(self.decide(iface=None, cmd="prepare", seat_pending=marker))
        # Symlink marker is refused.
        link = os.path.join(self.t, "seat-pending-link")
        os.symlink(marker, link)
        self.assertFalse(self.decide(iface="dual", cmd="prepare", seat_pending=link))
        # Unqualified board (tuning readable, policy refuses) stays refused even with seat-pending.
        self.board("j998")
        self.ctl({"board": "j998", "unit": "lsm2"})
        self.assertFalse(self.decide(iface="dual", cmd="prepare", seat_pending=marker))
        self.assertFalse(self.decide(iface="v2", cmd="prepare", seat_pending=marker))
        self.ctl({"board": "j998", "unit": "spp3"})
        denied = dict(GATE, denied_boards=["j998"])
        self.assertFalse(self.decide(iface="dual", gate_data=denied, cmd="prepare", seat_pending=marker))
        # Explicit board deny and malformed board policy stay closed on prepare
        # even when tuning lookup also fails with seat-pending present.
        self.ctl({"dump_rc": 1})
        self.assertFalse(self.decide(iface="dual", gate_data=denied, cmd="prepare", seat_pending=marker))
        self.assertFalse(self.decide(iface="v2", gate_data=denied, cmd="prepare", seat_pending=marker))
        self.assertFalse(self.decide(iface="dual", gate_data=denied, cmd="v2", seat_pending=marker))
        override_deny = dict(GATE, board_overrides={"j998": "deny"})
        self.assertFalse(self.decide(iface="dual", gate_data=override_deny, cmd="prepare", seat_pending=marker))
        bad_override = dict(GATE, board_overrides={"j998": "bogus"})
        self.assertFalse(self.decide(iface="dual", gate_data=bad_override, cmd="prepare", seat_pending=marker))
        bad_denied = dict(GATE, denied_boards="j998")
        self.assertFalse(self.decide(iface="dual", gate_data=bad_denied, cmd="prepare", seat_pending=marker))
        override_allow = dict(GATE, board_overrides={"j998": "allow"})
        self.assertTrue(self.decide(iface="dual", gate_data=override_allow, cmd="prepare", seat_pending=marker))
        self.assertFalse(self.decide(iface="dual", gate_data=override_allow, cmd="v2", seat_pending=marker))

    def checked(self, result="pass", **kw):
        sc = load("sc", "speakerguardd-selfcheck")
        rec = dict(result=result, board=prov.board_of(self.dt), kernel=os.uname().release,
                   params_sha256=prov.sha256_file(self.p.params), wiring="synthetic-wiring",
                   card="AppleJ316", speaker_dev=1, sense_dev=2)
        rec.update(kw)
        prov.write_atomic(os.path.join(self.p.state, "selfcheck.bind"), "".join(f"{k}={v}\n" for k, v in rec.items()))
        prov.write_atomic(self.p.selfcheck_json, json.dumps({"record": rec, "machine": rec}))
        self.assertTrue(sc.report_matches(self.p.selfcheck_json, {k: str(v) for k, v in rec.items()}) if result == "pass" else True)

    def test_first_boot_prepares_but_only_a_current_check_admits_v2(self):
        self.board("j999")
        self.ctl({"board": "j999"})
        self.assertEqual(self.decide(cmd="prepare"), True)
        self.assertEqual(self.decide(), False)
        self.assertEqual(self.run_(), 0)
        with open(os.path.join(os.path.dirname(self.cli), "calls")) as f:
            self.assertIn("--voicing-pre", f.read())
        self.assertEqual(self.decide(), False)
        self.checked()
        self.assertEqual(self.decide(), True)
        self.assertEqual(self.decide("legacy"), False)
        self.assertEqual(self.decide(None), False)
        self.checked(result="fail")
        self.assertEqual(self.decide(), False)
        self.checked(kernel="another-kernel")
        self.assertEqual(self.decide(), False)
        self.checked(board="another-board")
        self.assertEqual(self.decide(), False)
        self.checked()
        with open(self.p.params, "ab") as f:
            f.write(b"new-blob")
        self.assertEqual(self.decide(), False)

    def test_unreadable_controls_on_a_registered_card_start_nothing(self):
        # the speaker card is there but its controls could not be read in
        # the wait: no answer, so nothing starts; nor without a speaker card
        self.board("j999")
        self.ctl({"board": "j999"})
        for cmd in ("v2", "prepare"):
            self.assertEqual(self.decide(None, cmd=cmd, card="AppleX"), False, cmd)
            self.assertIn("could not be read", self.why)
        self.assertEqual(self.decide(None), False)

    def test_has_control_tells_a_missing_control_from_a_failed_open(self):
        # only "the card opened and has no such control" is a "no": amixer
        # failing to find or open the card (still registering, gone, no
        # access) says nothing about the kernel's controls
        out = {}
        self.patch(gate.subprocess, "run", lambda cmd, **kw: types.SimpleNamespace(**out))
        self.patch(gate, "log", lambda *a: None)
        for rc, err, want in (
                (0, "", True),
                (1, "amixer: Cannot find the given element from control sysdefault:1\n\n", False),
                (1, "Invalid card number 'AppleJ700'.\n", None),
                (1, "amixer: Control sysdefault:1 open error: No such device\n\n", None),
                (1, "amixer: Control sysdefault:1 open error: Permission denied\n\n", None)):
            out.update(returncode=rc, stdout="", stderr=err)
            self.assertIs(gate.has_control("AppleJ700", "Speaker Protection"), want, err)

    def test_kernel_interface_asks_again_within_the_wait(self):
        # the card was found but amixer could not read it yet: asked again
        # until the wait ends, then the real answer counts
        self.patch(gate, "speaker_card", lambda sysfs=None: "AppleX")
        answers = [None, None, True]
        self.patch(gate, "has_control", lambda card, name: answers.pop(0) if answers else True)
        self.patch(gate.time, "sleep", lambda s: None)
        self.assertEqual(gate.kernel_interface(10), ("dual", "AppleX"))
        self.assertEqual(answers, [])
        answers[:] = [False, None, False, False]
        self.assertEqual(gate.kernel_interface(10), ("legacy", "AppleX"))

    def test_kernel_interface_reads_the_selector(self):
        self.patch(gate, "speaker_card", lambda sysfs=None: "AppleX")
        for controls, want in (({"Speaker Protection Interface", "Speaker Protection"}, "dual"),
                               ({"Speaker Protection"}, "v2"), (set(), "legacy")):
            self.patch(gate, "has_control", lambda card, name, c=controls: name in c)
            self.assertEqual(gate.kernel_interface(0), (want, "AppleX"))
        self.patch(gate, "has_control", lambda card, name: None)
        self.assertEqual(gate.kernel_interface(0), (None, "AppleX"))

    def test_dual_kernel_runs_v2_only_after_the_upgrade_switched(self):
        # linux#1279: "Speaker Protection Interface" serves both interfaces,
        # the volume lock by default; v2 needs the upgrade's setting too
        self.board("j999")
        self.ctl({"board": "j999"})
        self.assertEqual(self.run_(), 0)
        self.checked()
        setting = os.path.join(self.t, "upgrade-interface")
        self.assertEqual(self.decide("dual"), False)
        with open(setting, "w") as f:
            f.write("legacy\n")
        self.assertEqual(self.decide("dual"), False)
        with open(setting, "w") as f:
            f.write("v2\n")
        self.assertEqual(self.decide("dual"), True)
        # a failing proof on a dual kernel starts nothing (the volume lock holds)
        self.checked(result="fail")
        self.assertEqual(self.decide("dual"), False)
        # the v2-only kernel is unchanged
        self.assertEqual(self.decide("v2"), False)
        os.unlink(setting)

    def test_dual_kernel_switched_mac_waits_for_its_switch_test(self):
        """A switched Mac on a kernel its switch test has not run on: no
        supervisor until the test passed (prepare still runs it); a failed
        test leaves it at the volume lock, with no daemon."""
        setting = os.path.join(self.t, "upgrade-interface")
        self.board("j999")
        self.ctl({"board": "j999"})
        self.assertEqual(self.run_(), 0)
        with open(setting, "w") as f:
            f.write("v2\n")
        self.checked(kernel="another-kernel")
        self.assertEqual(self.decide("dual"), False)
        self.assertEqual(self.decide("dual", cmd="prepare"), True)
        self.checked(result="fail")
        self.assertEqual(self.decide("dual"), False)
        self.checked()
        self.assertEqual(self.decide("dual"), True)
        os.unlink(setting)
        self.checked(kernel="another-kernel")
        self.assertEqual(self.decide("dual"), False)

    def test_dual_kernel_refused_board_starts_nothing(self):
        with open(os.path.join(self.t, "upgrade-interface"), "w") as f:
            f.write("v2\n")
        self.board("j999")
        self.ctl({"board": "j999", "refusals": [{"code": "synthetic-refusal"}]})
        self.assertEqual(self.run_(), 1)
        self.assertEqual(self.decide("dual"), False)
        self.assertEqual(self.decide("v2"), False)

    def test_switched_mac_gets_nothing_on_a_transient_answer(self):
        """RC8 E2E B1 started speakersafetyd on a switched Mac on a transient
        answer. There is no older daemon to start now: a switched Mac whose
        store cannot be read gets no supervisor and no fallback, and an
        unreadable setting starts nothing."""
        setting = os.path.join(self.t, "upgrade-interface")
        self.board("j999")
        self.ctl({"board": "j999"})
        self.assertEqual(self.run_(), 0)
        self.checked()
        with open(setting, "w") as f:
            f.write("v2\n")
        self.assertEqual(self.decide("dual"), True)
        real = gate.tuning_units

        def broken(cli, conf=None):
            raise PermissionError(13, "Permission denied", "/var/lib/aurora-speaker-upgrade/bundle")
        self.patch(gate, "tuning_units", broken)
        self.assertEqual(self.decide("dual"), False)
        self.assertIn("unqualified", self.why)
        self.patch(gate, "tuning_units", real)
        os.chmod(setting, 0)
        try:
            if os.geteuid() != 0:
                self.assertEqual(gate.upgrade_setting(setting), "unreadable")
                self.assertEqual(self.decide("dual"), False)
                self.assertIn("cannot read the upgrade's setting", self.why)
        finally:
            os.chmod(setting, 0o600)

    def test_legacy_never_starts_an_older_daemon(self):
        """`legacy` (a leftover legacy-gate.conf drop-in on speakersafetyd's
        or speakerguardd 0.1's unit) always answers no, on every kernel and
        even where v2 itself is not qualified; `explain` names no fallback."""
        self.board("j999")
        self.ctl({"board": "j999"})
        g = os.path.join(self.t, "gate.json")
        with open(g, "w") as f:
            json.dump(GATE, f)
        for iface in ("legacy", "dual", "v2", None):
            self.patch(gate, "kernel_interface", lambda wait, i=iface, **kw: (i, "AppleX" if i else None))
            for argv in (["legacy"], ["v2"]):
                self.patch(gate.sys, "argv", ["speakerguardd-gate", *argv, "--gate", g, "--dt", self.dt,
                                              "--tuning-cli", self.cli, "--wait", "0", "--state", self.p.state,
                                              "--setting", os.path.join(self.t, "upgrade-interface")])
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(gate.main(), 1, (iface, argv))
                if argv == ["legacy"]:
                    self.assertIn("the older daemons never start", err.getvalue())
            self.patch(gate.sys, "argv", ["speakerguardd-gate", "explain", "--gate", g, "--dt", self.dt,
                                          "--tuning-cli", self.cli, "--wait", "0", "--state", self.p.state])
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(gate.main(), 0)
            self.assertTrue(out.getvalue().startswith("v2=0: "), out.getvalue())
            self.assertNotIn("legacy=", out.getvalue())

    def test_interface_switches_only_dual_and_upgraded(self):
        sets = []
        state = {"iface": "dual"}
        setting = os.path.join(self.t, "upgrade-interface")
        self.patch(gate, "kernel_interface", lambda wait, **kw: (state["iface"], "AppleX"))
        self.patch(gate.wiring, "interface_lease", lambda card: sets.append(card) or True)
        a = types.SimpleNamespace(wait=0, setting=setting)
        self.assertEqual(gate.interface(a), 0)
        self.assertEqual(sets, [])
        with open(setting, "w") as f:
            f.write("v2\n")
        self.assertEqual(gate.interface(a), 0)
        self.assertEqual(sets, ["AppleX"])
        state["iface"] = "v2"
        self.assertEqual(gate.interface(a), 0)
        self.assertEqual(sets, ["AppleX"])
        state["iface"] = "dual"

        def refuse(card):
            raise gate.wiring.Refused("-EIO")
        self.patch(gate.wiring, "interface_lease", refuse)
        self.assertEqual(gate.interface(a), 1)

    def test_unlisted_board_silent_check_and_full_voicing_generation(self):
        import gen
        import wiring
        from unittest import mock
        sc = load("sc", "speakerguardd-selfcheck")
        self.board("j999")
        self.ctl({"board": "j999", "unit": "lsm2", "aid": "AID44"})
        devices = {"speaker_dev": 7, "sense_dev": None}
        self.patch(wiring, "speaker_devices", lambda idx, *args: devices)
        self.assertEqual(self.run_(), 0)
        fx = gen.fixture("j700")
        hw = fx["hw"]
        hw.update(board="j999", compatible=["apple,j999", "apple,t8140"],
                  sound_compatible=["apple,j999-macaudio", "apple,macaudio"], model="Synthetic Mac J999")
        w = wiring.derive(hw, fx["tuning"])
        w["method"] = "derived-static"
        desc = wiring.describe(hw, w)
        args = types.SimpleNamespace(state=self.p.state, params=self.p.params, force=False, defer=True, deferred=self.p.deferred,
                                     pipewire_dir=os.path.join(self.t, "pw"), wireplumber_dir=os.path.join(self.t, "wp"))
        with mock.patch.object(sc, "derive_live", return_value=(hw, w, desc, [])), \
                mock.patch.object(sc, "lv2_shadows", return_value=[]), \
                mock.patch.object(sc, "blob_rate", return_value=w["rate"]), \
                mock.patch.object(sc, "find_card", return_value=(0, desc["card"])), \
                mock.patch.object(sc.wiring, "live_card", return_value=None), \
                mock.patch.object(sc.wiring, "speaker_devices", return_value=devices) as pcm:
            self.assertEqual(sc.cmd_run(args), 0)
            self.assertEqual(pcm.call_count, 1)
            self.assertEqual(sc.cmd_run(args), 0)  # exact binding: no new probe
            self.assertEqual(pcm.call_count, 1)
            self.assertEqual(self.decide(gate_data=gen.load_gate()), True)
            self.assertEqual(sc.cmd_generate(args), 0)
            with open(os.path.join(args.pipewire_dir, "sgv2-j999.conf")) as f:
                text = f.read()
                self.assertIn("sgv2#voicing", text)
                self.assertIn("DEV=7", text)
                self.assertNotIn("DEV=1", text)
            hook = os.path.abspath(os.path.join(args.wireplumber_dir, gen.SPEAKER_TARGET))
            with open(hook) as f:
                self.assertEqual(f.read(), gen.speaker_target_hook())
            with open(os.path.join(args.wireplumber_dir, "60-sgv2-j999.conf")) as f:
                text = f.read()
                self.assertIn("node.software-dsp.rules = []", text)
                self.assertIn("alsa.device = 7", text)
                self.assertNotIn("alsa.device = 1", text)
                self.assertIn(json.dumps(hook), text)
            self.assertIn("--pcm 7", prov.read_kv(self.p.conf)["SGV2_ARGS"])
            with open(os.path.join(self.p.raw, gen.RAW_RULES)) as f:
                self.assertIn("alsa.device = 7", f.read())
            # The speaker tables are read by the speaker identity the record's
            # wiring carries (the bundle's AID): a 4-lane AID13 bound on this
            # 2-amp Mac refuses its voicing, and a record without one cannot
            # generate the voicing at all.
            record = os.path.join(self.p.state, "selfcheck.json")
            with open(record) as f:
                saved = f.read()
            with open(self.p.report) as f:
                prov_saved = f.read()
            report = json.loads(saved)
            report["machine"]["speaker_dev"] = 8
            with open(record, "w") as f:
                json.dump(report, f)
            with self.assertRaisesRegex(SystemExit, "speaker_dev changed"):
                sc.cmd_generate(args)
            for aid in ("AID13", None):
                report = json.loads(saved)
                report["wiring"]["aid"] = aid
                with open(record, "w") as f:
                    json.dump(report, f)
                # the provisioned bundle names the same identity, so the
                # speaker table itself decides
                with open(self.p.report, "w") as f:
                    json.dump(dict(json.loads(prov_saved), aid=aid), f)
                with self.assertRaises(ValueError, msg=aid):
                    sc.cmd_generate(args)
            with open(self.p.report, "w") as f:
                f.write(prov_saved)
            # The record's identity must be the provisioned bundle's: one
            # that differs (a record and a bundle that drifted apart) refuses
            # generation, before any speaker table is read.
            report = json.loads(saved)
            report["wiring"]["aid"] = "AID9"
            with open(record, "w") as f:
                json.dump(report, f)
            with self.assertRaises(SystemExit) as e:
                sc.cmd_generate(args)
            self.assertIn("provisioned bundle 'AID44'", str(e.exception))
            with open(record, "w") as f:
                f.write(saved)
            self.assertEqual(sc.cmd_generate(args), 0)
            # Kernel and blob changes re-run the silent check. Until it
            # passes again, the stale graph record cannot admit the board.
            self.checked(kernel="old-kernel")
            self.assertEqual(self.decide(), False)
            self.assertEqual(sc.cmd_run(args), 0)
            self.assertEqual(pcm.call_count, 2)
            with open(self.p.params, "ab") as f:
                f.write(b"changed-blob")
            self.assertEqual(self.decide(), False)
            with self.assertRaises(wiring.Refused):
                sc.cmd_generate(args)
            self.assertEqual(sc.cmd_run(args), 0)
            self.assertEqual(pcm.call_count, 3)
            # A self-check alone cannot approve an uncompiled replacement.
            self.assertEqual(self.decide(), False)

    def test_a_deferred_run_names_what_the_next_pass_must_bind(self):
        """`run --defer` on a sense board writes the record version and every
        BOUND field to the pending file; the run after login rewrites it with
        what it binds itself (here a sound module loaded in between: another
        audio stack) before the switch test, so its activate finds the
        record current."""
        pending = self._deferred_run()
        self.assertEqual(pending["audio"], "a-after-login")
        self.assertTrue(prov.deferral_satisfied(self.p))
        for field in ("speaker_dev", "sense_dev"):
            with self.subTest(field=field):
                want = prov.read_kv(self.p.deferred)
                self.pending("".join(f"{k}={7 if k == field else v}\n" for k, v in want.items()))
                self.assertFalse(prov.deferral_satisfied(self.p))
                self.pending("".join(f"{k}={v}\n" for k, v in want.items()))

    def test_deferred_run_ignores_the_build_hosts_card0(self):
        import wiring
        proc = gate_proc(self)
        sysfs = os.path.join(self.t, "sys")
        device = os.path.join(sysfs, "card0", "device")
        os.makedirs(device)
        os.symlink(os.path.join(self.dt, "sound"), os.path.join(device, "of_node"))
        register(sysfs, 0, "AppleJ873")
        live_card = wiring.live_card
        self.patch(wiring, "live_card", lambda hw: live_card(hw, self.dt, sysfs, proc))
        self.assertEqual(wiring.live_card({"sound": "sound"}), (0, "AppleJ873"))
        pending = self._deferred_run()
        self.assertEqual(pending["card"], "AppleJ999")

    def _deferred_run(self):
        import gen
        import wiring
        from unittest import mock
        sc = load("sc", "speakerguardd-selfcheck")
        self.board("j999")
        self.ctl({"board": "j999", "unit": "lsm2"})
        self.assertEqual(self.run_(), 0)
        fx = gen.fixture("j700")
        hw = fx["hw"]
        hw.update(board="j999", compatible=["apple,j999", "apple,t8140"],
                  sound_compatible=["apple,j999-macaudio", "apple,macaudio"], model="Synthetic Mac J999")
        w = wiring.derive(hw, fx["tuning"])
        w["method"] = "derived"
        desc = wiring.describe(hw, w)
        args = types.SimpleNamespace(state=self.p.state, params=self.p.params, force=False, defer=True, deferred=self.p.deferred,
                                     pipewire_dir=os.path.join(self.t, "pw"), wireplumber_dir=os.path.join(self.t, "wp"))
        audio = ["a-before-login"]
        seen = []

        def tested(*a, **kw):
            seen.append(prov.read_kv(self.p.deferred))
            return []
        with mock.patch.object(sc, "derive_live", return_value=(hw, w, desc, [])), \
                mock.patch.object(sc, "lv2_shadows", return_value=[]), \
                mock.patch.object(sc, "blob_rate", return_value=w["rate"]), \
                mock.patch.object(sc, "find_card", return_value=(0, desc["card"])), \
                mock.patch.object(sc.wiring, "live_card", return_value=None), \
                mock.patch.object(sc, "audio_of", side_effect=lambda hw: audio[0]), \
                mock.patch.object(sc, "active", side_effect=tested):
            self.assertEqual(sc.cmd_run(args), 0)
            want = prov.read_kv(self.p.deferred)
            self.assertEqual(set(want), {"version", *sc.BOUND, *wiring.SPEAKER_ENDPOINT_FIELDS})
            self.assertEqual(want["card"], desc["card"])
            self.assertEqual((want["version"], want["board"], want["kernel"], want["wiring"], want["audio"]),
                             (str(sc.VERSION), "j999", os.uname().release, w["hash"], "a-before-login"))
            self.assertEqual(want["params_sha256"], prov.sha256_file(self.p.params))
            audio[0] = "a-after-login"
            args.defer = False
            self.assertEqual(sc.cmd_run(args), 0)
        return seen[0]

    def test_refusal_or_compiler_failure_stays_muted(self):
        self.board("j999")
        for change in ({"refusals": [{"code": "synthetic-refusal"}]}, {"dump_rc": 1}, {"compile_fails": True}):
            with self.subTest(change=change):
                self.ctl({"board": "j999", **change})
                self.assertEqual(self.run_(), 1)
                self.assertEqual(self.decide(), False)
        self.ctl({"board": "j999"})
        self.assertEqual(self.run_(), 0)
        self.checked()
        self.assertEqual(self.decide(), True)
        self.ctl({"board": "j999", "refusals": [{"code": "new-refusal"}]})
        self.assertEqual(self.decide(), False)

    def test_foreign_and_unbound_provenance_stays_muted(self):
        self.board("j999")
        for change in ({"board": "j998"}, {"unit_id": "0" * 64}, {"unit_bound": False}, {"kind": "Collector"}, {"build": None}):
            with self.subTest(change=change):
                self.ctl({"board": "j999", **change})
                self.assertEqual(self.run_(), 1)
                self.assertEqual(self.decide(), False)

    def test_deny_wins_and_allow_cannot_bypass_proofs_or_parity(self):
        self.assertEqual(self.run_(), 0)
        allow = dict(GATE, board_overrides={"j316s": "allow"})
        self.assertEqual(self.decide(gate_data=allow), False)
        self.checked()
        self.assertEqual(self.decide(gate_data=allow), True)
        self.assertEqual(self.decide(gate_data=dict(allow, denied_boards=["j316s"])), False)
        self.assertEqual(self.decide(gate_data=dict(GATE, board_overrides={"j316s": "deny"})), False)
        self.assertEqual(self.decide(gate_data=dict(allow, units_at_parity=[])), False)
        # Old policy switches and the old hand-written allow file do not
        # bypass qualification even if a distribution accidentally keeps them.
        self.checked(result="fail")
        old = dict(GATE, require_qualified_board=False, qualified={"spp3": ["j316s"]})
        self.assertEqual(self.decide(gate_data=old), False)

    def test_corrupt_or_disagreeing_qualification_records_stay_muted(self):
        self.assertEqual(self.run_(), 0)
        self.checked()
        self.assertEqual(self.decide(), True)
        allow = dict(GATE, board_overrides={"j316s": "allow"})
        for change in ({"provenance": "foreign"}, {"compile_refusals": 1}, {"version": 1}):
            with self.subTest(change=change):
                self.assertEqual(self.run_(), 0)
                rec = self.record()
                rec.update(change)
                prov.write_atomic(self.p.report, json.dumps(rec))
                bind = prov.read_kv(self.p.bind)
                bind.update({k: str(v) for k, v in change.items()})
                prov.write_atomic(self.p.bind, "".join(f"{k}={v}\n" for k, v in bind.items()))
                self.assertEqual(self.decide(gate_data=allow), False)
        self.assertEqual(self.run_(), 0)
        prov.write_atomic(self.p.selfcheck_json, "{}")
        self.assertEqual(self.decide(), False)
        self.checked()
        os.unlink(self.p.bind)
        self.assertEqual(self.decide(), False)

    def test_lsid_requires_its_own_build_parity(self):
        policy = dict(GATE, units_at_parity=["spp3", "atsp", "lsm2"])
        for board in ("k114", "k116"):
            self.board(board)
            self.ctl({"board": board, "unit": "lsm2", "lsid": True})
            self.assertEqual(self.decide(gate_data=policy, cmd="prepare"), False)
            self.assertEqual(self.decide(gate_data=policy), False)
        # An allow for a board can never promote LSID itself.
        policy["board_overrides"] = {"k116": "allow"}
        self.assertEqual(self.decide(gate_data=policy, cmd="prepare"), False)

    def test_lsid_qualifies_only_when_the_compiler_releases_it(self):
        policy = dict(GATE, units_at_parity=["spp3", "atsp", "lsm2", "lsid"])
        gated = "warning[lsm2-release-gated] compile: unqualified companion/model/flow laws: output MUTED"
        released = "warning[lsid-static-release] compile: the LSID estimator is not run"
        for board, warning, ok in (("k116", gated, False), ("j713", released, True)):
            with self.subTest(board=board):
                self.board(board)
                self.ctl({"board": board, "unit": "lsm2", "lsid": True, "warnings": [warning]})
                self.assertEqual(self.run_(), 0 if ok else 1)
                if ok:
                    self.checked()
                self.assertEqual(self.decide(gate_data=policy), ok)

    def test_lsid_static_release_needs_playback_rows_for_its_speaker(self):
        import gen
        released = "warning[lsid-static-release] compile: the LSID estimator is not run"
        # Keyed by the speaker identity the bundle names, not the board: the
        # same board compiles for a proven speaker and fails for one without
        # rows. A graph without LSID needs no row for provisioning (AID21).
        for aid, lsid, ok in (("AID37", True, True), ("AID42", True, True), ("AID49", True, True),
                              ("AID50", True, False), ("AID44", True, True), ("AID21", False, True)):
            with self.subTest(aid=aid):
                self.board("j713")
                self.ctl({"board": "j713", "unit": "lsm2", "lsid": lsid, "aid": aid, "warnings": [released] if lsid else []})
                # The gate does not even start provisioning for it (no failed unit).
                self.assertEqual(self.decide(gate_data=gen.load_gate(), cmd="prepare"), ok)
                self.assertEqual(self.run_(), 0 if ok else 1)
                if ok:
                    self.checked()
                else:
                    self.assertIn(f"lsid on {aid}: no protected playback row", " ".join(self.record()["reasons"]))
                    self.assertFalse(os.path.exists(self.p.params))
                self.assertEqual(self.decide(gate_data=gen.load_gate()), ok)

    def test_playback_rows_need_every_cover_with_evidence(self):
        import gen
        row = lambda covers, evidence="lab row": {"date": "2026-11-23", "board": "j000", "what": "w",
                                                  "covers": covers, "evidence": evidence}
        base = {"playback_covers": ["loud-step", "thermal-ramp"], "units_need_playback_rows": ["lsid"]}
        for record, proven in (({"AID7": [row(["loud-step", "thermal-ramp"])]}, True),
                               ({"AID7": [row(["loud-step"]), row(["thermal-ramp"])]}, True),
                               ({"AID7": [row(["loud-step"])]}, False),
                               ({"AID7": [row(["loud-step", "thermal-ramp"], evidence="")]}, False),
                               ({"AID8": [row(["loud-step", "thermal-ramp"])]}, False),
                               ({"AID7": [row(["loud-step", "thermal-ramp"], evidence="  ")]}, False),
                               ({"AID7": [row(["loud-step", "thermal-ramp"], evidence=["x"])]}, False),
                               ({"AID7": [row([["loud-step"], "thermal-ramp"])]}, False),
                               ({"AID7": "yes"}, False), (["AID7"], False)):
            g = dict(base, playback_rows=record)
            self.assertEqual(bool(gen.playback_rows("AID7", g)), proven, record)
            if proven:
                gen.playback_policy("AID7", ["lsm2", "lsid"], g)
            else:
                with self.assertRaises(gen.wiring.Refused):
                    gen.playback_policy("AID7", ["lsm2", "lsid"], g)
            gen.playback_policy("AID7", ["lsm2"], g)
        self.assertEqual(gen.playback_rows("AID7", dict(base, playback_covers=[], playback_rows={"AID7": [row([])]})), [])
        self.assertEqual(gen.playback_rows("AID7", dict(base, playback_covers=[["loud-step"]],
                                                        playback_rows={"AID7": [row(["loud-step"])]})), [])
        with self.assertRaises(gen.wiring.Refused):
            gen.playback_policy("AID7", ["spp3"], dict(base, units_need_playback_rows=["nope"]))

    def test_four_reference_boards_qualify_without_a_board_list(self):
        import gen
        for board, kind in (("j316s", "spp3"), ("j413", "spp3"), ("j616s", "spp3"), ("j700", "lsm2")):
            with self.subTest(board=board):
                self.board(board)
                self.ctl({"board": board, "unit": kind})
                self.assertEqual(self.run_(), 0)
                self.checked()
                self.assertEqual(self.decide(gate_data=gen.load_gate()), True)

    def test_the_bundle_provisioning_compiles_names_the_units(self):
        with open(os.path.join(self.t, "provision.conf"), "w") as f:
            f.write("SGV2_BUNDLE='/var/lib/speakerguardd-tuning/audio-tuning'\n")
        self.decide(cmd="prepare")
        with open(os.path.join(os.path.dirname(self.cli), "calls")) as f:
            self.assertEqual(f.read().splitlines()[-1], "dump --json /var/lib/speakerguardd-tuning/audio-tuning")

    def test_shipped_data(self):
        with open(os.path.join(HERE, "gate.json")) as f:
            g = json.load(f)
        self.assertEqual(g["units_at_parity"], ["spp3", "lsm2", "atsp", "lsid"])
        self.assertNotIn("qualified", g)
        self.assertNotIn("require_qualified_board", g)
        self.assertEqual(g["denied_boards"], [])
        self.assertEqual(g["board_overrides"], {})
        self.assertEqual(g["voicing_pre"], {"j316s": True, "j413": True, "j616s": True, "j700": True})
        self.assertFalse(os.path.exists(os.path.join(HERE, "machines.json")))
        # Every recorded speaker is proven by its own rows, each with evidence.
        import gen
        self.assertEqual(g["playback_covers"], ["loud-step", "thermal-ramp"])
        self.assertEqual(g["units_need_playback_rows"], ["lsid"])
        for aid, rows in g["playback_rows"].items():
            self.assertRegex(aid, r"^AID[1-9][0-9]*$")
            for r in rows:
                self.assertRegex(r["date"], r"^2[0-9]{3}-[0-9]{2}-[0-9]{2}$", aid)
                self.assertTrue(r["board"] and r["what"] and r["evidence"], aid)
                self.assertLessEqual(set(r["covers"]), set(g["playback_covers"]), aid)
            self.assertTrue(gen.playback_rows(aid, g), aid)
        # AID12 (J473, atsp), AID21 (J615, spp3), AID37 (J713, LSID),
        # AID42 (J813, LSID) and AID49 (K114s, LSID) have their
        # loud/thermal-ramp rows; AID50 has none yet.
        self.assertIn("AID12", g["playback_rows"])
        self.assertIn("AID21", g["playback_rows"])
        self.assertIn("AID37", g["playback_rows"])
        self.assertIn("AID42", g["playback_rows"])
        self.assertIn("AID49", g["playback_rows"])
        self.assertNotIn("AID50", g["playback_rows"])


JACK = b"apple,j616-macaudio-jack\0apple,macaudio\0"


class SpeakerRouting(Base):
    def setUp(self):
        super().setUp()
        self.route = "Primary"
        self.writes = []
        self.reads = 0
        self.write_error = False
        self.ignore_write = False
        run = prov.subprocess.run

        def amixer(argv, **kw):
            if argv[0] != "amixer":
                return run(argv, **kw)
            self.assertEqual(argv[:3], ["amixer", "-c", "AppleJ316"])
            self.assertEqual(argv[4], "name=Speaker Playback Mux")
            if argv[3] == "cset":
                self.assertEqual(argv[5:], ["Secondary"])
                self.writes.append(argv[5])
                if self.write_error:
                    return types.SimpleNamespace(returncode=1, stdout="", stderr="Device or resource busy")
                if not self.ignore_write:
                    self.route = "Secondary"
            else:
                self.assertEqual(argv[3], "cget")
                self.reads += 1
            value = 1 if self.route == "Secondary" else 0
            return types.SimpleNamespace(returncode=0, stderr="", stdout=(
                "; type=ENUMERATED,access=rw------,values=1,items=2\n"
                "; Item #0 'Primary'\n; Item #1 'Secondary'\n"
                f": values={value}\n"))

        self.patch(prov.subprocess, "run", amixer)

    def live(self):
        # Keep every path under the test root; exercise the hardware branch
        # with only the mixer boundary replaced.
        self.p.root = ""
        return self.run_()

    def test_fresh_card_routes_pcm1_before_the_graph_can_start(self):
        self.assertEqual(self.live(), 0)
        self.assertEqual(self.route, "Secondary")
        self.assertEqual(self.writes, ["Secondary"])
        self.assertEqual(self.reads, 2)

    def test_existing_secondary_route_is_read_without_a_write(self):
        self.route = "Secondary"
        self.assertEqual(self.live(), 0)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.reads, 1)

    def test_busy_route_fails_closed(self):
        self.write_error = True
        self.assertEqual(self.live(), 1)
        self.assertFalse(os.path.exists(self.p.conf))
        self.assertFalse(os.path.exists(self.p.params))
        self.assertEqual(self.record()["result"], "fail")

    def test_unchanged_readback_fails_closed(self):
        self.ignore_write = True
        self.assertEqual(self.live(), 1)
        self.assertFalse(os.path.exists(self.p.conf))
        self.assertFalse(os.path.exists(self.p.params))

    def test_test_root_never_touches_the_live_mixer(self):
        self.assertEqual(self.run_(), 0)
        self.assertEqual((self.reads, self.writes), (0, []))


def gate_proc(case):
    """A private /proc/asound for the gate's card lookup in `case`."""
    proc = tempfile.mkdtemp()
    case.addCleanup(shutil.rmtree, proc, True)
    orig = gate.PROC
    gate.PROC = proc
    case.addCleanup(setattr, gate, "PROC", orig)
    return proc


def alsa_card(sysfs, n, ident, compat, link, registered=True):
    """Card n in a test /sys/class/sound (its device tree node behind
    device/of_node), registered in full by ALSA (controlCN, the proc id in
    gate.PROC) unless `registered` is False: then it is mid-registration,
    with only its device, id and of_node link."""
    node = os.path.join(sysfs, f"card{n}", "device", "of_node")
    os.makedirs(os.path.join(node, "dai-link@0"))
    with open(os.path.join(sysfs, f"card{n}", "id"), "w") as f:
        f.write(ident + "\n")
    with open(os.path.join(node, "compatible"), "wb") as f:
        f.write(compat)
    with open(os.path.join(node, "dai-link@0", "link-name"), "wb") as f:
        f.write(link + b"\0")
    if registered:
        register(sysfs, n, ident)


def register(sysfs, n, ident):
    """ALSA finishes registering card n: controlCN, then its proc entries."""
    open(os.path.join(sysfs, f"card{n}", f"controlC{n}"), "w").close()
    os.makedirs(os.path.join(gate.PROC, f"card{n}"), exist_ok=True)
    with open(os.path.join(gate.PROC, f"card{n}", "id"), "w") as f:
        f.write(ident + "\n")


class SpeakerCard(unittest.TestCase):
    """The gate's speaker card is the macaudio card with the speaker link,
    whichever card number the jack-only card took."""

    def setUp(self):
        gate_proc(self)

    def card(self, sysfs, n, ident, compat, link, registered=True):
        alsa_card(sysfs, n, ident, compat, link, registered)

    def test_the_jack_card_first_is_skipped(self):
        with tempfile.TemporaryDirectory() as sysfs:
            self.card(sysfs, 0, "AppleJ616HPAI", b"apple,aop-audio\0", b"Speakers")
            self.card(sysfs, 1, "AppleJack", JACK, b"Headphone Jack")
            self.card(sysfs, 2, "AppleJ616", b"apple,j616-macaudio\0apple,macaudio\0", b"Speakers")
            self.assertEqual(gate.speaker_card(sysfs), "AppleJ616")

    def test_the_provisioner_skips_the_jack_card(self):
        with tempfile.TemporaryDirectory() as d:
            sysfs, proc, dt = os.path.join(d, "sys"), os.path.join(d, "proc"), os.path.join(d, "dt")
            for n, node, ident in ((1, "sound-jack", "AppleJack"), (2, "sound", "AppleJ616")):
                os.makedirs(os.path.join(dt, node))
                os.makedirs(os.path.join(sysfs, f"card{n}", "device"))
                os.symlink(os.path.join(dt, node), os.path.join(sysfs, f"card{n}", "device", "of_node"))
                open(os.path.join(sysfs, f"card{n}", f"controlC{n}"), "w").close()
                os.makedirs(os.path.join(proc, f"card{n}"))
                with open(os.path.join(proc, f"card{n}", "id"), "w") as f:
                    f.write(ident + "\n")
            hw = {"sound": "sound"}
            self.assertEqual(prov.find_card(hw, "AppleJ616", 0, dt, sysfs, proc), (2, "AppleJ616"))
            # another model-derived name is logged, not refused: the id is the card's own
            self.assertEqual(prov.find_card(hw, "AppleJ614", 0, dt, sysfs, proc), (2, "AppleJ616"))
            with self.assertRaises(prov.Failed):
                prov.find_card({"sound": "sound-missing"}, "AppleJ616", 0, dt, sysfs, proc)
            # a card still registering (of_node link, no id yet) is waited
            # for, not refused: the wait runs out with "no card bound"
            os.unlink(os.path.join(proc, "card2", "id"))
            with self.assertRaises(prov.Failed) as e:
                prov.find_card(hw, "AppleJ616", 0, dt, sysfs, proc)
            self.assertIn("no ALSA card bound", str(e.exception))
            # the same before its control device: the bounded wait covers it
            with open(os.path.join(proc, "card2", "id"), "w") as f:
                f.write("AppleJ616\n")
            os.unlink(os.path.join(sysfs, "card2", "controlC2"))
            with self.assertRaises(prov.Failed) as e:
                prov.find_card(hw, "AppleJ616", 0, dt, sysfs, proc)
            self.assertIn("no ALSA card bound", str(e.exception))
            import threading
            t = threading.Timer(0.6, lambda: open(os.path.join(sysfs, "card2", "controlC2"), "w").close())
            t.start()
            self.addCleanup(t.cancel)
            self.assertEqual(prov.find_card(hw, "AppleJ616", 10, dt, sysfs, proc), (2, "AppleJ616"))

    def test_no_speaker_link_is_no_speaker_card(self):
        with tempfile.TemporaryDirectory() as sysfs:
            self.card(sysfs, 1, "AppleJack", JACK, b"Headphone Jack")
            self.assertIsNone(gate.speaker_card(sysfs))


class CardOrder(unittest.TestCase):
    """The gate reads the interface from the speaker card whatever order the
    cards register in: the jack-only card first, the speaker card first, or
    the speaker card seconds after the jack card (7.3.0-33 on a J616s: the
    jack card was card1, the speaker card card2 2 s later)."""

    SPEAKER = b"apple,j616-macaudio\0apple,macaudio\0"

    def setUp(self):
        self.sysfs = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.sysfs, True)
        # The waits below must not read the build host's /proc/device-tree:
        # an arm64 builder with a readable tree and no macaudio node answers
        # (None, None) at once. An unreadable tree keeps the wait.
        self.nodt = os.path.join(self.sysfs, "no-device-tree")
        gate_proc(self)
        self.asked = []
        # the jack card has no speaker controls; the speaker card has both
        controls = {"AppleJ616": {"Speaker Protection Interface", "Speaker Protection"}}
        orig = gate.has_control
        gate.has_control = lambda card, name: self.asked.append(card) or name in controls.get(card, set())
        self.addCleanup(setattr, gate, "has_control", orig)
        orig_log = gate.log
        gate.log = lambda *a: None
        self.addCleanup(setattr, gate, "log", orig_log)

    def card(self, n, ident, compat, link, registered=True):
        alsa_card(self.sysfs, n, ident, compat, link, registered)

    def jack(self, n):
        self.card(n, "AppleJack", JACK, b"Headphone Jack")

    def speaker(self, n, registered=True):
        self.card(n, "AppleJ616", self.SPEAKER, b"Speakers", registered)

    def test_jack_first(self):
        self.card(0, "AppleJ616HPAI", b"apple,aop-audio\0", b"Speakers")
        self.jack(1)
        self.speaker(2)
        self.assertEqual(gate.kernel_interface(0, self.sysfs), ("dual", "AppleJ616"))
        self.assertEqual(set(self.asked), {"AppleJ616"})

    def test_speaker_first(self):
        self.speaker(1)
        self.jack(2)
        self.assertEqual(gate.kernel_interface(0, self.sysfs), ("dual", "AppleJ616"))
        self.assertEqual(set(self.asked), {"AppleJ616"})

    def test_speaker_late(self):
        import threading
        self.jack(1)
        t = threading.Timer(0.6, self.speaker, (2,))
        t.start()
        self.addCleanup(t.cancel)
        t0 = time.monotonic()
        self.assertEqual(gate.kernel_interface(10, self.sysfs, dt=self.nodt), ("dual", "AppleJ616"))
        self.assertGreaterEqual(time.monotonic() - t0, 0.5)
        self.assertEqual(set(self.asked), {"AppleJ616"})

    def test_a_card_still_registering_is_waited_for(self):
        # the Neo race (speakerguardd#235): the card's directory, id and
        # of_node link exist before ALSA registered its control device and
        # proc entries. amixer cannot open it then; the gate used to take
        # that for "no Speaker Protection control" = a definite legacy
        # answer. A card counts only once it is registered in full.
        def amixer(card, name):
            self.asked.append(card)
            if not os.path.exists(os.path.join(self.sysfs, "card1", "controlC1")):
                return False  # the old reading of a failed open
            return name in {"Speaker Protection Interface", "Speaker Protection"}
        gate.has_control = amixer
        self.speaker(1, registered=False)
        self.assertEqual(gate.kernel_interface(0, self.sysfs), (None, None))
        self.assertEqual(self.asked, [])
        # controlC1 is there, the proc entries are not yet: still registering
        open(os.path.join(self.sysfs, "card1", "controlC1"), "w").close()
        self.assertEqual(gate.kernel_interface(0, self.sysfs), (None, None))
        self.assertEqual(self.asked, [])
        os.unlink(os.path.join(self.sysfs, "card1", "controlC1"))
        import threading
        t = threading.Timer(0.6, register, (self.sysfs, 1, "AppleJ616"))
        t.start()
        self.addCleanup(t.cancel)
        t0 = time.monotonic()
        self.assertEqual(gate.kernel_interface(10, self.sysfs, dt=self.nodt), ("dual", "AppleJ616"))
        self.assertGreaterEqual(time.monotonic() - t0, 0.5)

    def test_without_alsa_proc_the_control_device_decides(self):
        # a kernel without ALSA's proc interface: controlCN alone
        gate.PROC = os.path.join(self.sysfs, "no-proc")
        self.speaker(1, registered=False)
        self.assertEqual(gate.kernel_interface(0, self.sysfs), (None, None))
        open(os.path.join(self.sysfs, "card1", "controlC1"), "w").close()
        self.assertEqual(gate.kernel_interface(0, self.sysfs), ("dual", "AppleJ616"))

    def test_jack_only_is_no_speaker_card(self):
        # the bounded wait ends without a speaker card: the caller keeps
        # today's answer (the older daemons decide), and the jack card's
        # missing controls never count as a kernel without the v2 interface
        self.jack(1)
        self.assertEqual(gate.kernel_interface(0.3, self.sysfs), (None, None))
        self.assertEqual(self.asked, [])

    def test_legacy_kernel_answer_comes_from_the_speaker_card(self):
        self.jack(1)
        self.card(2, "AppleJ413", b"apple,j413-macaudio\0apple,macaudio\0", b"Speaker")
        self.assertEqual(gate.kernel_interface(0, self.sysfs), ("legacy", "AppleJ413"))
        self.assertEqual(set(self.asked), {"AppleJ413"})

    def dt(self, nodes):
        """A live device tree with the given root nodes:
        {name: (compatible, link names, status or None)}."""
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        with open(os.path.join(root, "compatible"), "wb") as f:
            f.write(b"apple,j999\0apple,arm-platform\0")
        for name, (compat, links, status) in nodes.items():
            n = os.path.join(root, name)
            os.makedirs(n)
            with open(os.path.join(n, "compatible"), "wb") as f:
                f.write(compat)
            if status is not None:
                with open(os.path.join(n, "status"), "wb") as f:
                    f.write(status + b"\0")
            for i, link in enumerate(links):
                os.makedirs(os.path.join(n, f"dai-link@{i}"))
                with open(os.path.join(n, f"dai-link@{i}", "link-name"), "wb") as f:
                    f.write(link + b"\0")
        return root

    def timed(self, wait, dt):
        t0 = time.monotonic()
        r = gate.kernel_interface(wait, self.sysfs, dt=dt)
        return r, time.monotonic() - t0

    def test_no_sound_node_answers_at_once(self):
        # speakerguardd#183: a tree that describes no speaker card cannot
        # get one, so the gate does not wait out --wait for it
        for nodes in ({},
                      {"sound": (JACK, [b"Headphone Jack"], None)},
                      {"sound": (self.SPEAKER, [b"Speakers"], b"disabled")},
                      {"i2c@0": (b"apple,i2c\0", [], None)}):
            r, took = self.timed(10, self.dt(nodes))
            self.assertEqual(r, (None, None), nodes)
            self.assertLess(took, 1.0, nodes)
        self.assertEqual(self.asked, [])

    def test_a_described_speaker_card_is_still_waited_for(self):
        import threading
        dt = self.dt({"sound": (self.SPEAKER, [b"Speakers"], b"okay"),
                      "sound-jack": (JACK, [b"Headphone Jack"], None)})
        self.assertIs(gate.dt_speaker_node(dt), True)
        self.jack(1)
        t = threading.Timer(0.6, self.speaker, (2,))
        t.start()
        self.addCleanup(t.cancel)
        r, took = self.timed(10, dt)
        self.assertEqual(r, ("dual", "AppleJ616"))
        self.assertGreaterEqual(took, 0.5)
        # and with no card at all it waits the full bound, as before
        shutil.rmtree(self.sysfs)
        os.makedirs(self.sysfs)
        r, took = self.timed(0.6, dt)
        self.assertEqual(r, (None, None))
        self.assertGreaterEqual(took, 0.6)

    def test_an_unreadable_tree_keeps_the_wait(self):
        missing = os.path.join(self.sysfs, "no-device-tree")
        self.assertIsNone(gate.dt_speaker_node(missing))
        r, took = self.timed(0.6, missing)
        self.assertEqual(r, (None, None))
        self.assertGreaterEqual(took, 0.6)

    def test_the_card_is_read_before_the_tree(self):
        # a registered speaker card answers whatever the tree scan says
        self.speaker(1)
        self.assertEqual(gate.kernel_interface(0, self.sysfs, dt=self.dt({})), ("dual", "AppleJ616"))


def write_mic_dt(root, chassis="J316", compatible=b"apple,t6000-aop-audio\0apple,aop-audio\0", dma=b"dma\0", status=None,
                 kind="MacBook Pro"):
    """The AOP audio node of a Mac with a microphone array, as the kernel's
    device trees have it (soc/aop@.../audio)."""
    d = os.path.join(root, "soc", "aop@293c00000", "audio")
    os.makedirs(d, exist_ok=True)
    props = {"compatible": compatible, "dma-names": dma, "apple,chassis-name": chassis.encode() + b"\0"}
    if kind:
        props["apple,machine-kind"] = kind.encode() + b"\0"
    for k, v in props.items():
        with open(os.path.join(d, k), "wb") as f:
            f.write(v)
    if status:
        with open(os.path.join(os.path.dirname(d), "status"), "wb") as f:
            f.write(status)


class Microphone(Base):
    """The built-in microphone step: after the speakers, never part of
    their result."""

    def setUp(self):
        super().setUp()
        write_mic_dt(self.dt)
        self.mic_card()
        self.checks = []

        def check(blob, args):
            self.checks.append(blob)
            return {"result": "pass", "detail": "stand-in plugin", "blob_sha256": prov.sha256_file(blob)}

        self.patch(prov, "mic_check", check)
        self.home = os.path.join(self.t, "home")
        os.environ["XDG_CONFIG_HOME"] = self.home

    def tearDown(self):
        os.environ.pop("XDG_CONFIG_HOME", None)
        super().tearDown()

    def board(self, b):
        # Base.board() rewrites soc/: keep the microphone node
        had = os.path.exists(os.path.join(self.dt, "soc", "aop@293c00000"))
        super().board(b)
        if had:
            write_mic_dt(self.dt)

    def mic_card(self, card="AppleJ316HPAI", dev=0, pcm_id="hpai"):
        d = os.path.join(self.p.proc_asound if hasattr(self, "p") else os.path.join(self.root, "proc", "asound"), card, f"pcm{dev}c")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "info"), "w") as f:
            f.write(f"card: 1\ndevice: {dev}\nsubdevice: 0\nstream: CAPTURE\nid: {pcm_id}\nname: High-Quality Microphone\n")

    def mic_record(self):
        with open(self.p.mic_report) as f:
            return json.load(f)

    def mic_confs(self):
        return sorted(os.path.relpath(f, self.p.mic_graph) for f in glob.glob(os.path.join(self.p.mic_graph, "*", "*.conf")))

    def links(self):
        out = []
        for d in ("pipewire/pipewire.conf.d", "wireplumber/wireplumber.conf.d"):
            try:
                out += sorted(os.listdir(os.path.join(self.home, d)))
            except OSError:
                pass
        return out

    def speaker_state(self):
        """Everything the speaker steps leave, without the times of day."""
        out = {}
        for f in (self.p.params, self.p.bind, self.p.conf, self.p.report, os.path.join(self.p.raw, "59-sgv2-raw.conf")):
            try:
                with open(f, "rb") as fh:
                    data = fh.read()
            except OSError:
                data = None
            if data is not None and f in (self.p.conf, self.p.report):
                data = re.sub(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}", b"TIME", data)
            out[os.path.relpath(f, self.root)] = data
        return out

    def assertNoMic(self, result):
        self.assertFalse(os.path.exists(self.p.mic))
        self.assertFalse(os.path.exists(self.p.mic_published))
        self.assertEqual(self.mic_confs(), [])
        self.assertFalse(os.path.exists(prov.mic_target_file(self.p)))
        self.assertEqual(self.mic_record()["result"], result)
        self.assertEqual(prov.read_kv(self.p.mic_bind)["result"], result)
        self.assertEqual(prov.mic_ready(self.p, ME.pw_uid), {})
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertEqual([n for n in self.links() if "mic" in n], [])

    def test_compiles_binds_publishes_and_writes_the_graph(self):
        import gen
        import wiring
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.calls(), ["identify", "dump", "compile", "identify", "mic-compile"])
        # never a partial design
        self.assertFalse([l for l in self.call_lines() if "--allow-partial" in l])
        rec = self.mic_record()
        self.assertEqual((rec["result"], rec["board"], rec["card"], rec["dev"], rec["channels"], rec["rate"]),
                         ("pass", "j316s", "AppleJ316HPAI", 0, 3, 48000))
        self.assertTrue(rec["compiled"])
        bind = prov.read_kv(self.p.mic_bind)
        self.assertEqual(bind["result"], "pass")
        self.assertEqual(bind["blob_version"], str(wiring.MIC_BLOB_VERSION))
        self.assertEqual(bind["bundle_digest"], "d1")
        self.assertEqual(bind["unit"], prov.read_kv(self.p.bind)["unit"])
        self.assertEqual(bind["compiler"], prov.read_kv(self.p.bind)["compiler"])
        self.assertEqual(bind["mic_sha256"], prov.sha256_file(self.p.mic))
        # root only at rest; the plugin's copy is the checked blob
        self.assertEqual(os.stat(self.p.mic).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.p.mic_report).st_mode & 0o777, 0o600)
        self.assertEqual(self.checks, [self.p.mic])
        self.assertEqual(prov.sha256_file(self.p.mic_published), bind["mic_sha256"])
        self.assertEqual(os.path.basename(self.p.mic_published), os.path.basename(gen.MIC_PARAMS))
        # the graph is the generator's, for the running card
        desc = dict(gen.mic_machine("j316"), card="AppleJ316HPAI", dev=0, lpmic_dev=None, lpmic_channels=None,
                    lpmic_rate=None)
        src = "the device tree of j316s"
        self.assertEqual(self.mic_confs(), ["chain/sgv2-mic-j316.chain.conf", "pipewire/sgv2-mic-j316.conf",
                                            "wireplumber/61-sgv2-mic-j316.conf"])
        chain = os.path.join(self.p.mic_graph, "chain", "sgv2-mic-j316.chain.conf")
        with open(os.path.join(self.p.mic_graph, "pipewire", "sgv2-mic-j316.conf")) as f:
            # its watcher is this package's session helper, running the
            # chain file beside it
            self.assertEqual(f.read(), gen.mic_pipewire_conf(desc, src, helper=os.path.join(HERE, "speakerguardd-session"),
                                                             chain=chain))
        with open(chain) as f:
            self.assertEqual(f.read(), gen.mic_chain_conf(desc, src))
        with open(os.path.join(self.p.mic_graph, "wireplumber", "61-sgv2-mic-j316.conf")) as f:
            self.assertEqual(f.read(), gen.mic_wireplumber_conf(desc, src, hook=prov.mic_target_file(self.p)))
        with open(prov.mic_target_file(self.p)) as f:
            self.assertEqual(f.read(), gen.mic_target_hook(desc))
        st = prov.read_kv(self.p.mic_state)
        self.assertEqual((st["result"], st["uid"], st["sha256"]), ("pass", str(ME.pw_uid), bind["mic_sha256"]))
        self.assertEqual(st["chain"], "sgv2-mic-j316.chain.conf")

    def test_the_speaker_steps_are_the_same_with_and_without_a_microphone(self):
        self.assertEqual(self.run_(), 0)
        with_mic = self.speaker_state()
        graph = prov.graph_digest(self.p)
        self.assertTrue(os.path.exists(self.p.mic_published))
        shutil.rmtree(self.root)
        shutil.rmtree(os.path.join(self.dt, "soc", "aop@293c00000"))
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.speaker_state(), with_mic)
        self.assertEqual(prov.graph_digest(self.p), graph)
        self.assertFalse(os.path.exists(self.p.mic_report))

    def test_a_refusal_leaves_the_speakers_intact(self):
        self.assertEqual(self.run_(), 0)
        before = self.speaker_state()
        self.assertTrue(os.path.exists(self.p.mic))
        self.ctl({"mic_refuses": True})
        self.assertEqual(self.run_(force=True), 0)
        self.assertEqual(self.speaker_state(), before)
        self.assertEqual(prov.read_kv(self.p.bind)["result"], "pass")
        self.assertNoMic("refused")
        self.assertIn("uncharacterised", "\n".join(self.mic_record()["reasons"]))
        self.assertEqual(prov.read_kv(self.p.mic_state), {"result": "refused"})

    def test_a_design_the_compiler_cannot_carry_whole_is_refused_not_made_partial(self):
        self.ctl({"mic_uncharacterised": True})
        self.assertEqual(self.run_(), 0)
        self.assertNoMic("refused")
        self.assertFalse([l for l in self.call_lines() if "--allow-partial" in l])

    def test_a_partial_blob_is_never_used(self):
        self.ctl({"mic_partial": True})
        self.assertEqual(self.run_(), 0)
        self.assertNoMic("refused")
        self.assertIn("partial", "\n".join(self.mic_record()["reasons"]))
        self.assertEqual(self.checks, [])

    def test_a_blob_for_another_board_rate_or_count_is_refused(self):
        for ctl, why in (({"mic_board": "j314s"}, "compiled for j314s"), ({"mic_rate": 44100}, "44100 Hz"),
                         ({"mic_mics": 2}, "2 microphones")):
            self.ctl(ctl)
            self.assertEqual(self.run_(), 0)
            self.assertNoMic("refused")
            self.assertIn(why, "\n".join(self.mic_record()["reasons"]))

    def test_bound_blob_is_kept_and_any_bound_change_compiles_again(self):
        self.assertEqual(self.run_(), 0)
        n = lambda: self.calls().count("mic-compile")  # noqa: E731
        self.assertEqual(self.run_(), 0)
        self.assertEqual(n(), 1)
        self.assertFalse(self.mic_record()["compiled"])
        self.assertEqual(self.mic_record()["result"], "pass")
        # the bundle
        self.ctl({"digest": "d2"})
        self.assertEqual(self.run_(), 0)
        self.assertEqual(n(), 2)
        # the compiler
        with open(self.cli, "a") as f:
            f.write("# a newer build\n")
        self.assertEqual(self.run_(), 0)
        self.assertEqual(n(), 3)
        # the blob itself
        with open(self.p.mic, "ab") as f:
            f.write(b"x")
        self.assertEqual(self.run_(), 0)
        self.assertEqual(n(), 4)
        self.assertEqual(prov.read_kv(self.p.mic_bind)["mic_sha256"], prov.sha256_file(self.p.mic))
        # --force
        self.assertEqual(self.run_(force=True), 0)
        self.assertEqual(n(), 5)
        self.assertEqual(self.mic_record()["result"], "pass")

    def test_a_stale_blob_version_compiles_again(self):
        import wiring
        self.assertEqual(self.run_(), 0)
        # a blob of the first microphone release, bound and whole: the
        # plugin would give silence, so it is never kept
        self.ctl({"mic_version": 1})
        prov.compile_mic(self.cli, [], self.p.mic)
        with open(self.p.mic, "rb") as f:
            self.assertEqual(wiring.mic_blob_header(f.read())["version"], 1)
        bind = open(self.p.mic_bind).read().replace(prov.read_kv(self.p.mic_bind)["mic_sha256"], prov.sha256_file(self.p.mic))
        prov.write_atomic(self.p.mic_bind, bind)
        self.ctl({})
        n = self.calls().count("mic-compile")
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.calls().count("mic-compile"), n + 1)
        self.assertTrue(self.mic_record()["compiled"])
        with open(self.p.mic, "rb") as f:
            self.assertEqual(wiring.mic_blob_header(f.read())["version"], wiring.MIC_BLOB_VERSION)
        self.assertEqual(prov.sha256_file(self.p.mic_published), prov.sha256_file(self.p.mic))

    def test_the_bound_version_is_the_plugins(self):
        import wiring
        self.assertEqual(self.run_(), 0)
        n = self.calls().count("mic-compile")
        # a package whose plugin takes a newer blob: compile again, and
        # refuse what an older compiler still writes
        self.patch(wiring, "MIC_BLOB_VERSION", wiring.MIC_BLOB_VERSION + 1)
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.calls().count("mic-compile"), n + 1)
        self.assertNoMic("refused")
        self.assertIn("blob version", "\n".join(self.mic_record()["reasons"]))

    def test_a_compiler_that_writes_the_wrong_version_is_refused(self):
        self.ctl({"mic_version": 1})
        self.assertEqual(self.run_(), 0)
        self.assertNoMic("refused")

    def test_the_plugins_refusal_writes_no_graph(self):
        self.patch(prov, "mic_check", lambda blob, args: {"result": "refused", "detail": "the packaged plugin refuses the blob (health 1)"})
        self.assertEqual(self.run_(), 0)
        self.assertNoMic("refused")
        self.assertIn("health 1", "\n".join(self.mic_record()["reasons"]))
        self.assertEqual(prov.read_kv(self.p.bind)["result"], "pass")

    def test_the_real_check_refuses_without_the_packaged_plugin(self):
        # speakerguardd-selfcheck mic itself, on a host with no device tree
        # and no packaged plugin for it: never a pass
        self.patch(prov, "mic_check", self.saved[(prov, "mic_check")])
        self.assertEqual(self.run_(), 0)
        self.assertNoMic("refused")

    def test_no_microphone_array_is_no_step(self):
        shutil.rmtree(os.path.join(self.dt, "soc", "aop@293c00000"))
        self.assertEqual(self.run_(), 0)
        self.assertEqual(self.calls(), ["identify", "dump", "compile"])
        for f in (self.p.mic, self.p.mic_bind, self.p.mic_report, self.p.mic_published, self.p.mic_graph):
            self.assertFalse(os.path.exists(f), f)

    def test_a_mac_without_the_arrays_stream_or_with_the_aop_off_has_none(self):
        import wiring
        # a Mac mini / Mac Studio: the audio node lists no microphone stream
        write_mic_dt(self.dt, chassis="J773", compatible=b"apple,t6041-aop-audio\0apple,t6030-aop-audio\0", dma=b"spkr\0cout\0cin\0")
        self.assertIsNone(wiring.read_mic_dt(self.dt))
        self.assertEqual(self.run_(), 0)
        self.assertNotIn("mic-compile", self.calls())
        self.assertFalse(os.path.exists(self.p.mic_report))
        # the AOP disabled in the device tree
        write_mic_dt(self.dt, status=b"disabled\0")
        self.assertIsNone(wiring.read_mic_dt(self.dt))

    def test_what_another_mac_left_is_removed_on_a_mac_without_an_array(self):
        self.assertEqual(self.run_(), 0)
        shutil.rmtree(os.path.join(self.dt, "soc", "aop@293c00000"))
        self.assertEqual(self.run_(), 0)
        for f in (self.p.mic, self.p.mic_bind, self.p.mic_report, self.p.mic_published, self.p.mic_state):
            self.assertFalse(os.path.exists(f), f)
        self.assertEqual(self.mic_confs(), [])
        self.assertFalse(os.path.exists(prov.mic_target_file(self.p)))

    def test_no_microphone_pcm_is_absent(self):
        shutil.rmtree(os.path.join(self.p.proc_asound, "AppleJ316HPAI"))
        self.assertEqual(self.run_(), 0)
        self.assertNoMic("absent")
        self.assertNotIn("mic-compile", self.calls())
        self.assertEqual(prov.read_kv(self.p.bind)["result"], "pass")

    def test_the_card_wait_is_not_spent_twice_before_login(self):
        # The gate has waited for a speaker card that is still missing, so the
        # microphone step looks once; with the speaker card there it waits.
        waits = []

        def find(desc, wait, proc):
            waits.append(wait)
            raise prov.Absent("no microphone capture PCM")

        self.patch(prov, "find_mic_pcm", find)
        for live, wait in (((0, "AppleJ316"), 5.0), (None, 0)):
            self.patch(prov.wiring, "live_card", lambda *a, live=live, **kw: live)
            self.assertEqual(prov.cmd_mic(self.args("mic", card_wait=5.0, force=True), self.p), 0)
            self.assertEqual(waits.pop(), wait)

    def test_a_standard_card_hides_the_lpmic(self):
        # the standard card (Apple<chassis>Mic): HQAI on 0, LPMic on 1; the
        # LPMic stays a kernel device: no node of sgv2's, WirePlumber's off
        shutil.rmtree(os.path.join(self.p.proc_asound, "AppleJ316HPAI"))
        self.mic_card(card="AppleJ316Mic", dev=0, pcm_id="hpai")
        self.mic_card(card="AppleJ316Mic", dev=1, pcm_id="lpai")
        self.assertEqual(self.run_(), 0)
        rec = self.mic_record()
        self.assertEqual((rec["result"], rec["card"], rec["dev"], rec["lpmic_dev"]), ("pass", "AppleJ316Mic", 0, 1))
        texts = {}
        for sub, name in (("pipewire", "sgv2-mic-j316.conf"), ("chain", "sgv2-mic-j316.chain.conf"),
                          ("wireplumber", "61-sgv2-mic-j316.conf")):
            with open(os.path.join(self.p.mic_graph, sub, name)) as f:
                texts[sub] = f.read()
        self.assertNotIn("DEV=1", texts["pipewire"] + texts["chain"])
        self.assertIn('node.name          = "sgv2.mic.j316"', texts["chain"])
        self.assertIn('{ api.alsa.path = "hw:AppleJ316Mic,1", api.alsa.pcm.stream = "capture" }', texts["wireplumber"])

    def test_an_older_kernel_card_keeps_its_name(self):
        self.mic_card(dev=1, pcm_id="lpai")
        self.assertEqual(self.run_(), 0)
        rec = self.mic_record()
        self.assertEqual((rec["result"], rec["card"], rec["lpmic_dev"]), ("pass", "AppleJ316HPAI", 1))

    def test_the_pcm_is_found_by_its_id_else_the_drivers_device(self):
        import wiring
        desc = wiring.describe_mic(wiring.read_mic_dt(self.dt))
        desc = dict(desc, card=wiring.live_mic_card(desc, self.p.proc_asound))
        self.assertEqual(desc["card"], "AppleJ316HPAI")
        self.assertEqual(wiring.live_mic_pcm(desc, self.p.proc_asound), 0)
        self.mic_card(dev=3, pcm_id="hpai")
        self.mic_card(dev=0, pcm_id="lpai")
        self.assertEqual(wiring.live_mic_pcm(desc, self.p.proc_asound), 3)
        self.assertEqual(self.run_(), 0)
        with open(os.path.join(self.p.mic_graph, "pipewire", "sgv2-mic-j316.conf")) as f:
            self.assertIn('api.alsa.path          = "hw:CARD=AppleJ316HPAI,DEV=3"', f.read())
        with open(os.path.join(self.p.mic_graph, "wireplumber", "61-sgv2-mic-j316.conf")) as f:
            self.assertIn('{ api.alsa.path = "hw:AppleJ316HPAI,3", api.alsa.pcm.stream = "capture" }', f.read())
        # a kernel that does not name the PCM: the driver's own device
        shutil.rmtree(os.path.join(self.p.proc_asound, "AppleJ316HPAI"))
        self.mic_card(dev=0, pcm_id="AOP")
        self.assertEqual(wiring.live_mic_pcm(desc, self.p.proc_asound), 0)

    def test_a_speaker_failure_does_not_stop_the_microphone(self):
        self.ctl({"compile_fails": True})
        self.assertEqual(self.run_(), 1)
        self.assertEqual(prov.read_kv(self.p.bind)["result"], "fail")
        self.assertFalse(os.path.exists(self.p.params) or os.path.exists(self.p.conf))
        self.assertEqual(self.mic_record()["result"], "pass")
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertEqual(self.links(), ["sgv2-mic-j316.conf", "61-sgv2-mic-j316.conf"])

    def test_no_bundle_is_a_refusal_of_both_and_they_do_not_mix(self):
        self.ctl({"no_bundle": True})
        self.assertEqual(self.run_(), 1)
        self.assertNoMic("refused")
        self.assertEqual(self.record()["result"], "fail")
        self.assertNotIn("mic", self.record())

    def test_an_internal_error_in_the_microphone_step_is_not_the_speakers(self):
        def boom(*a, **kw):
            raise RuntimeError("boom")
        self.patch(prov, "mic_step", boom)
        self.assertEqual(self.run_(), 0)
        self.assertEqual(prov.read_kv(self.p.bind)["result"], "pass")
        self.patch(prov, "mic_step", self.saved[(prov, "mic_step")])
        self.patch(prov, "find_mic_pcm", boom)
        self.assertEqual(self.run_(), 0)
        self.assertNoMic("refused")

    def test_a_user_file_at_one_name_leaves_neither_microphone_link(self):
        self.assertEqual(self.run_(), 0)
        g = lambda: prov.cmd_graph_user(self.args("graph-user"), self.p)  # noqa: E731
        pw = os.path.join(self.home, "pipewire", "pipewire.conf.d", "sgv2-mic-j316.conf")
        wp = os.path.join(self.home, "wireplumber", "wireplumber.conf.d", "61-sgv2-mic-j316.conf")
        self.assertEqual(g(), 0)
        self.assertTrue(os.path.islink(pw) and os.path.islink(wp))
        before = self.speaker_state()
        # the user puts a file of their own at the WirePlumber name: our
        # PipeWire half goes too, their file stays untouched
        os.unlink(wp)
        with open(wp, "w") as f:
            f.write("# the user's own\n")
        self.assertEqual(g(), 0)
        self.assertFalse(os.path.lexists(pw))
        self.assertFalse(os.path.islink(wp))
        self.assertEqual(open(wp).read(), "# the user's own\n")
        self.assertEqual(self.speaker_state(), before)
        # the same at the PipeWire name
        os.unlink(wp)
        with open(pw, "w") as f:
            f.write("# the user's own\n")
        self.assertEqual(g(), 0)
        self.assertFalse(os.path.lexists(wp))
        self.assertEqual(open(pw).read(), "# the user's own\n")
        # their file gone: both again
        os.unlink(pw)
        self.assertEqual(g(), 0)
        self.assertTrue(os.path.islink(pw) and os.path.islink(wp))

    def test_a_failing_second_microphone_link_removes_the_first(self):
        self.assertEqual(self.run_(), 0)
        pw = os.path.join(self.home, "pipewire", "pipewire.conf.d", "sgv2-mic-j316.conf")
        wp = os.path.join(self.home, "wireplumber", "wireplumber.conf.d", "61-sgv2-mic-j316.conf")
        real = os.symlink
        made = []

        def second_fails(target, path):
            if "mic" in os.path.basename(path):
                made.append(path)
                if len(made) == 2:
                    raise OSError(28, "No space left on device")
            real(target, path)
        self.patch(os, "symlink", second_fails)
        before = self.speaker_state()
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertEqual(len(made), 2)
        self.assertFalse(os.path.lexists(pw) or os.path.lexists(wp))
        self.assertEqual(self.speaker_state(), before)
        self.patch(os, "symlink", real)
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertTrue(os.path.islink(pw) and os.path.islink(wp))

    def test_a_session_links_both_files_or_neither(self):
        self.assertEqual(self.run_(), 0)
        g = lambda: prov.cmd_graph_user(self.args("graph-user"), self.p)  # noqa: E731
        mic = ["sgv2-mic-j316.conf", "61-sgv2-mic-j316.conf"]
        raw = ["59-sgv2-raw.conf"]
        self.assertEqual(g(), 0)
        # the speaker self-check has not passed: the microphone does not wait for it
        self.assertEqual(self.links(), [mic[0]] + sorted(raw + [mic[1]]))
        pw = os.path.join(self.home, "pipewire", "pipewire.conf.d", mic[0])
        self.assertEqual(os.readlink(pw), os.path.join(self.p.mic_graph, "pipewire", mic[0]))
        state = open(self.p.mic_state).read()
        # one file missing: neither
        wp = os.path.join(self.p.mic_graph, "wireplumber", mic[1])
        text = open(wp).read()
        os.unlink(wp)
        self.assertEqual(g(), 0)
        self.assertEqual(self.links(), raw)
        prov.write_atomic(wp, text)
        self.assertEqual(g(), 0)
        self.assertEqual(len(self.links()), 3)
        # the chain the PipeWire file's watcher runs is missing: neither
        chain = os.path.join(self.p.mic_graph, "chain", "sgv2-mic-j316.chain.conf")
        ctext = open(chain).read()
        os.unlink(chain)
        self.assertEqual(g(), 0)
        self.assertEqual(self.links(), raw)
        prov.write_atomic(chain, ctext)
        self.assertEqual(g(), 0)
        self.assertEqual(len(self.links()), 3)
        # a state that names a chain elsewhere: neither
        prov.write_atomic(self.p.mic_state, state.replace("chain=sgv2-mic-j316.chain.conf", "chain=../pipewire/sgv2-mic-j316.conf"))
        self.assertEqual(prov.mic_ready(self.p, ME.pw_uid), {})
        # a state from before the chain was its own file names none: the
        # pair as before
        prov.write_atomic(self.p.mic_state, state.replace("chain=sgv2-mic-j316.chain.conf\n", ""))
        self.assertEqual(len(prov.mic_ready(self.p, ME.pw_uid)), 2)
        prov.write_atomic(self.p.mic_state, state)
        # the published blob is not the checked one: neither
        prov.write_atomic(self.p.mic_published, b"another blob")
        self.assertEqual(g(), 0)
        self.assertEqual(self.links(), raw)
        os.unlink(self.p.mic_published)
        self.assertEqual(g(), 0)
        self.assertEqual(self.links(), raw)
        self.assertEqual(self.run_(), 0)
        self.assertEqual(g(), 0)
        self.assertEqual(len(self.links()), 3)
        # another user's session: neither
        prov.write_atomic(self.p.mic_state, state.replace(f"uid={ME.pw_uid}", f"uid={ME.pw_uid + 1}"))
        self.assertEqual(g(), 0)
        self.assertEqual(self.links(), raw)
        # a state that names a file outside the graph: neither
        prov.write_atomic(self.p.mic_state, state.replace("pipewire=sgv2-mic-j316.conf", "pipewire=../../raw/59-sgv2-raw.conf"))
        self.assertEqual(prov.mic_ready(self.p, ME.pw_uid), {})

    def test_the_speaker_graphs_own_bookkeeping_never_sees_the_microphone(self):
        self.assertEqual(self.run_(), 0)
        digest = prov.graph_digest(self.p)
        self.assertEqual(prov.graph_pcms(self.p), [])
        prov.clear_graph(self.p)
        self.assertEqual(len(self.mic_confs()), 3)
        self.assertEqual(prov.read_kv(self.p.mic_state)["result"], "pass")
        self.ctl({"mic_refuses": True})
        self.assertEqual(self.run_(force=True), 0)
        self.assertEqual(prov.graph_digest(self.p), digest)

    def mic_(self, **kw):
        return prov.cmd_mic(self.args("mic", **kw), self.p)

    def test_the_microphone_unit_takes_the_step_when_the_speaker_gate_skipped_provisioning(self):
        # speakerguardd-provision.service skipped (speakers held): no run
        self.assertEqual(self.mic_(), 0)
        self.assertEqual(self.calls(), ["identify", "mic-compile"])
        self.assertEqual(self.mic_record()["result"], "pass")
        # nothing of the speakers' is written
        for f in (self.p.params, self.p.bind, self.p.conf, self.p.report):
            self.assertFalse(os.path.exists(f), f)
        self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        self.assertEqual(self.links(), ["sgv2-mic-j316.conf", "61-sgv2-mic-j316.conf"])

    def test_the_microphone_unit_does_nothing_after_provisioning_took_the_step(self):
        self.assertEqual(self.run_(), 0)
        before = self.call_lines()
        sha = prov.sha256_file(self.p.mic_published)
        self.assertEqual(self.mic_(), 0)
        self.assertEqual(self.call_lines(), before)
        self.assertEqual(prov.sha256_file(self.p.mic_published), sha)
        # --force takes it again
        self.assertEqual(self.mic_(force=True), 0)
        self.assertEqual(self.calls()[len(before):], ["identify", "mic-compile"])
        self.assertEqual(self.mic_record()["result"], "pass")

    def test_a_refusal_in_provisioning_is_this_boots_step_too(self):
        self.ctl({"mic_refuses": True})
        self.assertEqual(self.run_(), 0)
        self.assertEqual(prov.read_kv(self.p.mic_state), {"result": "refused"})
        before = self.call_lines()
        self.assertEqual(self.mic_(), 0)
        self.assertEqual(self.call_lines(), before)
        self.assertNoMic("refused")

    def test_an_internal_error_in_the_microphone_unit_fails_it_and_leaves_the_speakers(self):
        def boom(*a, **kw):
            raise RuntimeError("boom")
        self.patch(prov, "mic_step", boom)
        self.assertEqual(self.mic_(), 1)
        for f in (self.p.params, self.p.bind, self.p.conf):
            self.assertFalse(os.path.exists(f), f)

    def test_the_microphone_unit_has_no_speaker_gate(self):
        path = os.path.join(HERE, "..", "systemd", "speakerguardd-mic.service")
        lines = [l.strip() for l in open(path) if l.strip() and not l.lstrip().startswith("#")]
        self.assertFalse([l for l in lines if l.startswith("ExecCondition=")])
        self.assertIn("ExecStart=/usr/libexec/speakerguardd/speakerguardd-provision mic", lines)
        after = next(l for l in lines if l.startswith("After=")).split("=", 1)[1].split()
        self.assertIn("speakerguardd-provision.service", after)
        self.assertIn("Before=systemd-user-sessions.service", lines)
        self.assertIn("WantedBy=multi-user.target", lines)
        # the speaker units keep their gate
        for u in ("speakerguardd-provision.service", "speakerguardd-selfcheck.service", "speakerguardd-seat.service"):
            with open(os.path.join(HERE, "..", "systemd", u)) as fh:
                self.assertIn("ExecCondition=/usr/libexec/speakerguardd/speakerguardd-gate prepare\n", fh.read())

    def test_the_constants_are_the_engines(self):
        import wiring
        crates = os.path.join(HERE, "..", "..", "crates")
        art = os.path.join(crates, "sgv2-core", "src", "mic", "artifact.rs")
        if not os.path.exists(art):
            self.skipTest("no engine source beside the session files")
        text = open(art).read()
        self.assertEqual(int(re.search(r"pub const VERSION: u32 = (\d+);", text).group(1)), wiring.MIC_BLOB_VERSION)
        self.assertEqual(int(re.search(r"pub const HEADER_LEN: usize = (\d+);", text).group(1)), wiring.MIC_BLOB_HEADER)
        self.assertIn('pub const MAGIC: [u8; 8] = *b"SGV2MIC\\0";', text)
        self.assertIn("pub const MAX_BYTES: usize = 4 * 1024 * 1024;", text)
        lv2 = open(os.path.join(crates, "sgv2-lv2", "src", "mic.rs")).read()
        variants = [int(n) for n in re.findall(r'sgv2#mic-(\d)ch\\0", \1\)', lv2)]
        self.assertEqual(variants, list(range(1, wiring.MIC_PLUGIN_MAX + 1)))
        self.assertIn(f'pub const DEFAULT_PATH: &str = "{__import__("gen").MIC_PARAMS}";', lv2)
        self.assertEqual(self.p.mic_published, os.path.join(self.root, __import__("gen").MIC_PARAMS.lstrip("/")))


class MicrophoneVerdict(Base):
    """speakerguardd-selfcheck's microphone verdict, apart from the speakers'."""

    def setUp(self):
        super().setUp()
        self.sc = load("sc_mic", "speakerguardd-selfcheck")
        write_mic_dt(self.dt)
        self.blob = os.path.join(self.t, "mic.bin")
        self.health = (0, 1439)
        self.probed = []

        def probe(blob, mics, rate, lv2_dirs=None):
            self.probed.append((blob, mics, rate))
            return self.health

        self.saved_probe = self.sc.mic_probe
        self.sc.mic_probe = probe

    def compile(self, **ctl):
        self.ctl(ctl)
        prov.compile_mic(self.cli, [], self.blob)

    def verdict(self):
        return self.sc.mic_verdict(self.blob, self.dt)

    def test_pass_is_this_board_rate_count_version_and_plugin_health_0(self):
        self.compile()
        v = self.verdict()
        self.assertEqual((v["result"], v["board"], v["mics"], v["rate"], v["version"], v["health"]),
                         ("pass", "j316s", 3, 48000, 2, 0))
        self.assertEqual(v["blob_sha256"], prov.sha256_file(self.blob))
        self.assertEqual(self.probed, [(self.blob, 3, 48000)])

    def test_plugin_health_1_is_refused(self):
        self.compile()
        self.health = (1, 0)
        v = self.verdict()
        self.assertEqual((v["result"], v["health"]), ("refused", 1))

    def test_a_blob_the_plugin_would_refuse_is_refused_before_it_is_loaded(self):
        for ctl, why in (({"mic_board": "j314s"}, "j314s"), ({"mic_rate": 44100}, "44100"), ({"mic_mics": 2}, "2 microphones"),
                         ({"mic_version": 1}, "blob version 1"), ({"mic_partial": True}, "partial")):
            self.compile(**ctl)
            v = self.verdict()
            self.assertEqual(v["result"], "refused", ctl)
            self.assertIn(why, v["detail"])
        self.assertEqual(self.probed, [])
        self.compile()
        data = bytearray(open(self.blob, "rb").read())
        data[80] ^= 1
        open(self.blob, "wb").write(bytes(data))
        self.assertIn("checksum", self.verdict()["detail"])
        open(self.blob, "wb").write(b"blob d1")
        self.assertEqual(self.verdict()["result"], "refused")

    def test_absent_without_an_array_or_a_blob(self):
        v = self.verdict()
        self.assertEqual(v["result"], "absent")
        self.assertIn("no microphone blob", v["detail"])
        shutil.rmtree(os.path.join(self.dt, "soc", "aop@293c00000"))
        self.compile()
        self.assertEqual(self.verdict()["result"], "absent")
        self.assertEqual(self.probed, [])

    def test_the_probe_without_the_packaged_plugin_refuses(self):
        self.compile()
        with self.assertRaises(self.sc.wiring.Refused):
            self.saved_probe(self.blob, 3, 48000, lv2_dirs=(os.path.join(self.t, "no-lv2"),))

    def test_the_command_reports_and_exits_by_the_verdict(self):
        out = os.path.join(self.t, "mic.json")
        a = types.SimpleNamespace(blob=self.blob, dt=self.dt, json=out)
        self.assertEqual(self.sc.cmd_mic(a), 0)  # absent: nothing is wrong
        self.assertEqual(json.load(open(out))["result"], "absent")
        self.compile()
        self.assertEqual(self.sc.cmd_mic(a), 0)
        self.assertEqual(json.load(open(out))["result"], "pass")
        self.health = (1, 0)
        self.assertEqual(self.sc.cmd_mic(a), 1)
        self.assertEqual(json.load(open(out))["result"], "refused")



class Units(unittest.TestCase):
    """The units' order: provisioning, then the self-check, then the supervisor."""

    def unit(self, name):
        with open(os.path.join(HERE, "..", "systemd", name)) as f:
            return f.read().splitlines()

    def test_no_seat_user_is_deferred_not_failed(self):
        # Exit 2 (no seat user yet) is the unit's success; everything else
        # fails it. With no configuration the self-check and the supervisor
        # are skipped, never failed by dependency.
        prv = self.unit("speakerguardd-provision.service")
        ok = [l.split("=", 1)[1].split() for l in prv if l.startswith("SuccessExitStatus=")]
        self.assertEqual(ok, [[str(prov.EXIT_NO_SEAT)]])
        self.assertIn("ExecStart=/usr/libexec/speakerguardd/speakerguardd-provision run", prv)
        for name in ("speakerguardd-selfcheck.service", "speakerguardd.service"):
            self.assertIn("ConditionPathExists=/etc/speakerguardd/speakerguardd.conf", self.unit(name), name)
        self.assertEqual(prov.Paths().conf, "/etc/speakerguardd/speakerguardd.conf")
        # The seat watcher that completes it at the first login
        self.assertIn("PathChanged=/run/systemd/seats/seat0", self.unit("speakerguardd-seat.path"))
        self.assertIn("ExecStart=/usr/libexec/speakerguardd/speakerguardd-provision seat --unit speakerguardd.service",
                      self.unit("speakerguardd-seat.service"))

    def test_order_and_gate(self):
        sup, chk, prv = (self.unit(n) for n in ("speakerguardd.service", "speakerguardd-selfcheck.service",
                                                 "speakerguardd-provision.service"))
        req = lambda u: " ".join(l.split("=", 1)[1] for l in u if l.startswith("Requires="))  # noqa: E731
        aft = lambda u: " ".join(l.split("=", 1)[1] for l in u if l.startswith("After="))  # noqa: E731
        self.assertIn("speakerguardd-provision.service", req(sup))
        self.assertIn("speakerguardd-selfcheck.service", req(sup))
        self.assertIn("speakerguardd-provision.service", aft(sup))
        self.assertIn("speakerguardd-provision.service", req(chk))
        self.assertIn("speakerguardd-provision.service", aft(chk))
        self.assertIn("Before=speakerguardd-selfcheck.service speakerguardd.service", prv)
        # The binding (and the graph it reuses) is in /run before any login,
        # so on a boot without a kernel or tuning change the seat user's
        # PipeWire never starts without it.
        bef = lambda u: " ".join(l.split("=", 1)[1] for l in u if l.startswith("Before="))  # noqa: E731
        self.assertIn("systemd-user-sessions.service", bef(chk))
        self.assertIn("systemd-user-sessions.service", aft(sup))
        self.assertIn("ExecStart=/usr/libexec/speakerguardd/speakerguardd-selfcheck run --defer --params ${SGV2_PARAMS} -- $SGV2_TUNING", chk)
        # The switch test it defers runs after login and before the
        # supervisor, which requires it; it runs only when deferred.
        swt = self.unit("speakerguardd-switchtest.service")
        self.assertIn("speakerguardd-switchtest.service", req(sup))
        self.assertIn("speakerguardd-switchtest.service", aft(sup))
        self.assertIn("systemd-user-sessions.service", aft(swt))
        self.assertIn("speakerguardd-selfcheck.service", aft(swt))
        self.assertIn("speakerguardd-selfcheck.service", req(swt))
        self.assertIn("speakerguardd.service", bef(swt))
        self.assertNotIn("systemd-user-sessions.service", bef(swt))
        self.assertIn("ConditionPathExists=/run/speakerguardd-graph/selfcheck.deferred", swt)
        self.assertIn("ExecCondition=/usr/libexec/speakerguardd/speakerguardd-selfcheck pending", swt)
        self.assertIn("ExecStart=/usr/libexec/speakerguardd/speakerguardd-selfcheck run --params ${SGV2_PARAMS} -- $SGV2_TUNING", swt)
        self.assertIn("ExecStartPost=/usr/libexec/speakerguardd/speakerguardd-provision activate --graph-unit speakerguardd-graph.service", swt)
        self.assertIn("ExecStopPost=/usr/libexec/speakerguardd/speakerguardd-selfcheck pending --clear", swt)
        # The sessions' PipeWire waits for a pending switch test, beyond its
        # timeout.
        self.assertIn("TimeoutStartSec=180", self.unit("speakerguardd-graph.service"))
        self.assertIn("RequiredBy=speakerguardd.service", swt)
        # Provisioning, which writes the raw-PCM rules every session starts
        # with, is before the self-check and so before every login.
        self.assertIn("speakerguardd-provision.service", aft(chk))
        slp = self.unit("speakerguardd-sleep.service")
        self.assertIn("Before=sleep.target", slp)
        self.assertIn("StopWhenUnneeded=yes", slp)
        self.assertIn("WantedBy=sleep.target", slp)
        self.assertIn("ExecCondition=/usr/libexec/speakerguardd/speakerguardd-gate v2", slp)
        self.assertIn("ExecStart=/usr/libexec/speakerguardd/speakerguardd-provision sleep --unit speakerguardd.service", slp)
        self.assertIn("ExecStop=/usr/libexec/speakerguardd/speakerguardd-provision wake --unit speakerguardd.service", slp)
        self.assertIn("ExecCondition=/usr/libexec/speakerguardd/speakerguardd-gate v2", sup)
        for u in (chk, prv, self.unit("speakerguardd-seat.service")):
            self.assertIn("ExecCondition=/usr/libexec/speakerguardd/speakerguardd-gate prepare", u)
        # bursts of seat0 rewrites (a crash-looping greeter) must not stop the .path
        self.assertIn("StartLimitIntervalSec=0", self.unit("speakerguardd-seat.service"))
        self.assertIn("ExecStartPost=/usr/libexec/speakerguardd/speakerguardd-provision activate --graph-unit speakerguardd-graph.service", chk)
        ses = self.unit("speakerguardd-session.service")
        self.assertIn("ExecCondition=/usr/libexec/speakerguardd/speakerguardd-provision is-seat", ses)
        # never in root's user manager, where PipeWire itself does not run
        self.assertIn("ConditionUser=!root", ses)
        # Every program a unit runs is in one directory, so a package moves
        # them all with one rewrite.
        for name in ("speakerguardd-provision.service", "speakerguardd-selfcheck.service", "speakerguardd-switchtest.service",
                     "speakerguardd-session.service", "speakerguardd-seat.service", "speakerguardd-graph.service",
                     "speakerguardd-sleep.service"):
            for l in self.unit(name):
                if l.startswith(("ExecStart=", "ExecStartPost=", "ExecStop=", "ExecStopPost=", "ExecCondition=")):
                    self.assertTrue(l.split("=", 1)[1].startswith("/usr/libexec/speakerguardd/"), l)
        self.assertIn("Before=pipewire.service wireplumber.service", self.unit("speakerguardd-graph.service"))
        self.assertIn("WantedBy=pipewire.service", self.unit("speakerguardd-graph.service"))
        self.assertNotIn("RequiredBy=pipewire.service", self.unit("speakerguardd-graph.service"))
        # No unit or drop-in of this tree starts, enables or gates an older
        # speaker daemon: there is no fallback to speakersafetyd or 0.1.
        units = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "systemd")
        self.assertFalse(os.path.exists(os.path.join(units, "legacy-gate.conf")))
        for name in os.listdir(units):
            with open(os.path.join(units, name)) as f:
                text = f.read()
            self.assertNotIn("speakersafetyd", text, name)
            self.assertNotIn("speakerguardd-gate legacy", text, name)
        for u in (sup, chk, prv, swt):
            self.assertFalse([l for l in u if l.startswith(("OnFailure=", "OnSuccess="))])
        # A unit the gate skips must not fail first on the configuration that
        # only provisioning writes (systemd loads it before ExecCondition=).
        for u in (sup, chk, ses, swt):
            self.assertIn("EnvironmentFile=-/etc/speakerguardd/speakerguardd.conf", u)


class SpatialProvisionTest(Base):
    def _multi_speaker_dt(self):
        # Add a second codec phandle to the synthetic DT so amps == 2 (multi-speaker).
        codec2 = os.path.join(self.dt, "soc", "amp1")
        os.makedirs(codec2, exist_ok=True)
        with open(os.path.join(codec2, "compatible"), "wb") as f:
            f.write(b"ti,sn012776\0")
        with open(os.path.join(codec2, "sound-name-prefix"), "wb") as f:
            f.write(b"Right\0")
        with open(os.path.join(codec2, "phandle"), "wb") as f:
            f.write((0x12).to_bytes(4, "big"))
        with open(os.path.join(self.dt, "sound", "dai-link@0", "codec", "sound-dai"), "wb") as f:
            f.write((0x11).to_bytes(4, "big") + (0x12).to_bytes(4, "big"))

    def test_spatial_pass_absent_and_refused(self):
        self._multi_speaker_dt()
        self.assertEqual(self.run_(), 0)
        with open(self.p.spatial_report) as f:
            rec = json.load(f)
        self.assertEqual(rec["result"], "pass")
        self.assertTrue(os.path.isfile(self.p.spatial_published))
        ready = prov.spatial_ready(self.p, ME.pw_uid)
        self.assertEqual(list(ready), [("pipewire", "sgv2-spatial-j316.conf")])
        # Link spatial conf into an isolated XDG_CONFIG_HOME when speaker graph passes
        os.makedirs(self.p.graph, exist_ok=True)
        prov.write_atomic(self.p.graph_state, f"result=pass\nuser={ME.pw_name}\n")
        xdg = os.path.join(self.p.root, "xdg")
        old_xdg = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = xdg
        try:
            self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
            link = os.path.join(xdg, "pipewire", "pipewire.conf.d", "sgv2-spatial-j316.conf")
            self.assertTrue(os.path.islink(link))
            # Absent (rc=4) removes spatial files while keeping speakers passing
            self.ctl({"spatial_absent": True})
            self.assertEqual(self.run_(), 0)
            with open(self.p.spatial_report) as f:
                self.assertEqual(json.load(f)["result"], "absent")
            self.assertFalse(os.path.exists(self.p.spatial_published))
            self.assertEqual(prov.spatial_ready(self.p, ME.pw_uid), {})
            self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
            self.assertFalse(os.path.lexists(link))
            # Refused (rc=1) never fails speaker provisioning
            self.ctl({"spatial_refuses": True})
            self.assertEqual(self.run_(), 0)
            with open(self.p.spatial_report) as f:
                self.assertEqual(json.load(f)["result"], "refused")
            self.assertEqual(prov.spatial_ready(self.p, ME.pw_uid), {})
        finally:
            if old_xdg is None:
                os.environ.pop("XDG_CONFIG_HOME", None)
            else:
                os.environ["XDG_CONFIG_HOME"] = old_xdg


class SpeakerDefault(Base):
    """speakerguardd#355: a default WirePlumber remembers on the old separate
    spatial sink moves to the one speaker sink before WirePlumber starts."""

    def state(self, text=None):
        path = os.path.join(self.t, "state", "wireplumber", "default-nodes")
        if text is not None:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o600)
        return path

    def read(self):
        with open(self.state()) as f:
            return f.read()

    def test_a_default_on_the_spatial_sink_moves_to_the_one_speaker_sink(self):
        self.state("[default-nodes]\n"
                   "default.configured.audio.sink=sgv2.spatial.j616\n"
                   "default.configured.audio.source=sgv2.mic.j616\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(prov.migrate_speaker_default())
        self.assertEqual(self.read(), "[default-nodes]\n"
                                      "default.configured.audio.sink=sgv2.voicing.j616\n"
                                      "default.configured.audio.source=sgv2.mic.j616\n")
        self.assertEqual(os.stat(self.state()).st_mode & 0o777, 0o600)
        # once: nothing left to move
        self.assertFalse(prov.migrate_speaker_default())

    def test_graph_user_migrates_the_default(self):
        self.state("[default-nodes]\ndefault.configured.audio.sink=sgv2.spatial.j413\n")
        xdg = os.path.join(self.t, "xdg")
        old = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = xdg
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(prov.cmd_graph_user(self.args("graph-user"), self.p), 0)
        finally:
            if old is None:
                os.environ.pop("XDG_CONFIG_HOME", None)
            else:
                os.environ["XDG_CONFIG_HOME"] = old
        self.assertIn("default.configured.audio.sink=sgv2.voicing.j413\n", self.read())

    def test_other_defaults_are_left_alone(self):
        for text in ("[default-nodes]\ndefault.configured.audio.sink=sgv2.voicing.j616\n",
                     "[default-nodes]\ndefault.configured.audio.sink=alsa_output.usb-headset\n",
                     # a stream or another key that merely names the old sink
                     "[default-nodes]\ndefault.configured.audio.sink=sgv2.spatial.j616.out\n",
                     "[default-nodes]\ndefault.configured.audio.source=sgv2.spatial.j616\n",
                     "[default-nodes]\nsome.other=sgv2.spatial.j616\n"):
            self.state(text)
            self.assertFalse(prov.migrate_speaker_default(), text)
            self.assertEqual(self.read(), text)

    def test_no_state_a_link_or_an_unreadable_file_is_harmless(self):
        self.assertFalse(prov.migrate_speaker_default())
        target = os.path.join(self.t, "elsewhere")
        with open(target, "w") as f:
            f.write("default.configured.audio.sink=sgv2.spatial.j616\n")
        path = self.state()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(target, path)
        self.assertFalse(prov.migrate_speaker_default())
        with open(target) as f:
            self.assertIn("sgv2.spatial.j616", f.read())
        os.unlink(path)
        os.makedirs(path)
        self.assertFalse(prov.migrate_speaker_default())

if __name__ == "__main__":
    unittest.main()
