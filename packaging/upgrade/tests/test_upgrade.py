# SPDX-License-Identifier: MIT
import base64, contextlib, hashlib, json, os, plistlib, struct, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from aurora_speaker_upgrade import collect  # noqa: E402
from aurora_speaker_upgrade.asahi_firmware import aea_ro  # noqa: E402


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name)) as f:
        return json.load(f)


def b64(s):
    return base64.b64decode(s)


class Bytes:
    def __init__(self, data):
        self.data, self.size = data, len(data)

    def get(self, off, n):
        assert 0 <= off and off + n <= self.size
        return self.data[off:off + n]


class GoVectors(unittest.TestCase):
    """The primitives against the pinned Go reference's vectors (the same the
    installer's Swift port is checked against)."""

    def setUp(self):
        self.v = fixture("go-vectors.json")

    def test_unwrap(self):
        v = self.v
        md = {"com.apple.wkms.fcs-response": json.dumps({"enc-request": v["enc"], "wrapped-key": v["wrapped"]}).encode()}
        self.assertEqual(aea_ro.unwrap(md, v["pem"].encode()), b64(v["key"]))
        w = bytearray(b64(v["wrapped"]))
        w[0] ^= 1
        md = {"com.apple.wkms.fcs-response": json.dumps({"enc-request": v["enc"],
                                                          "wrapped-key": base64.b64encode(bytes(w)).decode()}).encode()}
        with self.assertRaises(aea_ro.AeaError):
            aea_ro.unwrap(md, v["pem"].encode())

    def test_ctr_hkdf_mac(self):
        v = self.v
        m, c, p = b64(v["material"]), b64(v["ciphertext"]), b64(v["plain"])
        self.assertEqual(aea_ro.ctr(m, c), p)
        self.assertEqual(aea_ro.derive(b64(v["key"]), b"salt", b"AEA_RHEK", 80), b64(v["hkdf"]))
        mac = bytes.fromhex(v["mac"])
        aea_ro.check_mac(m, c, b"metadata", mac)
        with self.assertRaises(aea_ro.AeaError):
            aea_ro.check_mac(m, p, b"metadata", mac)
        with self.assertRaises(aea_ro.AeaError):
            aea_ro.check_mac(m, c, b"", mac)

    def test_key_url(self):
        ok = "https://wkms-public.apple.com/fcs-keys/" + "A" * 43 + "="
        self.assertEqual(aea_ro.key_url(ok), ok)
        for bad in (ok.replace("https", "http"), ok.replace("wkms-public.apple.com", "example.com"),
                    ok + "?x=1", "https://wkms-public.apple.com/other/" + "A" * 43 + "="):
            with self.assertRaises(aea_ro.AeaError):
                aea_ro.key_url(bad)


class GoArchive(unittest.TestCase):
    def setUp(self):
        f = fixture("go-aea.json")
        recs = sorted(f["records"], key=lambda r: r["record"]["offset"])
        self.data = b"".join(b64(r["data"]) for r in recs)
        self.f = f

    @unittest.skipUnless(aea_ro.have_lzfse(), "no liblzfse (its segment is LZFSE)")
    def test_decode(self):
        a = aea_ro.Archive(Bytes(self.data), archive_key=b64(self.f["key"]))
        self.assertEqual(a.size, len(b64(self.f["plain"])))
        self.assertEqual(a.pread(a.size, 0), b64(self.f["plain"]))
        self.assertEqual(a.pread(10, 100), b64(self.f["plain"])[100:110])

    def test_every_byte_is_authenticated(self):
        # Authentication fails before any decompression, so this needs no
        # LZFSE decoder.
        for off in (len(self.data) - 1, 200, 5000, len(self.data) - 50):
            d = bytearray(self.data)
            d[off] ^= 1
            with self.assertRaises(aea_ro.AeaError):
                a = aea_ro.Archive(Bytes(bytes(d)), archive_key=b64(self.f["key"]))
                a.pread(a.size, 0)


class SpeakerId(unittest.TestCase):
    def test_selects(self):
        per_vendor = plistlib.dumps({"AID9": {"Built-in Speaker": [{"Selector": "spid", "Value": 3}]}})
        neutral = plistlib.dumps({"AID13": {"Built-in Speaker": [{"Selector": "hwid", "Value": 1}]}})
        self.assertTrue(collect.selects_by_speaker_id(per_vendor))
        self.assertFalse(collect.selects_by_speaker_id(neutral))

    def test_selects_deeply_nested_without_recursion_error(self):
        from unittest import mock
        depth = sys.getrecursionlimit() + 500
        deep_true = {"Selector": "spid", "Value": 1}
        deep_false = {"Selector": "hwid", "Value": 1}
        for _ in range(depth):
            deep_true = {"next": [deep_true]}
            deep_false = {"next": [deep_false]}
        with mock.patch.object(collect.plistlib, "loads", return_value=deep_true):
            self.assertTrue(collect.selects_by_speaker_id(b"ignored"))
        with mock.patch.object(collect.plistlib, "loads", return_value=deep_false):
            self.assertFalse(collect.selects_by_speaker_id(b"ignored"))

    def test_chosen(self):
        p = os.path.join(HERE, "spid.bin")
        try:
            with open(p, "wb") as f:
                f.write(struct.pack(">I", 3))
            self.assertEqual(collect.chosen_speaker_id(p), 3)
            with open(p, "wb") as f:
                f.write(b"\0\0")
            self.assertIsNone(collect.chosen_speaker_id(p))
        finally:
            os.unlink(p)
        self.assertIsNone(collect.chosen_speaker_id(p))

    def test_chosen_legacy_name(self):
        # LEGACY-ASAHI(2027-02-28): aura before the rename writes only asahi,speaker-id.
        with tempfile.TemporaryDirectory() as d:
            new, old = os.path.join(d, "aurora,speaker-id"), os.path.join(d, "asahi,speaker-id")
            self.assertIsNone(collect.chosen_speaker_id(new))
            with open(old, "wb") as f:
                f.write(struct.pack(">I", 5))
            self.assertEqual(collect.chosen_speaker_id(new), 5)
            with open(new, "wb") as f:
                f.write(struct.pack(">I", 3))
            self.assertEqual(collect.chosen_speaker_id(new), 3)
            # Only the aurora name falls back.
            self.assertIsNone(collect.chosen_speaker_id(os.path.join(d, "other")))

    def test_invalid_strap_is_no_speaker_id(self):
        # aura#121 publishes 65535 for an invalid strap read (macOS semantics):
        # exactly like a missing ID, never a vendor index.
        p = os.path.join(HERE, "spid-invalid.bin")
        try:
            with open(p, "wb") as f:
                f.write(struct.pack(">I", 0xFFFF))
            self.assertIsNone(collect.chosen_speaker_id(p))
        finally:
            os.unlink(p)
        self.assertFalse(collect.valid_speaker_id(65535))
        self.assertFalse(collect.valid_speaker_id(None))
        self.assertTrue(collect.valid_speaker_id(0))
        self.assertTrue(collect.valid_speaker_id(3))

    def test_invalid_strap_falls_back_then_refuses(self):
        import tempfile
        from aurora_speaker_upgrade import upgrade
        from aurora_speaker_upgrade.asahi_firmware import audio_tuning as at

        class I:
            unit = at.unit_id(b"S\0")
        with tempfile.TemporaryDirectory() as t:
            chosen = os.path.join(t, "spid")
            with open(chosen, "wb") as f:
                f.write(struct.pack(">I", 0xFFFF))
            b1, b2 = os.path.join(t, "b1"), os.path.join(t, "b2")
            for d, spid in ((b1, 0xFFFF), (b2, 3)):
                os.makedirs(d)
                with open(os.path.join(d, "manifest.json"), "w") as f:
                    json.dump({"unit_id": I.unit, "speaker_id": spid}, f)
            # chosen 65535 -> this unit's bundle (a bundle's 65535 is skipped too)
            self.assertEqual(upgrade.speaker_id_source(I(), chosen, [b1, b2])[:2], (3, True))
            # nothing valid anywhere -> unknown: the AID that selects by spid refuses
            self.assertEqual(upgrade.speaker_id_source(I(), chosen, [b1])[:2], (None, False))
        per_vendor = plistlib.dumps({"AID9": {"Built-in Speaker": [{"Selector": "spid", "Value": 3}]}})
        with tempfile.TemporaryDirectory() as t:
            tun = os.path.join(t, collect.TUNINGS)
            os.makedirs(tun)
            with open(os.path.join(tun, "DeviceDSPDatabase.plist"), "wb") as f:
                f.write(per_vendor)

            class J:
                acoustic = 9
            with self.assertRaises(collect.SpeakerIdUnknown):
                collect.collect(t, J(), None, False)

    def test_fake_ioreg(self):
        class I:
            acoustic_raw, spts, target_type, serial = (9).to_bytes(4, "little"), b"x", b"J316sAP\0", b"S\0"
        from aurora_speaker_upgrade.asahi_firmware import audio_tuning as at
        run = collect.FakeRun(I(), "25C56", 0)
        self.assertEqual(at.probe(run), (I.acoustic_raw, b"x"))
        self.assertEqual(at.probe_speaker_id(run), 0)
        self.assertEqual(at.probe_identity(run), ("j316s", at.unit_id(b"S\0")))
        self.assertEqual(at.os_build(run), "25C56")
        self.assertIsNone(at.probe_speaker_id(collect.FakeRun(I(), "25C56", None)))


class RecordsThisReaderDoesNotRead(unittest.TestCase):
    """A record a newer installer writes before this speakerguardd reads it
    (UNREAD_RECORDS) is dropped with its file; `buzzkill_quadrature`, which
    speakerguardd v2 reads since #244, is kept."""

    BIN = "buzzkill-quadrature.bin"
    FUTURE = {"future_record": "future-record.bin"}

    def manifest(self, buzzkill, future=False):
        from aurora_speaker_upgrade.asahi_firmware import audio_tuning as at
        doc = {"schema": 2, "kind": "aurora-audio-tuning", "aid": "AID36", "acoustic_id": 36,
               "unit_id": "u" * 64, "board": "j999", "macos_build": "00A000", "complete": True,
               "source_file_count": 1, "speaker_id": None,
               "files": [{"path": "AID36/a.plist", "bytes": 3,
                          "sha256": hashlib.sha256(b"abc").hexdigest()}]}
        if buzzkill:
            doc["buzzkill_quadrature"] = {"path": self.BIN, "bytes": 80, "sha256": "0" * 64,
                                          "version": 1, "format": "f32le-sos4-output-major",
                                          "sections": 4}
        if future:
            doc["future_record"] = {"path": "future-record.bin", "bytes": 4, "sha256": "0" * 64}
        return at.MANIFEST, json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")

    def bundle(self, buzzkill, future=False, with_file=True):
        name, data = self.manifest(buzzkill, future)
        b = {name: data, "AID36/a.plist": b"abc", "lsm2-mask-lattice.bin": b"L" * 800}
        if buzzkill:
            b[self.BIN] = b"\x01" * 80
        if future and with_file:
            b["future-record.bin"] = b"FFFF"
        return b

    def test_the_buzzkill_matrix_is_kept(self):
        self.assertNotIn("buzzkill_quadrature", collect.UNREAD_RECORDS)
        plain = self.bundle(True)
        b, dropped = collect.for_this_reader(plain)
        self.assertIs(b, plain)
        self.assertEqual(dropped, [])

    def test_an_unread_record_and_its_file_are_dropped(self):
        from unittest import mock
        with mock.patch.dict(collect.UNREAD_RECORDS, self.FUTURE):
            b, dropped = collect.for_this_reader(self.bundle(True, future=True))
            self.assertEqual(dropped, ["future_record"])
            self.assertEqual(b, self.bundle(True))
            b, dropped = collect.for_this_reader(self.bundle(True, future=True, with_file=False))
            self.assertEqual(dropped, ["future_record"])
            self.assertEqual(b, self.bundle(True))

    def test_a_malformed_unread_record_refuses(self):
        from unittest import mock
        from aurora_speaker_upgrade.asahi_firmware import audio_tuning as at
        b = self.bundle(False, future=True)
        m = json.loads(b[at.MANIFEST])
        m["future_record"]["path"] = "AID36/a.plist"
        b[at.MANIFEST] = json.dumps(m).encode()
        with mock.patch.dict(collect.UNREAD_RECORDS, self.FUTURE), self.assertRaises(collect.CollectError):
            collect.for_this_reader(b)


class MissingDecoder(unittest.TestCase):
    def test_no_lzfse_is_not_a_refusal_and_downloads_nothing(self):
        """A refusal would outlast installing the package."""
        import tempfile
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        ident = types.SimpleNamespace(board="j1", acoustic=34, unit="u1")
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"AURORA_LZFSE_LIB": os.path.join(d, "none.so")}), \
                mock.patch.object(up.aea_ro.sys, "platform", "linux"), \
                mock.patch.object(up, "speaker_id_source", return_value=(None, False, "x")), \
                mock.patch.object(up.ipsw, "use_connect"), \
                mock.patch.object(up.ipsw, "open_system", side_effect=up.ipsw.IpswError("read")) as opened:
            a = types.SimpleNamespace(scratch=d, chosen=None, installer_dirs=[], ipsw=None)
            with self.assertRaisesRegex(up.Retry, "lzfse"):
                up.acquire(ident, a)
        opened.assert_not_called()


class LiveCheck(unittest.TestCase):
    """J316s, Ubuntu GNOME: the first pilots right after the login hit a
    stalled graph, and the refusal kept every later boot from trying."""

    def live(self, *results):
        """selfcheck_live with one (exit code, [(step, result)][, live_pilots])
        per verify."""
        import tempfile
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        todo, slept = list(results), []

        def verify(argv, **_kw):
            code, steps, *played = todo.pop(0)
            if steps is not None:
                with open(argv[argv.index("--json") + 1], "w") as f:
                    json.dump({"steps": [{"name": n, "result": r, "detail": "x"} for n, r in steps],
                               "live_pilots": played[0] if played else code == 0}, f)
            return types.SimpleNamespace(returncode=code, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as d, mock.patch.object(up, "run_v2", verify), \
                mock.patch.object(up, "tool", lambda n: n), mock.patch.object(up, "say"):
            try:
                out = up.selfcheck_live(types.SimpleNamespace(scratch=d), sleep=slept.append)
            except (up.Refused, up.Retry) as e:
                out = type(e)
        self.assertEqual(todo, [])
        return out, slept

    def test_a_stalled_graph_gets_a_second_look(self):
        from aurora_speaker_upgrade import upgrade as up
        good = [("kernel", "pass"), ("hardware", "pass"), ("voicing", "pass")]
        stalled, passed = (1, good + [("graph", "refused")]), (0, good + [("graph", "pass")])
        self.assertEqual(self.live(passed), (True, []))
        self.assertEqual(self.live(stalled, passed), (True, [up.LIVE_AGAIN_S]))
        self.assertEqual(self.live(stalled, stalled), (up.GraphUnsteady, [up.LIVE_AGAIN_S]))

    def test_a_second_look_that_played_nothing_does_not_clear_the_first(self):
        # the user logged out in between, or v2's nodes left PipeWire
        from aurora_speaker_upgrade import upgrade as up
        good = [("kernel", "pass"), ("hardware", "pass"), ("voicing", "pass")]
        stalled, nothing = (1, good + [("graph", "refused")]), (0, good + [("graph", "pass")], False)
        self.assertEqual(self.live(stalled, nothing), (up.GraphUnsteady, [up.LIVE_AGAIN_S]))
        # with no session from the start there was no refusal to clear
        self.assertEqual(self.live(nothing), (False, []))

    def test_any_other_failure_still_refuses_at_once(self):
        from aurora_speaker_upgrade import upgrade as up
        stalled = (1, [("kernel", "pass"), ("graph", "refused")])
        for bad in ((1, [("kernel", "pass"), ("hardware", "refused")]), (1, [("voicing", "refused")]), (1, None),
                    (3, [("internal", "error")]), (3, [("graph", "refused")])):
            with self.subTest(bad):
                self.assertEqual(self.live(bad), (up.Refused, []))
                self.assertEqual(self.live(stalled, bad), (up.Refused, [up.LIVE_AGAIN_S]))


class DualKernelRun(unittest.TestCase):
    """cmd_run on a dual kernel (linux 98cb6a86+): any older daemon stops, the tuning
    compiles, the interface goes to the lease right before the self-check
    (which makes this kernel's hardware record with --switch-interface, then
    verifies), and only then the setting is written and v2 restarted."""

    def test_order_and_setting(self):
        calls, rc, iface = self.dual_run()
        self.assertEqual(rc, "ok")
        self.assertEqual(iface, "v2\n")
        names = self.names(calls)
        i = names.index
        # the session stops before the lease and starts on the new graph before verify
        self.assertLess(i("speakerguardd-provision run"), i("session_stop"))
        self.assertLess(i("session_stop"), i("iface"))
        self.assertLess(i("speakerguardd-provision activate"), i("session_start"))
        self.assertLess(i("session_start"), i("speakerguardd-selfcheck verify"))
        # v2 starts only afterwards, so verify is told not to expect it
        self.assertIn("--before-start", calls[i("speakerguardd-selfcheck verify")][1])
        self.assertEqual(names.count("session_stop"), 1)
        self.assertEqual(names.count("session_start"), 1)
        # and the whole verify runs once v2 has the speakers
        verifies = [n for n, c in enumerate(calls) if names[n] == "speakerguardd-selfcheck verify"]
        self.assertEqual(len(verifies), 2)
        self.assertNotIn("--before-start", calls[verifies[1]][1])
        self.assertLess(calls.index(("systemctl", "restart", "speakerguardd-v2.service")), verifies[1])
        # an idle v2 says nothing: only after the pilots must it have granted
        self.assertLess(calls.index(("wait_v2", False)), verifies[1])
        self.assertLess(verifies[1], calls.index(("wait_v2", True)))

    def test_without_a_user_session_a_running_v2_is_enough(self):
        calls, rc, iface = self.dual_run(granted=False, pilots=False)
        self.assertEqual((rc, iface), ("ok", "v2\n"))
        self.assertNotIn(("wait_v2", True), calls)

    def test_a_running_v2_that_fails_goes_back_to_the_floor(self):
        for kw, want in (({"live_rc": 1}, "refused"), ({"live_rc": 3}, "refused"), ({"live_rc": 2}, "retry"),
                         ({"granted": False}, "refused")):
            with self.subTest(**kw):
                calls, rc, iface = self.dual_run(**kw)
                self.assertEqual(rc, want)
                self.assertIsNone(iface)
                restart = calls.index(("systemctl", "restart", "speakerguardd-v2.service"))
                self.assertLess(restart, calls.index(("systemctl", "stop", "speakerguardd-v2.service")))
                self.assertEqual(self.names(calls)[-1], "session_start")
                self.assert_no_older_start(calls)

    def test_only_this_start_of_v2_can_report_the_grant(self):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        kernel = "Speaker protection granted (0 speaker starts refused before)\n"
        own = "protection granted\n"

        def granted(this_start, active=0, played=True):
            def run(argv, **kw):
                out = ""
                if argv[:2] == ["systemctl", "is-active"]:
                    return types.SimpleNamespace(returncode=active, stdout="", stderr="")
                if argv[:2] == ["systemctl", "show"]:
                    out = "abc\n"
                elif argv[0] == "journalctl":
                    # the self-check's own lease, and an earlier start of v2
                    out = this_start if "_SYSTEMD_INVOCATION_ID=abc" in argv else kernel + own
                return types.SimpleNamespace(returncode=0, stdout=out, stderr="")
            with mock.patch.object(up, "run", run), mock.patch.object(up.time, "sleep", lambda s: None), \
                    mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"):
                return up.wait_v2(played, wait=0.05)
        self.assertTrue(granted("sense binding offered\n" + own))
        self.assertTrue(granted("", played=False))
        self.assertFalse(granted("V/I sense initialized\n"))
        self.assertFalse(granted("granted, but the amp volume reports no ceiling (no dB scale at its maximum)\n"))
        self.assertFalse(granted("nothing plays: protection released, granted again when a stream starts\n"))
        self.assertFalse(granted(own, active=3))
        self.assertFalse(granted(own, active=3, played=False))

    def test_an_amp_fault_cancels_an_earlier_grant(self):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        log = "protection granted\namp fault, protection withdrawn until restart: OverTemp\n"
        for out in (log, log + "protection granted\n"):
            def run(argv, **kw):
                return types.SimpleNamespace(returncode=0, stderr="", stdout={"systemctl": "abc\n"}.get(argv[0], out))
            with mock.patch.object(up, "run", run), mock.patch.object(up.time, "sleep", lambda s: None), \
                    mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"), \
                    self.assertRaisesRegex(up.AmpFault, "amplifier fault"):
                up.wait_v2(True, wait=0.05)

    def test_a_run_cut_short_in_the_live_check_is_not_on_record_as_switched(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        saved = []
        save = up.Store.save

        def keep(store, state):
            saved.append(state.get("switched"))
            save(store, state)

        def cut(_a):
            saved.append("live check")
            raise KeyboardInterrupt
        with mock.patch.object(up.Store, "save", keep), mock.patch.object(up, "selfcheck_live", cut), \
                self.assertRaises(KeyboardInterrupt):
            self.dual_run()
        self.assertEqual(saved[-1], "live check")
        self.assertNotIn(True, saved)
        saved.clear()
        with mock.patch.object(up.Store, "save", keep):
            self.assertEqual(self.dual_run()[1], "ok")
        self.assertIs(saved[-1], True)

    def test_an_unsteady_graph_leaves_a_notice_and_no_refusal(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        notes = []
        with mock.patch.object(up, "selfcheck_live", side_effect=up.GraphUnsteady("x")), \
                mock.patch.object(up, "floor_notice", lambda a, mode, why, step: notes.append((mode, why, step))):
            _calls, rc, iface = self.dual_run()
        self.assertEqual((rc, iface), ("retry", None))
        self.assertEqual([n[0] for n in notes], ["dual"])
        self.assertIn("sudo aurora-speaker-upgrade", notes[0][2])

    def test_refusal_leaves_the_speakers_at_the_floor(self):
        """A refused switch stops v2 and brings the session back on the
        distribution's graph; it never writes the volume lock back and never
        starts an older daemon."""
        calls, rc, iface = self.dual_run(verify_rc=1)
        self.assertEqual(rc, "refused")
        self.assertIsNone(iface)
        names = self.names(calls)
        i = names.index
        last = len(names) - 1 - names[::-1].index("session_start")
        self.assertLess(i("session_stop"), i("iface"))
        self.assertLess(calls.index(("systemctl", "stop", "speakerguardd-v2.service")), last)
        self.assertLess(names.index("speakerguardd-provision deactivate"), last)
        self.assertNotIn(("iface", "Speaker Volume Unlock"), calls)
        self.assertNotIn(("systemctl", "restart", "speakerguardd-v2.service"), calls)
        self.assert_no_older_start(calls)

    def assert_no_older_start(self, calls):
        for c in calls:
            if c[0] == "systemctl" and c[1] in ("start", "restart", "enable", "unmask", "reset-failed"):
                self.assertNotIn("speakersafetyd", " ".join(c), c)
                self.assertNotEqual(c[-1], "speakerguardd.service", c)

    def test_session_that_will_not_stop_refuses_before_the_switch(self):
        calls, rc, iface = self.dual_run(session_stop_ok=False)
        self.assertEqual(rc, "refused")
        names = self.names(calls)
        self.assertNotIn(("iface", "Speaker Protection"), calls)
        self.assertNotIn("speakerguardd-selfcheck run", names)
        self.assertIn("session_start", names)
        self.assert_no_older_start(calls)

    def test_session_stop_timeout_is_a_refusal(self):
        import subprocess
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up

        def run(argv, **kw):
            if argv[-1] == "--help":
                import types
                return types.SimpleNamespace(returncode=0, stdout="session-stop session-start", stderr="")
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        with mock.patch.object(up, "tool", lambda n: "/x/" + n), mock.patch.object(up, "run", run), \
                mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"), \
                mock.patch.object(up, "say", lambda m: None):
            with self.assertRaises(up.Refused):
                up.session_stop()
            up.session_start()  # never raises
        self.assertGreater(up.SESSION_STOP_LIMIT_S, 15 + 10 + 15)

    def names(self, calls):
        return [c[0] if c[0] != "run" else os.path.basename(c[1][0]) + " " + c[1][1] for c in calls]

    def dual_run(self, verify_rc=0, session_stop_ok=True, live_rc=0, granted=True, pilots=True):
        import tempfile, types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        calls = []
        rc = iface = None
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store")
            conf = os.path.join(d, "speakerguardd.conf")
            with open(conf, "w") as f:
                f.write("SGV2_TUNING=--bundle /b\n")

            class Ident:
                unit, board, acoustic = "u" * 64, "j316s", 9

                def __init__(self, adt):
                    pass

                def matches_dt(self):
                    return True

            def run(argv, **kw):
                if argv[-1] == "--help":
                    return types.SimpleNamespace(returncode=0, stdout="run verify --switch-interface deactivate --before-start", stderr="")
                calls.append(("run", tuple(argv)))
                code = 0
                if argv[1:2] == ["verify"]:
                    code = verify_rc if "--before-start" in argv else live_rc
                    if "--before-start" not in argv:
                        with open(argv[argv.index("--json") + 1], "w") as f:
                            json.dump({"live_pilots": pilots}, f)
                return types.SimpleNamespace(returncode=code, stdout="", stderr="")

            def stop():
                calls.append(("session_stop",))
                if not session_stop_ok:
                    raise up.Refused("the seat user's audio session did not stop")
            a = types.SimpleNamespace(store=store, adt=None, no_switch=False, force=False, scratch=os.path.join(d, "s"),
                                      chosen="/nonexistent", installer_dirs=[], ipsw=None)
            with contextlib.ExitStack() as es:
                es.enter_context(mock.patch.object(up.collect, "Identity", Ident))
                es.enter_context(mock.patch.object(up, "interface_mode", return_value=("dual", "1")))
                es.enter_context(mock.patch.object(up, "card_identity", return_value="AppleJ316"))
                es.enter_context(mock.patch.object(up, "acquire", return_value=({}, {"source": "ipsw", "aid": "AID9"})))
                es.enter_context(mock.patch.object(up, "digest", return_value="dg"))
                es.enter_context(mock.patch.object(up.Store, "put_bundle", lambda self, b: None))
                es.enter_context(mock.patch.object(up.Store, "read_bundle", lambda self: None))
                es.enter_context(mock.patch.object(up, "PROVISION_CONF", os.path.join(d, "provision.conf")))
                es.enter_context(mock.patch.object(up, "V2_CONF", conf))
                es.enter_context(mock.patch.object(up, "tool", lambda name: "/x/" + name))
                es.enter_context(mock.patch.object(up, "run", run))
                es.enter_context(mock.patch.object(up, "older_stop", lambda: calls.append(("older_stop",))))
                es.enter_context(mock.patch.object(up, "session_stop", stop))
                es.enter_context(mock.patch.object(up, "session_start", lambda: calls.append(("session_start",))))
                es.enter_context(mock.patch.object(up, "interface_set", lambda card, v: calls.append(("iface", v))))
                es.enter_context(mock.patch.object(up, "systemctl", lambda *x: calls.append(("systemctl",) + x) or types.SimpleNamespace(returncode=0, stdout="", stderr="")))
                es.enter_context(mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"))
                es.enter_context(mock.patch.object(up, "say", lambda m: None))
                es.enter_context(mock.patch.object(up, "wait_v2", lambda played: calls.append(("wait_v2", played)) or granted or not played))
                try:
                    rc = "ok" if up.cmd_run(a) == up.EXIT_OK else "other"
                except up.Refused:
                    rc = "refused"
                except up.Retry:
                    rc = "retry"
                iface = up.read_text(os.path.join(store, "interface"))
        return calls, rc, iface

    def test_order_before_the_session_hooks(self):
        calls, rc, _ = self.dual_run()
        names = self.names(calls)
        i = names.index
        self.assertLess(i("older_stop"), i("speakerguardd-provision run"))
        self.assertLess(i("speakerguardd-provision run"), i("iface"))
        self.assertLess(i("iface"), i("speakerguardd-selfcheck run"))
        self.assertLess(i("speakerguardd-selfcheck run"), i("speakerguardd-selfcheck verify"))
        # the graph is generated from the new record before verify (whose graph step needs it)
        self.assertLess(i("speakerguardd-selfcheck run"), i("speakerguardd-provision activate"))
        self.assertLess(i("speakerguardd-provision activate"), i("speakerguardd-selfcheck verify"))
        sc = [c[1] for c in calls if c[0] == "run" and c[1][1:2] == ("run",) and "selfcheck" in c[1][0]][0]
        self.assertIn("--switch-interface", sc)
        self.assertEqual(sc[-2:], ("--bundle", "/b"))
        self.assertIn(("iface", "Speaker Protection"), calls)


class V2OnlyKernelRun(unittest.TestCase):
    """cmd_run on a v2-only kernel (e.g. K114s): when no passing hardware
    self-check record exists yet for this kernel and blob, run the silent
    self-check (stopping the seat session and any running v2 first) and
    activate the graph before verify; when a bound record already matches,
    skip the hardware run and leave the running session alone."""

    def names(self, calls):
        return [c[0] if c[0] != "run" else os.path.basename(c[1][0]) + " " + c[1][1] for c in calls]

    def v2_only_run(self, check_rc=1, sc_run_rc=0, verify_rc=0, verify_json=None,
                    session_stop_ok=True, starts_at_boot=True, live_rc=0, granted=True, pilots=True):
        import tempfile, types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        calls = []
        rc = exc = switched = pconf_text = None
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store")
            pconf = os.path.join(d, "provision.conf")
            conf = os.path.join(d, "speakerguardd.conf")
            with open(conf, "w") as f:
                f.write("SGV2_TUNING=--bundle /b\n")

            class Ident:
                unit, board, acoustic = "u" * 64, "k114s", 49

                def __init__(self, adt):
                    pass

                def matches_dt(self):
                    return True

            def run(argv, **kw):
                if argv[-1] == "--help":
                    return types.SimpleNamespace(
                        returncode=0, stdout="check run verify --switch-interface deactivate --before-start", stderr=""
                    )
                calls.append(("run", tuple(argv)))
                code = 0
                if "selfcheck" in argv[0]:
                    if argv[1:2] == ["check"]:
                        code = check_rc
                    elif argv[1:2] == ["run"]:
                        code = sc_run_rc
                    elif argv[1:2] == ["verify"]:
                        code = verify_rc if "--before-start" in argv else live_rc
                        js_path = argv[argv.index("--json") + 1]
                        if "--before-start" in argv:
                            if verify_json is not None:
                                with open(js_path, "w") as f:
                                    json.dump(verify_json, f)
                        else:
                            with open(js_path, "w") as f:
                                json.dump({"live_pilots": pilots}, f)
                return types.SimpleNamespace(returncode=code, stdout="", stderr="")

            def stop():
                calls.append(("session_stop",))
                if not session_stop_ok:
                    raise up.Refused("the seat user's audio session did not stop")

            a = types.SimpleNamespace(store=store, adt=None, no_switch=False, force=False, scratch=os.path.join(d, "s"),
                                      chosen="/nonexistent", installer_dirs=[], ipsw=None)
            with contextlib.ExitStack() as es:
                es.enter_context(mock.patch.object(up.collect, "Identity", Ident))
                es.enter_context(mock.patch.object(up, "interface_mode", return_value=("v2-only", "0")))
                es.enter_context(mock.patch.object(up, "card_identity", return_value="AppleK114"))
                es.enter_context(mock.patch.object(up, "acquire", return_value=({}, {"source": "ipsw", "aid": "AID49"})))
                es.enter_context(mock.patch.object(up, "digest", return_value="dg"))
                es.enter_context(mock.patch.object(up.Store, "put_bundle", lambda self, b: None))
                es.enter_context(mock.patch.object(up.Store, "read_bundle", lambda self: None))
                es.enter_context(mock.patch.object(up, "PROVISION_CONF", pconf))
                es.enter_context(mock.patch.object(up, "V2_CONF", conf))
                es.enter_context(mock.patch.object(up, "tool", lambda name: "/x/" + name))
                es.enter_context(mock.patch.object(up, "run", run))
                es.enter_context(mock.patch.object(up, "older_stop", lambda: calls.append(("older_stop",))))
                es.enter_context(mock.patch.object(up, "session_stop", stop))
                es.enter_context(mock.patch.object(up, "session_start", lambda: calls.append(("session_start",))))
                es.enter_context(mock.patch.object(up, "interface_set", lambda card, v: calls.append(("iface", v))))
                es.enter_context(mock.patch.object(up, "starts_at_boot", lambda u: starts_at_boot))
                es.enter_context(mock.patch.object(
                    up, "systemctl",
                    lambda *x: calls.append(("systemctl",) + x) or types.SimpleNamespace(returncode=0, stdout="", stderr=""),
                ))
                es.enter_context(mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"))
                es.enter_context(mock.patch.object(up, "say", lambda m: None))
                es.enter_context(mock.patch.object(
                    up, "wait_v2", lambda played: calls.append(("wait_v2", played)) or granted or not played
                ))
                try:
                    rc = "ok" if up.cmd_run(a) == up.EXIT_OK else "other"
                except up.Refused as e:
                    rc, exc = "refused", e
                except up.Retry as e:
                    rc, exc = "retry", e
                switched = bool(up.Store(store).state().get("switched"))
                pconf_text = up.read_text(pconf)
        return calls, rc, exc, switched, pconf_text

    def test_first_try_runs_selfcheck_activates_graph_and_verifies(self):
        calls, rc, exc, switched, pconf_text = self.v2_only_run(check_rc=1)
        self.assertEqual((rc, exc, switched), ("ok", None, True))
        self.assertIsNotNone(pconf_text)
        names = self.names(calls)
        i = names.index
        self.assertNotIn("older_stop", names)
        self.assertNotIn("iface", names)
        self.assertLess(i("speakerguardd-provision run"), i("speakerguardd-selfcheck check"))
        self.assertLess(i("speakerguardd-selfcheck check"), i("session_stop"))
        self.assertLess(i("session_stop"), calls.index(("systemctl", "stop", "speakerguardd-v2.service")))
        self.assertLess(calls.index(("systemctl", "stop", "speakerguardd-v2.service")), i("speakerguardd-selfcheck run"))
        self.assertLess(i("speakerguardd-selfcheck run"), i("speakerguardd-provision activate"))
        self.assertLess(i("speakerguardd-provision activate"), i("session_start"))
        self.assertLess(i("session_start"), i("speakerguardd-selfcheck verify"))
        sc = [c[1] for c in calls if c[0] == "run" and c[1][1:2] == ("run",) and "selfcheck" in c[1][0]][0]
        self.assertNotIn("--switch-interface", sc)
        self.assertEqual(sc[-2:], ("--bundle", "/b"))
        verifies = [n for n, name in enumerate(names) if name == "speakerguardd-selfcheck verify"]
        self.assertEqual(len(verifies), 2)
        self.assertIn("--before-start", calls[verifies[0]][1])
        self.assertNotIn("--before-start", calls[verifies[1]][1])
        self.assertLess(calls.index(("systemctl", "restart", "speakerguardd-v2.service")), verifies[1])

    def test_existing_bound_record_skips_run_and_keeps_session(self):
        calls, rc, exc, switched, _ = self.v2_only_run(check_rc=0)
        self.assertEqual((rc, exc, switched), ("ok", None, True))
        names = self.names(calls)
        self.assertNotIn("session_stop", names)
        self.assertNotIn("session_start", names)
        self.assertNotIn(("systemctl", "stop", "speakerguardd-v2.service"), calls)
        self.assertNotIn("speakerguardd-selfcheck run", names)
        self.assertLess(names.index("speakerguardd-provision activate"), names.index("speakerguardd-selfcheck verify"))

    def test_failed_selfcheck_run_restarts_session_and_returns_to_floor(self):
        calls, rc, exc, switched, pconf_text = self.v2_only_run(check_rc=1, sc_run_rc=1)
        self.assertEqual((rc, switched), ("refused", False))
        self.assertIsNone(pconf_text)
        names = self.names(calls)
        self.assertNotIn("speakerguardd-selfcheck verify", names)
        self.assertLess(names.index("speakerguardd-selfcheck run"), names.index("session_start"))
        self.assertLess(names.index("session_start"), calls.index(("systemctl", "restart", "speakerguardd-v2.service")))

    def test_session_stop_failure_refuses_without_stopping_v2_or_running_selfcheck(self):
        calls, rc, exc, switched, pconf_text = self.v2_only_run(check_rc=1, session_stop_ok=False)
        self.assertEqual((rc, switched), ("refused", False))
        self.assertIsNone(pconf_text)
        names = self.names(calls)
        self.assertNotIn(("systemctl", "stop", "speakerguardd-v2.service"), calls)
        self.assertNotIn("speakerguardd-selfcheck run", names)
        self.assertIn("session_start", names)

    def test_verify_cannot_run_reports_actual_step_reason(self):
        report = {
            "result": "cannot-run",
            "steps": [
                {"name": "kernel", "result": "pass", "detail": "AppleK114: v2 interface only"},
                {"name": "graph", "result": "cannot-run", "detail": "pw-top could not read the speaker graph (exit 1)"},
            ],
        }
        _, rc, exc, switched, _ = self.v2_only_run(check_rc=0, verify_rc=2, verify_json=report)
        self.assertEqual((rc, switched), ("retry", False))
        self.assertIn("graph: pw-top could not read the speaker graph (exit 1)", str(exc))
        self.assertNotIn("a session holds the speakers", str(exc))


    def test_an_unsteady_graph_before_v2_starts_is_no_refusal(self):
        """Right after a login the session's graph may still be loading. One
        more look, then a retry with a notice, never a lasting refusal."""
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up

        def report(step):
            return {"steps": [{"name": "kernel", "result": "pass", "detail": "x"},
                              {"name": step, "result": "refused", "detail": "x"}]}

        for step, want, looks in (("graph", "retry", 2), ("hardware", "refused", 1)):
            notes, slept = [], []
            with self.subTest(step), mock.patch.object(up.selfcheck, "__defaults__", (None, slept.append)), \
                    mock.patch.object(up, "floor_notice", lambda a, mode, why, how: notes.append(how)):
                calls, rc, _exc, switched, pconf_text = self.v2_only_run(check_rc=0, verify_rc=1,
                                                                         verify_json=report(step))
                self.assertEqual((rc, switched, pconf_text), (want, False, None))
                self.assertEqual(self.names(calls).count("speakerguardd-selfcheck verify"), looks)
                self.assertEqual(slept, [up.LIVE_AGAIN_S] * (looks - 1))
                self.assertEqual(len(notes), looks - 1)

    def test_a_graph_that_settles_before_v2_starts_is_switched(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        looks = iter((True, False))
        run_v2 = up.run_v2

        def verify(argv, **kw):
            r = run_v2(argv, **kw)
            if "--before-start" in argv and not next(looks):
                r.returncode = 0
            return r

        report = {"steps": [{"name": "graph", "result": "refused", "detail": "x"}]}
        with mock.patch.object(up.selfcheck, "__defaults__", (None, lambda _s: None)), \
                mock.patch.object(up, "run_v2", verify):
            _calls, rc, exc, switched, _ = self.v2_only_run(check_rc=0, verify_rc=1, verify_json=report)
        self.assertEqual((rc, exc, switched), ("ok", None, True))


class BootRefusalRecord(unittest.TestCase):
    """The boot unit does not redo a refusal at every boot: same unit, kernel
    and speakerguardd -> skipped (exit 0); a by-hand run, or any change of
    the key, tries again; a success clears the record."""

    def setUp(self):
        import tempfile, types
        from aurora_speaker_upgrade import upgrade as up
        self.up, self.dir = up, tempfile.mkdtemp()
        self.calls, self.result = 0, "refuse"
        self.saved = (up._cmd_run, collect.Identity, up.refusal_key, up.Store.ensure)
        test = self

        def fake_run(a):
            test.calls += 1
            if test.result == "refuse":
                raise up.Refused("the speaker self-check refused this Mac (exit 1)")
            return up.EXIT_OK
        up._cmd_run = fake_run
        collect.Identity = lambda adt=None: types.SimpleNamespace(unit="u1")
        self.key = "k1"
        up.refusal_key = lambda identity, *_: test.key
        up.Store.ensure = lambda self: os.makedirs(self.root, mode=0o700, exist_ok=True)
        self.a = lambda boot: types.SimpleNamespace(
            store=self.dir, adt=None, at_boot=boot, seat_pending=os.path.join(self.dir, "seat-pending"),
            notice=os.path.join(self.dir, "notice"))

    def tearDown(self):
        import shutil
        up = self.up
        up._cmd_run, collect.Identity, up.refusal_key, up.Store.ensure = self.saved
        shutil.rmtree(self.dir)

    def test_refusal_is_recorded_and_skipped_at_boot(self):
        up = self.up
        with self.assertRaises(up.Refused):
            up.cmd_run(self.a(True))
        rec = json.load(open(os.path.join(self.dir, "refused.json")))
        self.assertEqual(rec["key"], "k1")
        self.assertIn("self-check refused", rec["reason"])
        self.assertEqual(oct(os.stat(os.path.join(self.dir, "refused.json")).st_mode & 0o777), "0o600")
        self.assertEqual(up.cmd_run(self.a(True)), up.EXIT_OK)
        self.assertEqual(self.calls, 1)

    def test_by_hand_and_new_key_try_again(self):
        up = self.up
        with self.assertRaises(up.Refused):
            up.cmd_run(self.a(True))
        with self.assertRaises(up.Refused):
            up.cmd_run(self.a(False))
        self.assertEqual(self.calls, 2)
        self.key = "k2"
        self.result = "pass"
        self.assertEqual(up.cmd_run(self.a(True)), up.EXIT_OK)
        self.assertEqual(self.calls, 3)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "refused.json")))

    def test_key_covers_kernel_and_tools(self):
        import types
        up = self.up
        k = self.saved[2](types.SimpleNamespace(unit="u1"))
        self.assertRegex(k, r"^[0-9a-f]{64}$")
        self.assertNotEqual(k, self.saved[2](types.SimpleNamespace(unit="u2")))

    def test_stage2_repair_retries_a_refusal_without_a_kernel_update(self):
        from subprocess import CompletedProcess
        from unittest.mock import patch

        up = self.up
        up.refusal_key = self.saved[2]
        result = CompletedProcess([], 0, "1234567890abcdef\n")
        with patch.object(up, "tool", return_value="/fixture/selfcheck"), patch.object(up, "run", return_value=result):
            with self.assertRaises(up.Refused):
                up.cmd_run(self.a(True))
            self.assertEqual(up.cmd_run(self.a(True)), up.EXIT_OK)
            self.assertEqual(self.calls, 1)
            result.stdout = "fedcba0987654321\n"
            self.result = "pass"
            self.assertEqual(up.cmd_run(self.a(True)), up.EXIT_OK)
            self.assertEqual(self.calls, 2)
            self.assertFalse(os.path.exists(os.path.join(self.dir, "refused.json")))

    def test_tuning_arrival_retries_a_refusal_at_boot(self):
        import tempfile, types
        up = self.up
        real_key = self.saved[2]
        with tempfile.TemporaryDirectory() as vendor_dir, tempfile.TemporaryDirectory() as store_bundle:
            ident = types.SimpleNamespace(unit="u1")
            k_empty = real_key(ident, [vendor_dir], store_bundle)
            manifest = os.path.join(vendor_dir, up.audio_tuning.MANIFEST)
            with open(manifest, "wb") as f:
                f.write(b'{"aid":"AID20","macos_build":"26B123"}')
            k_vendor = real_key(ident, [vendor_dir], store_bundle)
            self.assertNotEqual(k_empty, k_vendor)
            with open(manifest, "wb") as f:
                f.write(b'{"aid":"AID20","macos_build":"26C1"}')
            k_updated = real_key(ident, [vendor_dir], store_bundle)
            self.assertNotEqual(k_vendor, k_updated)
            with open(os.path.join(store_bundle, up.audio_tuning.MANIFEST), "wb") as f:
                f.write(b'{"aid":"AID20","macos_build":"26B123"}')
            self.assertNotEqual(k_updated, real_key(ident, [vendor_dir], store_bundle))

        up.refusal_key = real_key
        with tempfile.TemporaryDirectory() as vendor_dir:
            args = lambda boot: types.SimpleNamespace(
                store=self.dir, adt=None, at_boot=boot, installer_dirs=[vendor_dir]
            )
            with self.assertRaises(up.Refused):
                up.cmd_run(args(True))
            self.assertEqual(up.cmd_run(args(True)), up.EXIT_OK)
            self.assertEqual(self.calls, 1)
            with open(os.path.join(vendor_dir, up.audio_tuning.MANIFEST), "wb") as f:
                f.write(b'{"aid":"AID20","macos_build":"26B123"}')
            self.result = "pass"
            self.assertEqual(up.cmd_run(args(True)), up.EXIT_OK)
            self.assertEqual(self.calls, 2)
            self.assertFalse(os.path.exists(os.path.join(self.dir, "refused.json")))

    def test_refusal_after_storing_or_updating_bundle_is_skipped_at_boot(self):
        import types
        up = self.up
        up.refusal_key = self.saved[2]
        store = up.Store(self.dir)
        manifests = iter([
            b'{"aid":"AID20","macos_build":"26B123"}',
            b'{"aid":"AID20","macos_build":"26C1"}',
        ])

        def store_then_refuse(a):
            self.calls += 1
            os.makedirs(store.bundle, mode=0o700, exist_ok=True)
            with open(os.path.join(store.bundle, up.audio_tuning.MANIFEST), "wb") as f:
                f.write(next(manifests))
            raise up.Refused("the speaker self-check refused this Mac (exit 1)")

        up._cmd_run = store_then_refuse
        args = lambda boot: types.SimpleNamespace(
            store=self.dir, adt=None, at_boot=boot, installer_dirs=[],
            seat_pending=os.path.join(self.dir, "seat-pending"),
            notice=os.path.join(self.dir, "notice"),
        )

        # Fresh install: _cmd_run stores the bundle and then refuses; the next boot must skip.
        with self.assertRaises(up.Refused):
            up.cmd_run(args(True))
        self.assertEqual(up.cmd_run(args(True)), up.EXIT_OK)
        self.assertEqual(self.calls, 1)

        # Manual retry replaces the stored bundle with a newer one and refuses again;
        # the following boot must skip instead of repeating the refused switch once.
        with self.assertRaises(up.Refused):
            up.cmd_run(args(False))
        self.assertEqual(self.calls, 2)
        self.assertEqual(up.cmd_run(args(True)), up.EXIT_OK)
        self.assertEqual(self.calls, 2)


class FirstBootNoSeatRetry(unittest.TestCase):
    """speakerguardd#274: first boot before a regular user exists (plasma-setup
    / gnome-initial-setup, or a multi-user Mac before first login) leaves the
    speakers at the floor, writes no refused.json, marks seat-pending for the
    seat follower, and retries on the first login; a later refusal clears the
    marker and keeps the floor."""

    def run_upgrade(self, at_boot, prov_rc, prov_stderr="", selfcheck_err=None, existing_marker=False,
                    prov_sequence=None, seat_after_mark=None, acquire_exc=None, rows=True, mode="dual",
                    existing_notice=False, store_setup=None, sessions=(None,), v2_starts=True, v2_err=None, **args):
        import contextlib
        import stat
        import subprocess
        import tempfile
        import types
        from unittest import mock
        from aurora_speaker_upgrade import collect, upgrade as up

        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store")
            pconf = os.path.join(d, "etc", "provision.conf")
            marker = os.path.join(d, "run", "seat-pending")
            notice = os.path.join(d, "run", "motd.d", "50-aurora-speakers.motd")
            desktop = os.path.join(d, "run", "aurora-speaker-notice")
            if existing_marker:
                up.mark_seat_pending(marker)
            if existing_notice:
                up.write_notice("old", notice)
                up.write_notice("old", desktop)
            bundle = {"manifest.json": json.dumps({"unit_id": "u1", "aid": "AID34", "macos_build": "27.2"}).encode()}
            ident = types.SimpleNamespace(unit="u1", acoustic=34, board="j1", spts=b"ts", matches_dt=lambda: True)
            a = types.SimpleNamespace(
                store=store, adt=None, at_boot=at_boot, force=False, no_switch=False,
                seat_pending=marker, notice=notice, scratch=os.path.join(d, "scratch"),
                chosen=collect.CHOSEN_SPID, installer_dirs=[], ipsw=None,
            )
            vars(a).update(args)
            if store_setup:
                store_setup(up, up.Store(store), ident, a)

            seats = list(sessions)
            events = []
            prov_calls = []
            seq = list(prov_sequence) if prov_sequence is not None else [(prov_rc, prov_stderr)]

            def fake_run_v2(argv, **kw):
                idx = len(prov_calls)
                prov_calls.append(argv)
                events.append(f"provision:{idx + 1}")
                rc_i, err_i = seq[min(idx, len(seq) - 1)]
                return subprocess.CompletedProcess(argv, rc_i, "", err_i)

            def fake_selfcheck(_a, _mode=None):
                events.append("selfcheck")
                if selfcheck_err is not None:
                    raise selfcheck_err

            back_calls = []
            real_back = up.back_to_floor
            real_mark = up.mark_seat_pending

            def spy_back(*args, **kw):
                back_calls.append(args)
                events.append("back_to_floor")
                return real_back(*args, **kw)

            def spy_mark(path=None, switching=None):
                events.append(f"switching:{switching}" if switching else "mark_seat_pending")
                return real_mark(path, switching)

            acquire_waits = []

            def fake_wait_v2(played):
                if v2_err is not None:
                    raise v2_err
                return v2_starts

            def fake_acquire(i, a, w):
                acquire_waits.append(w)
                if acquire_exc is not None:
                    raise acquire_exc
                return bundle, {"aid": "AID34", "macos_build": "27.2", "source": "ipsw"}

            def fake_seat0_user():
                events.append(f"seat0_user:marker={os.path.exists(marker)}")
                return seat_after_mark

            patches = [
                (collect, "Identity", lambda adt=None: ident),
                (up, "refusal_key", lambda *_a, **_kw: "k1"),
                (up, "wait_interface_mode", lambda wait: (mode, "0")),
                (up, "interface_mode", lambda: (mode, "0")),
                (up, "playback_proof", lambda aid: [{"evidence": "x", "covers": ["a"]}] if rows else []),
                (up, "card_identity", lambda c: "AppleJ614"),
                (up, "acquire_waiting", fake_acquire),
                (up, "same_speaker_card", lambda m, c, i: None),
                (up, "PROVISION_CONF", pconf),
                (up, "DESKTOP_NOTICE", desktop),
                (up, "tool", lambda name: "/usr/libexec/speakerguardd/" + name),
                (up, "older_stop", lambda: None),
                (up, "session_stop", lambda: None),
                (up, "session_start", lambda: None),
                (up, "graph_deactivate", lambda: None),
                (up, "interface_set", lambda c, v: None),
                (up, "run_v2", fake_run_v2),
                (up, "selfcheck", fake_selfcheck),
                (up, "systemctl", lambda *args: subprocess.CompletedProcess(args, 0, "", "")),
                (up, "wait_v2", fake_wait_v2),
                (up, "back_to_floor", spy_back),
                (up, "mark_seat_pending", spy_mark),
                (up, "seat0_user", fake_seat0_user),
                (up, "seat0_session", lambda: seats.pop(0) if len(seats) > 1 else seats[0]),
            ]
            with contextlib.ExitStack() as stack:
                for target, attr, val in patches:
                    stack.enter_context(mock.patch.object(target, attr, val))
                exc = None
                rc = None
                try:
                    rc = up.cmd_run(a)
                except Exception as e:
                    exc = e
                return {
                    "rc": rc,
                    "exc": exc,
                    "back_calls": len(back_calls),
                    "prov_calls": len(prov_calls),
                    "events": events,
                    "refused_exists": os.path.exists(os.path.join(store, "refused.json")),
                    "interface_exists": os.path.exists(os.path.join(store, "interface")),
                    "marker_exists": os.path.exists(marker),
                    "marker_text": open(marker).read() if os.path.exists(marker) else None,
                    "marker_mode": stat.S_IMODE(os.stat(marker).st_mode) if os.path.exists(marker) else None,
                    "marker_dir_mode": stat.S_IMODE(os.stat(os.path.dirname(marker)).st_mode) if os.path.exists(marker) else None,
                    "switched": up.Store(store).state().get("switched"),
                    "notice": open(notice).read() if os.path.exists(notice) else None,
                    "desktop": open(desktop).read() if os.path.exists(desktop) else None,
                    "desktop_mode": stat.S_IMODE(os.stat(desktop).st_mode) if os.path.exists(desktop) else None,
                    "acquire_waits": acquire_waits,
                    "state": up.Store(store).state(),
                    "notice_dir_mode": stat.S_IMODE(os.stat(os.path.dirname(notice)).st_mode)
                    if os.path.exists(notice) else None,
                    "notice_mode": stat.S_IMODE(os.stat(notice).st_mode) if os.path.exists(notice) else None,
                }

    def test_no_seat_user_with_another_failure_is_a_refusal(self):
        """speakerguardd#452: since #451 provisioning exits 1 when the missing
        seat user comes with another failure; that records a refusal, not a
        retry at the first login."""
        from aurora_speaker_upgrade import upgrade as up
        err = ("speakerguardd-provision: FAILED on j713 (7.3.0); speakerguardd will not start and the "
               "speakers stay at the kernel's floor:\n"
               "speakerguardd-provision:   - no seat user: 0 regular users (none)\n"
               "speakerguardd-provision:   - removing the old blob: [Errno 13] Permission denied\n")
        res = self.run_upgrade(at_boot=True, prov_rc=1, prov_stderr=err)
        self.assertNotIsInstance(res["exc"], up.Retry)
        self.assertIsInstance(res["exc"], up.Refused)
        self.assertTrue(res["refused_exists"])
        self.assertFalse(res["marker_exists"])
        self.assertFalse(res["switched"])
        # Any other exit code with the phrase in stderr is not a missing seat user either.
        res = self.run_upgrade(at_boot=True, prov_rc=3,
                               prov_stderr="speakerguardd-provision:   - no seat user: 0 regular users (none)")
        self.assertNotIsInstance(res["exc"], up.Retry)

    def test_no_seat_user_at_boot_leaves_floor_skips_refusal_and_marks_pending(self):
        from aurora_speaker_upgrade import upgrade as up
        for rc, err in ((up.EXIT_NO_SEAT, "no seat user: 0 regular users (none)"),
                        (1, "speakerguardd-provision:   - no seat user: 0 regular users (none)")):
            res = self.run_upgrade(at_boot=True, prov_rc=rc, prov_stderr=err)
            self.assertIsInstance(res["exc"], up.NoSeatUser)
            self.assertIsInstance(res["exc"], up.Retry)
            self.assertEqual(res["back_calls"], 1)
            self.assertEqual(res["prov_calls"], 1)
            self.assertFalse(res["refused_exists"])
            self.assertFalse(res["interface_exists"])
            self.assertFalse(res["switched"])
            self.assertTrue(res["marker_exists"])
            self.assertEqual(res["marker_mode"], 0o600)
            self.assertEqual(res["marker_dir_mode"], 0o700)

    def test_no_network_at_boot_marks_pending_and_says_why(self):
        """A fresh install's first boot without network (Wi-Fi is joined in
        the first-run wizard): the first seat0 login retries, nothing is
        recorded as refused, and a terminal login says why."""
        from aurora_speaker_upgrade import upgrade as up
        old_umask = os.umask(0o077)  # main()'s
        try:
            res = self.run_upgrade(at_boot=True, prov_rc=0, acquire_exc=up.Unreachable("no route to host"))
        finally:
            os.umask(old_umask)
        self.assertIsInstance(res["exc"], up.Unreachable)
        self.assertIsInstance(res["exc"], up.Retry)
        self.assertEqual(res["prov_calls"], 0)
        self.assertEqual(res["acquire_waits"], [up.NET_WAIT_S])
        self.assertTrue(res["marker_exists"])
        self.assertEqual(res["marker_mode"], 0o600)
        self.assertFalse(res["refused_exists"])
        self.assertFalse(res["interface_exists"])
        self.assertIn("muted", res["notice"])
        self.assertIn("network", res["notice"])
        self.assertIn("sudo aurora-speaker-upgrade", res["notice"])
        self.assertEqual(res["notice_mode"], 0o644)
        self.assertEqual(res["notice_dir_mode"], 0o755)

    def test_a_missing_decoder_leaves_a_notice(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, acquire_exc=up.NoDecoder("no lzfse"))
        self.assertIsInstance(res["exc"], up.NoDecoder)
        self.assertIn("Install lzfse", res["notice"])

    def test_no_network_later_in_the_boot_tries_once(self):
        """speakerguardd#467: a run the unit (or a login) starts again after
        an unreachable image makes one attempt, so the lock stays free."""
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, existing_marker=True, acquire_exc=up.Unreachable("dns"))
        self.assertIsInstance(res["exc"], up.Unreachable)
        self.assertEqual(res["acquire_waits"], [0])
        self.assertTrue(res["marker_exists"])

    def test_only_an_unreachable_image_at_boot_asks_for_a_restart(self):
        import contextlib
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        again = up.GraphUnsteady("busy")
        again.again = True
        for argv, err, want in ((["run", "--at-boot"], up.Unreachable("dns"), up.EXIT_AGAIN),
                                (["run", "--at-boot"], up.SeatMoved("moved"), up.EXIT_AGAIN),
                                (["run"], up.SeatMoved("moved"), up.EXIT_RETRY),
                                (["run", "--at-boot"], up.GraphUnsteady("busy"), up.EXIT_RETRY),
                                (["run", "--at-boot"], again, up.EXIT_AGAIN),
                                (["run"], up.Unreachable("dns"), up.EXIT_RETRY),
                                (["run", "--at-boot"], up.NoSeatUser("nobody"), up.EXIT_RETRY),
                                (["run", "--at-boot"], up.Retry("busy"), up.EXIT_RETRY),
                                (["run", "--at-boot"], up.Refused("no"), up.EXIT_REFUSED)):
            old_umask = os.umask(0o077)
            try:
                with mock.patch.object(up, "cmd_run", side_effect=err), mock.patch.object(up.os, "geteuid", return_value=0), \
                        mock.patch.object(up, "locked", contextlib.nullcontext), mock.patch.object(up.collect, "rmtree"):
                    self.assertEqual(up.main(argv), want, (argv, err))
            finally:
                os.umask(old_umask)

    def test_a_login_during_the_switch_is_no_refusal(self):
        """speakerguardd#470: the first-run wizard's session ended under the
        self-check, which failed; nothing was tried again in that boot."""
        from aurora_speaker_upgrade import upgrade as up
        wizard, user = ("c1", "gnome-initial-setup", "greeter"), ("2", "alice", "user")
        gone = up.Refused("the speaker self-check refused this Mac (exit 3)")
        for name, args in (("self-check", {"selfcheck_err": gone}), ("provisioning", {"prov_rc": 3}),
                           ("cannot run", {"selfcheck_err": up.Retry("cannot run now")}), ("v2 start", {"v2_starts": False})):
            for after in (user, None):
                with self.subTest(name, after=after):
                    res = self.run_upgrade(**{"at_boot": True, "prov_rc": 0, "sessions": (wizard, after), **args})
                    self.assertIsInstance(res["exc"], up.SeatMoved)
                    self.assertEqual(res["back_calls"], 1)
                    self.assertFalse(res["refused_exists"])
                    self.assertFalse(res["switched"])
                    self.assertFalse(res["interface_exists"])
                    self.assertTrue(res["marker_exists"])
        res = self.run_upgrade(at_boot=False, prov_rc=0, sessions=(wizard, user), selfcheck_err=gone)
        self.assertIsInstance(res["exc"], up.SeatMoved)
        self.assertFalse(res["marker_exists"])
        # The same session before and after: a refusal, as before.
        res = self.run_upgrade(at_boot=True, prov_rc=0, sessions=(user, user), selfcheck_err=gone)
        self.assertNotIsInstance(res["exc"], up.SeatMoved)
        self.assertTrue(res["refused_exists"])
        self.assertFalse(res["marker_exists"])

    def test_a_login_s_run_names_the_user_it_switches_for(self):
        """speakerguardd#493: speakerguardd-seat leaves that run alone. The
        name is there before provisioning, and gone when the run waits again."""
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, existing_marker=True, seat_after_mark="alice")
        self.assertIsNone(res["exc"])
        self.assertLess(res["events"].index("switching:alice"), res["events"].index("provision:1"))
        self.assertFalse(res["marker_exists"])
        res = self.run_upgrade(at_boot=True, prov_rc=0, existing_marker=True, seat_after_mark="alice",
                               acquire_exc=up.Unreachable("dns"))
        self.assertTrue(res["marker_exists"])
        self.assertNotIn("switching", res["marker_text"])
        # No marker (the boot's first run), or by hand: nothing is written.
        for args in ({"at_boot": True}, {"at_boot": False, "existing_marker": True}):
            res = self.run_upgrade(prov_rc=0, seat_after_mark="alice", **args)
            self.assertNotIn("switching:alice", res["events"])

    def test_an_unsteady_graph_is_tried_again_a_few_times_in_one_boot(self):
        """speakerguardd#493: rtkit refused PipeWire real-time priority after
        a login's quick restarts, and nothing tried again in that session."""
        import tempfile
        import types
        from aurora_speaker_upgrade import upgrade as up
        with tempfile.TemporaryDirectory() as d:
            a = types.SimpleNamespace(at_boot=True, seat_pending=os.path.join(d, "run", "seat-pending"))
            self.assertEqual([up.unsteady_again(a) for _ in range(up.UNSTEADY_TRIES + 1)],
                             [True] * up.UNSTEADY_TRIES + [False])
            a.at_boot = False
            self.assertFalse(up.unsteady_again(a))
            # A count that cannot be read or written: no endless retries.
            a.at_boot = True
            with open(os.path.join(d, "run", "unsteady-tries"), "w") as f:
                f.write("x")
            self.assertFalse(up.unsteady_again(a))
            a.seat_pending = os.path.join(d, "run", "unsteady-tries", "seat-pending")
            self.assertFalse(up.unsteady_again(a))
        user = ("2", "alice", "user")
        for args in ({"selfcheck_err": up.GraphUnsteady("x")}, {"v2_err": up.GraphUnsteady("x")}):
            res = self.run_upgrade(at_boot=True, prov_rc=0, sessions=(user, user), **args)
            self.assertTrue(res["exc"].again)
            self.assertFalse(res["refused_exists"])
            self.assertFalse(res["switched"])
            self.assertIn("in about a minute", res["notice"])

    def test_an_amp_fault_stays_a_refusal_when_someone_logs_in(self):
        """The fault is the Mac's own: from v2's grant, or behind a live check
        that failed for it as a stalled graph or as 'cannot run now'."""
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        wizard, user = ("c1", "gnome-initial-setup", "greeter"), ("2", "alice", "user")
        fault = "protection granted\namp fault, protection withdrawn until restart: OverTemp\n"
        for name, err, log in (("grant", up.AmpFault("amplifier fault"), ""), ("graph", up.GraphUnsteady("stalled"), fault),
                               ("cannot run", up.Retry("not now"), fault), ("self-check", up.Refused("exit 1"), fault)):
            for after in (user, wizard, None):
                with self.subTest(name, after=after), mock.patch.object(up, "v2_log", lambda _u, log=log: log):
                    res = self.run_upgrade(at_boot=True, prov_rc=0, sessions=(wizard, after), v2_err=err)
                    self.assertIsInstance(res["exc"], up.AmpFault)
                    self.assertEqual(res["back_calls"], 1)
                    self.assertTrue(res["refused_exists"])
                    self.assertFalse(res["marker_exists"])
                    self.assertFalse(res["switched"])
                    self.assertFalse(res["interface_exists"])
        # A log that cannot be read changes nothing: back to the floor, the first error stands.
        with mock.patch.object(up, "v2_log", side_effect=OSError("journalctl")):
            res = self.run_upgrade(at_boot=True, prov_rc=0, sessions=(user, user), v2_err=up.GraphUnsteady("stalled"))
        self.assertIsInstance(res["exc"], up.GraphUnsteady)
        self.assertEqual((res["back_calls"], res["refused_exists"]), (1, False))

    def stored(self, change=None, **args):
        """A login's run (no network) after a boot run stored the tuning."""
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        bundle = {"manifest.json": json.dumps({"unit_id": "u1", "aid": "AID34", "macos_build": "27.2"}).encode()}

        def setup(up, store, ident, a):
            store.ensure()
            state = {"digest": up.digest(bundle), "collect_key": up.collect_key(ident, a), "switched": False,
                     "aid": "AID34", "macos_build": "27.2", "source": "ipsw", "collected": "then"}
            if change:
                change(state, ident)
            store.save(state)

        with mock.patch.object(up.Store, "read_bundle", lambda _s: bundle), \
                mock.patch.object(up.Store, "put_bundle", lambda _s, _b: self.fail("stored again")):
            return self.run_upgrade(**{"at_boot": True, "prov_rc": 0, "existing_marker": True, "store_setup": setup,
                                       "acquire_exc": up.Unreachable("dns"), **args})

    def test_first_login_uses_the_stored_tuning_without_network(self):
        """speakerguardd#467: the boot run fetched the tuning, then found no
        seat user; the login's run fetches nothing."""
        res = self.stored()
        self.assertIsNone(res["exc"])
        self.assertEqual(res["acquire_waits"], [])
        self.assertTrue(res["switched"])
        self.assertFalse(res["marker_exists"])
        self.assertEqual((res["state"]["source"], res["state"]["collected"]), ("ipsw", "then"))

    def test_stored_tuning_is_not_used_when_anything_changed(self):
        from aurora_speaker_upgrade import upgrade as up
        for name, change in (("bundle", lambda s, i: s.update(digest="other")),
                             ("no key (an older version's store)", lambda s, i: s.pop("collect_key")),
                             ("calibration", lambda s, i: setattr(i, "spts", b"new")),
                             ("unit", lambda s, i: setattr(i, "unit", "u2"))):
            with self.subTest(name):
                res = self.stored(change)
                self.assertIsInstance(res["exc"], up.Unreachable)
                self.assertEqual(len(res["acquire_waits"]), 1)
        for name, args in (("--force", {"force": True}), ("--ipsw", {"ipsw": "https://mirror/x.ipsw"}),
                           ("by hand", {"at_boot": False})):
            with self.subTest(name):
                self.assertIsInstance(self.stored(**args)["exc"], up.Unreachable)

    def test_collect_key_follows_the_code_and_the_pin(self):
        import tempfile
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        ident = types.SimpleNamespace(unit="u1")
        a = types.SimpleNamespace(chosen="/nonexistent", installer_dirs=[])
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sub"))
            code, pin = os.path.join(d, "sub", "x.py"), os.path.join(d, "pin.json")
            with mock.patch.object(up, "__file__", os.path.join(d, "upgrade.py")), mock.patch.object(up.ipsw, "CATALOG", pin):
                keys = [up.collect_key(ident, a)]
                for path in (code, pin):
                    with open(path, "w") as f:
                        f.write("1")
                    keys.append(up.collect_key(ident, a))
                self.assertEqual(keys[-1], up.collect_key(ident, a))
        self.assertEqual(len(set(keys)), 3)

    def test_no_network_by_hand_marks_nothing(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=False, prov_rc=0, acquire_exc=up.Unreachable("no route to host"))
        self.assertIsInstance(res["exc"], up.Unreachable)
        self.assertEqual(res["acquire_waits"], [0])
        self.assertFalse(res["marker_exists"])
        self.assertIsNone(res["notice"])

    def test_no_network_on_v2_only_kernel_marks_pending_without_notice(self):
        """On a v2-only kernel v2's own gate may run the speakers from the
        installer's bundle: no notice that could be wrong."""
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, acquire_exc=up.Unreachable("dns"), mode="v2-only")
        self.assertTrue(res["marker_exists"])
        self.assertIsNone(res["notice"])

    def test_no_playback_rows_at_boot_says_how_to_switch(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, rows=False)
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertEqual(res["prov_calls"], 0)
        self.assertFalse(res["marker_exists"])
        self.assertIn("AID34", res["notice"])
        self.assertIn("sudo aurora-speaker-upgrade --check", res["notice"])
        res = self.run_upgrade(at_boot=True, prov_rc=0, rows=False, mode="v2-only")
        self.assertIsNone(res["notice"])
        res = self.run_upgrade(at_boot=False, prov_rc=0, rows=False, existing_notice=True)
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertTrue(res["switched"])
        self.assertIsNone(res["notice"])

    def test_the_desktop_is_told_only_when_the_user_has_to_act(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, rows=False)
        self.assertIn("AID34", res["desktop"])
        self.assertIn("sudo aurora-speaker-upgrade", res["desktop"])
        self.assertEqual(res["desktop_mode"], 0o644)
        self.assertIsNone(self.run_upgrade(at_boot=True, prov_rc=0, rows=False, mode="v2-only")["desktop"])
        # tried again by itself
        self.assertIsNone(self.run_upgrade(at_boot=True, prov_rc=0, acquire_exc=up.Unreachable("dns"))["desktop"])
        # switched, by hand
        res = self.run_upgrade(at_boot=False, prov_rc=0, rows=False, existing_notice=True)
        self.assertTrue(res["switched"])
        self.assertIsNone(res["desktop"])

    def test_switch_clears_notice(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, existing_marker=True, existing_notice=True)
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertTrue(res["switched"])
        self.assertFalse(res["marker_exists"])
        self.assertIsNone(res["notice"])

    def test_boot_refusal_says_why(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=1, prov_stderr="the tuning does not compile")
        self.assertIsInstance(res["exc"], up.Refused)
        self.assertTrue(res["refused_exists"])
        self.assertIn("refused", res["notice"])

    def test_by_hand_no_seat_user_retries_without_marking_pending(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=False, prov_rc=up.EXIT_NO_SEAT, prov_stderr="no seat user: 0 regular users")
        self.assertIsInstance(res["exc"], up.NoSeatUser)
        self.assertFalse(res["refused_exists"])
        self.assertFalse(res["marker_exists"])

    def test_retry_after_login_switches_and_clears_marker(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, existing_marker=True)
        self.assertIsNone(res["exc"])
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertTrue(res["interface_exists"])
        self.assertTrue(res["switched"])
        self.assertFalse(res["marker_exists"])
        self.assertFalse(res["refused_exists"])

    def test_retry_refusal_keeps_floor_records_refused_and_clears_marker(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(
            at_boot=True, prov_rc=0,
            selfcheck_err=up.Refused("self-check refused"),
            existing_marker=True,
        )
        self.assertIsInstance(res["exc"], up.Refused)
        self.assertEqual(res["back_calls"], 1)
        self.assertFalse(res["interface_exists"])
        self.assertFalse(res["switched"])
        self.assertTrue(res["refused_exists"])
        self.assertFalse(res["marker_exists"])

    def test_login_race_between_provision_and_marker_reconciles_and_switches(self):
        """A first login arriving after provision() returned EXIT_NO_SEAT and
        before mark_seat_pending() published the marker is observed by the
        post-marker seat0 reconciliation and completes the switch immediately."""
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(
            at_boot=True, prov_rc=up.EXIT_NO_SEAT,
            prov_sequence=[(up.EXIT_NO_SEAT, "no seat user: 0 regular users (none)"), (0, "")],
            seat_after_mark="alice",
        )
        self.assertIsNone(res["exc"])
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertEqual(res["prov_calls"], 2)
        self.assertEqual(res["back_calls"], 1)
        self.assertEqual(
            res["events"],
            ["provision:1", "back_to_floor", "mark_seat_pending", "seat0_user:marker=True",
             "seat0_user:marker=True", "switching:alice", "provision:2", "selfcheck"],
        )
        self.assertTrue(res["interface_exists"])
        self.assertTrue(res["switched"])
        self.assertFalse(res["marker_exists"])
        self.assertFalse(res["refused_exists"])

    def test_login_race_reconcile_refusal_clears_marker_and_records_refused(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(
            at_boot=True, prov_rc=up.EXIT_NO_SEAT,
            prov_sequence=[(up.EXIT_NO_SEAT, "no seat user: 0 regular users (none)"), (0, "")],
            selfcheck_err=up.Refused("self-check refused"),
            seat_after_mark="alice",
        )
        self.assertIsInstance(res["exc"], up.Refused)
        self.assertEqual(res["prov_calls"], 2)
        self.assertEqual(res["back_calls"], 2)
        self.assertFalse(res["interface_exists"])
        self.assertFalse(res["switched"])
        self.assertTrue(res["refused_exists"])
        self.assertFalse(res["marker_exists"])

    def test_login_race_reconcile_still_no_seat_is_bounded_and_keeps_marker(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(
            at_boot=True, prov_rc=up.EXIT_NO_SEAT,
            prov_sequence=[(up.EXIT_NO_SEAT, "no seat user: 0 regular users (none)")] * 2,
            seat_after_mark="alice",
        )
        self.assertIsInstance(res["exc"], up.NoSeatUser)
        self.assertEqual(res["prov_calls"], 2)
        self.assertEqual(res["back_calls"], 2)
        self.assertFalse(res["refused_exists"])
        self.assertFalse(res["interface_exists"])
        self.assertFalse(res["switched"])
        self.assertTrue(res["marker_exists"])


class V2Umask(unittest.TestCase):
    def test_v2_programs_run_with_the_units_umask(self):
        """B4: v2's provisioning and self-check run as their units would
        (umask 022), not with this tool's 077."""
        import subprocess, tempfile
        from aurora_speaker_upgrade import upgrade as up
        old = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as d:
                r = up.run_v2(["sh", "-c", "umask"])
                self.assertEqual(r.stdout.strip(), "0022")
                self.assertEqual(up.run(["sh", "-c", "umask"]).stdout.strip(), "0077")
        finally:
            os.umask(old)


class BundleReplacement(unittest.TestCase):
    def test_failed_publish_restores_previous_bundle(self):
        self.check_rollback(interrupted=False)

    def test_retry_keeps_the_only_bundle_after_an_interrupted_swap(self):
        self.check_rollback(interrupted=True)

    def check_rollback(self, interrupted):
        import errno
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up

        with tempfile.TemporaryDirectory() as root:
            store = up.Store(root)
            store.put_bundle({"manifest.json": b'{"version": 1}'})
            if interrupted:
                os.rename(store.bundle, store.bundle + ".old")
            rename = os.rename

            def fail_publish(src, dst):
                if src == store.bundle + ".new" and dst == store.bundle:
                    raise OSError(errno.ENOSPC, "no space left")
                rename(src, dst)

            with mock.patch.object(os, "rename", fail_publish):
                with self.assertRaises(OSError) as failed:
                    store.put_bundle({"manifest.json": b'{"version": 2}'})
            self.assertEqual(failed.exception.errno, errno.ENOSPC)
            manifest = os.path.join(store.bundle, "manifest.json")
            with open(manifest) as f:
                self.assertEqual(json.load(f), {"version": 1})
            store.put_bundle({"manifest.json": b'{"version": 2}'})
            with open(manifest) as f:
                self.assertEqual(json.load(f), {"version": 2})


class StorePermissions(unittest.TestCase):
    """The store holds this Mac's extracted Apple tuning: root only (0700
    directories, 0600 files) after a run, whatever umask v2's own programs
    get (B4 gave them 022)."""

    def test_store_is_root_only_after_a_run(self):
        import stat, tempfile
        from aurora_speaker_upgrade import upgrade as up
        old = os.umask(0o077)  # what main() sets
        try:
            with tempfile.TemporaryDirectory() as d:
                st = up.Store(os.path.join(d, "store"))
                st.ensure()
                st.put_bundle({"manifest.json": b"{}", "tuning/AID13/a.aupreset": b"x" * 16})
                up.write_file(st.interface, "v2\n", 0o600)
                st.save({"switched": True})
                up.run_v2(["true"])  # v2 subprocesses get 022, the store does not change
                for root, dirs, files in os.walk(st.root):
                    self.assertEqual(stat.S_IMODE(os.stat(root).st_mode), 0o700, root)
                    for f in files:
                        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(root, f)).st_mode), 0o600, f)
        finally:
            os.umask(old)


class ConfigDirPermissions(unittest.TestCase):
    def test_a_config_dir_made_by_the_switch_is_world_readable(self):
        """J815: the switch wrote /etc/speakerguardd/provision.conf before v2
        had made /etc/speakerguardd; under this tool's umask 077 the directory
        came out 0700 and the seat user's session could not read v2's
        speakerguardd.conf (no speaker graph, no sound)."""
        import stat, tempfile
        from aurora_speaker_upgrade import upgrade as up
        old = os.umask(0o077)  # what main() sets
        try:
            with tempfile.TemporaryDirectory() as d:
                conf = os.path.join(d, "etc", "speakerguardd", "provision.conf")
                up.write_file(conf, "X=1\n")
                for sub in ("etc", os.path.join("etc", "speakerguardd")):
                    self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, sub)).st_mode), 0o755, sub)
                self.assertEqual(stat.S_IMODE(os.stat(conf).st_mode), 0o644)
                self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)  # an existing parent is left alone
        finally:
            os.umask(old)


class NoOlderDaemon(unittest.TestCase):
    """speakerguardd v2 is the only speaker protection: when a switch does
    not go through, nothing starts an older daemon (speakersafetyd,
    speakerguardd 0.1) and the volume lock is never written back."""

    def floor(self, mode, at_boot):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        order = []
        store = types.SimpleNamespace(interface="/nonexistent/sgb6-interface", save=lambda st: None)
        with mock.patch.object(up, "systemctl", lambda *a: order.append(("systemctl",) + a) or types.SimpleNamespace(returncode=0)), \
                mock.patch.object(up, "interface_set", lambda c, v: order.append(("interface", v))), \
                mock.patch.object(up, "graph_deactivate", lambda: order.append(("graph_deactivate",))), \
                mock.patch.object(up, "session_stop", lambda: order.append(("session_stop",))), \
                mock.patch.object(up, "session_start", lambda: order.append(("session_start",))), \
                mock.patch.object(up, "starts_at_boot", lambda u: at_boot), \
                mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"), \
                mock.patch.object(up, "PROVISION_CONF", "/nonexistent/sgb6-provision.conf"):
            up.back_to_floor(store, {}, mode, "AppleJ316")
        return order

    def test_dual_kernel(self):
        order = self.floor("dual", True)
        self.assertEqual(order, [("session_stop",), ("systemctl", "stop", "speakerguardd-v2.service"),
                                 ("graph_deactivate",), ("session_start",)])

    def test_v2_only_kernel(self):
        # v2 as it ran before (the installer's bundle), never anything else
        self.assertEqual(self.floor("v2-only", True), [("systemctl", "restart", "speakerguardd-v2.service")])
        self.assertEqual(self.floor("v2-only", False), [])

    def test_no_code_path_starts_an_older_daemon(self):
        from aurora_speaker_upgrade import upgrade as up
        for gone in ("legacy_start", "legacy_wanted", "back_to_legacy", "cmd_revert", "pcm_settle"):
            self.assertFalse(hasattr(up, gone), gone)
        with open(up.__file__) as f:
            src = f.read()
        self.assertNotIn("interface_set(card, IF_UNLOCK)", src)
        self.assertNotRegex(src, r'systemctl\("(start|enable|unmask)"[^)]*(speakersafetyd|older)')

    def test_older_stop_only_stops(self):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        calls = []
        with mock.patch.object(up, "systemctl", lambda *a: calls.append(a) or types.SimpleNamespace(returncode=0)), \
                mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"):
            up.older_stop()
        self.assertEqual(calls, [("stop", "speakersafetyd.service"), ("stop", "speakerguardd.service"),
                                 ("stop", "speakerguardd-k114.service")])

    def test_older_stop_keeps_the_v2_unit(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        with mock.patch.object(up, "v2_unit", return_value="speakerguardd.service"):
            self.assertEqual(up.older_units(), ["speakersafetyd.service", "speakerguardd-k114.service"])


class CheckKeepsTheInterface(unittest.TestCase):
    """--check is a dry run: on a Mac whose speakers v2 already owns it never
    lends them to the switch test (that left the kernel on the volume lock,
    lease 0 and the speakers at the floor until a reboot). Otherwise the
    switch test gives v2's lease back where it found it, and never writes
    the volume lock: from there the kernel returns by itself."""

    def amixer(self, value):
        import types
        out = ("numid=9,iface=MIXER,name='Speaker Protection Interface'\n"
               "  ; type=ENUMERATED,access=rw------,values=1,items=2\n"
               "  ; Item #0 'Speaker Volume Unlock'\n  ; Item #1 'Speaker Protection'\n"
               f"  : values={value}\n")
        return types.SimpleNamespace(returncode=0, stdout=out, stderr="")

    def test_interface_get(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        for v, want in (("1", up.IF_V2), ("0", up.IF_UNLOCK)):
            with mock.patch.object(up, "run", lambda argv, **kw: self.amixer(v)):
                self.assertEqual(up.interface_get("AppleJ616"), want)

    def test_switch_test_hands_back_only_the_lease(self):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        sets, ctl = [], []
        for found, want in ((up.IF_V2, [up.IF_V2]), (up.IF_UNLOCK, []), (None, [])):
            sets.clear()
            ctl.clear()
            with mock.patch.object(up, "interface_get", return_value=found), \
                    mock.patch.object(up, "interface_set", lambda c, v: sets.append(v)), \
                    mock.patch.object(up, "older_units", return_value=["speakersafetyd.service"]), \
                    mock.patch.object(up, "systemctl", lambda *a: ctl.append(a) or types.SimpleNamespace(returncode=0)), \
                    mock.patch.object(up, "session_stop", lambda: None), \
                    mock.patch.object(up, "session_start", lambda: None), \
                    mock.patch.object(up, "v2_tuning_args", return_value=[]), \
                    mock.patch.object(up, "run", lambda argv, **kw: types.SimpleNamespace(returncode=2, stdout="", stderr="pcm1p stayed in use for 15 s")):
                res, _ = up.check_hardware("/x/selfcheck", "AppleJ616", "/p", "/s", "/c")
            self.assertEqual(res, "cannot-run")
            self.assertEqual(sets, want, found)
            # an older daemon that still ran is stopped, and stays stopped
            self.assertEqual(ctl, [("stop", "speakersafetyd.service")])

    def test_check_does_not_take_the_speakers_from_v2(self):
        import types, tempfile
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        ident = types.SimpleNamespace(board="j616s", acoustic=35, matches_dt=lambda: True)
        called = []
        with tempfile.TemporaryDirectory() as d:
            a = types.SimpleNamespace(adt=None, json=None, scratch=d)
            def run(argv, **kw):
                if argv[1:2] == ["--help"]:
                    return types.SimpleNamespace(returncode=0, stdout="run --switch-interface verify --conf", stderr="")
                if argv[1:2] == ["run"]:
                    os.makedirs(os.path.join(argv[-1], up.PARAMS.lstrip("/")).rsplit("/", 1)[0], exist_ok=True)
                    open(os.path.join(argv[-1], up.PARAMS.lstrip("/")), "wb").write(b"blob")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            with mock.patch.object(up.collect, "Identity", return_value=ident), \
                    mock.patch.object(up, "interface_mode", return_value=("dual", "AppleJ616")), \
                    mock.patch.object(up, "card_identity", return_value="AppleJ616"), \
                    mock.patch.object(up, "acquire", return_value=({}, {"route": 0, "source": "test"})), \
                    mock.patch.object(up, "digest", return_value="d"), \
                    mock.patch.object(up.collect, "write_bundle", lambda b, p: os.makedirs(p, exist_ok=True)), \
                    mock.patch.object(up, "tool", lambda n: "/x/" + n), \
                    mock.patch.object(up, "run", run), \
                    mock.patch.object(up, "interface_get", return_value=up.IF_V2), \
                    mock.patch.object(up, "systemctl", lambda *x: types.SimpleNamespace(returncode=0, stdout="", stderr="")), \
                    mock.patch.object(up, "check_hardware", lambda *x: called.append(x) or ("pass", "")), \
                    mock.patch.object(up, "say", lambda m: None):
                rc = up.cmd_check(a)
        self.assertEqual(rc, up.EXIT_RETRY)
        self.assertEqual(called, [])


class CheckCompilesAgainstTheLiveCards(unittest.TestCase):
    """--check compiles in a private root, and speakerguardd-provision reads
    /proc/asound and /dev/snd under --root too. Without the live cards there
    it found no PCM info and no microphones, and every check was refused at
    compile."""

    def test_provision_root_sees_the_live_cards(self):
        import types, tempfile
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        ident = types.SimpleNamespace(board="j704", acoustic=39, matches_dt=lambda: True)
        seen = {}
        with tempfile.TemporaryDirectory() as d:
            a = types.SimpleNamespace(adt=None, json=None, scratch=d)
            def run(argv, **kw):
                if argv[1:2] == ["run"]:
                    root = argv[argv.index("--root") + 1]
                    for path in ("/proc/asound", "/dev/snd"):
                        link = os.path.join(root, path.lstrip("/"))
                        seen[path] = os.readlink(link) if os.path.islink(link) else None
                return types.SimpleNamespace(returncode=1, stdout="", stderr="stop after compile")
            with mock.patch.object(up.collect, "Identity", return_value=ident), \
                    mock.patch.object(up, "interface_mode", return_value=("dual", "AppleJ704")), \
                    mock.patch.object(up, "acquire", return_value=({}, {"route": 0, "source": "test"})), \
                    mock.patch.object(up, "digest", return_value="d"), \
                    mock.patch.object(up.collect, "write_bundle", lambda b, p: os.makedirs(p, exist_ok=True)), \
                    mock.patch.object(up, "tool", lambda n: "/x/" + n), \
                    mock.patch.object(up, "run", run), \
                    mock.patch.object(up, "say", lambda m: None):
                up.cmd_check(a)
        self.assertEqual(seen, {"/proc/asound": "/proc/asound", "/dev/snd": "/dev/snd"})


class RunRechecksTheLiveState(unittest.TestCase):
    """'run' on a Mac switched on record says "nothing to do" only while v2
    really holds the speakers in this boot (or at boot, where v2's own unit
    starts it); otherwise it switches again instead of leaving the speakers
    at the floor."""

    def setUp(self):
        import types
        from aurora_speaker_upgrade import upgrade as up
        self.up, self.types = up, types
        self.notices = [("old", "left from an earlier run")]

    def run_with(self, at_boot, owns, down=False, mode="dual"):
        import json, contextlib, io
        from unittest import mock
        up, types = self.up, self.types
        manifest = {"unit_id": "U1", "aid": "AID9", "macos_build": "25C56"}
        store = types.SimpleNamespace(state=lambda: {"switched": True, "route": 0}, interface="/x/interface",
                                      read_bundle=lambda: {up.audio_tuning.MANIFEST: json.dumps(manifest)})
        acquired = []
        with mock.patch.object(up, "Store", return_value=store), \
                mock.patch.object(up.collect, "Identity", return_value=types.SimpleNamespace(unit="U1", matches_dt=lambda: True)), \
                mock.patch.object(up, "interface_mode", return_value=(mode, "AppleJ316")), \
                mock.patch.object(up, "card_identity", return_value="AppleJ316"), \
                mock.patch.object(up, "v2_did_not_start", return_value=down, create=True), \
                mock.patch.object(up, "clear_notice", lambda path=None: self.notices.clear()), \
                mock.patch.object(up, "write_notice", lambda text, path=None: self.notices.append((path, text))), \
                mock.patch.object(up, "read_text", return_value="v2\n"), \
                mock.patch.object(up, "v2_owns_speakers", return_value=owns), \
                mock.patch.object(up, "acquire", side_effect=lambda *x: acquired.append(1) or (_ for _ in ()).throw(up.Retry("stop here"))):
            a = types.SimpleNamespace(store="/x", adt=None, at_boot=at_boot)
            with contextlib.redirect_stderr(io.StringIO()):
                try:
                    rc = up._cmd_run(a)
                except up.Retry:
                    rc = "switching"
        return rc, acquired

    def test_nothing_to_do_while_v2_holds_them(self):
        self.assertEqual(self.run_with(False, True), (self.up.EXIT_OK, []))

    def test_switches_again_when_v2_does_not_hold_them(self):
        self.assertEqual(self.run_with(False, False), ("switching", [1]))

    def test_at_boot_trusts_the_record(self):
        self.assertEqual(self.run_with(True, False), (self.up.EXIT_OK, []))
        self.assertEqual(self.notices, [])

    def test_at_boot_says_so_when_v2_did_not_start(self):
        self.notices.clear()
        self.assertEqual(self.run_with(True, False, down=True), (self.up.EXIT_OK, []))
        self.assertEqual([p for p, _ in self.notices], [None, self.up.DESKTOP_NOTICE])
        for _, text in self.notices:
            self.assertIn("did not start", text)
            self.assertIn("sudo aurora-speaker-upgrade", text)

    def test_at_boot_a_v2_only_kernel_gets_no_notice(self):
        self.assertEqual(self.run_with(True, False, down=True, mode="v2-only"), (self.up.EXIT_OK, []))
        self.assertEqual(self.notices, [])

    def did_not_start(self, *states, provision="result=pass", starts=True):
        """v2_did_not_start() for the supervisor's (ActiveState, Job) at each look."""
        import tempfile
        from unittest import mock
        up, looks, now = self.up, list(states), [0.0]

        def systemctl(*args):
            state, job = looks.pop(0) if len(looks) > 1 else looks[0]
            return self.types.SimpleNamespace(returncode=0, stdout=f"ActiveState={state}\nJob={job}\n")

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "provision.bind"), "w") as f:
                f.write(f"{provision}\nboard=j316s\n")
            with mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"), \
                    mock.patch.object(up, "systemctl", systemctl), mock.patch.object(up, "STATE_V2", d), \
                    mock.patch.object(up, "starts_at_boot", return_value=starts):
                return up.v2_did_not_start(sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0])

    def test_down_only_once_no_start_is_under_way(self):
        self.assertTrue(self.did_not_start(("inactive", 0)))
        self.assertTrue(self.did_not_start(("inactive", 41), ("activating", 41), ("failed", 0)))
        self.assertFalse(self.did_not_start(("inactive", 41), ("activating", 41), ("active", 0)))
        self.assertFalse(self.did_not_start(("inactive", 41)))  # still queued at the end of the wait

    def test_not_down_when_it_waits_for_a_login_or_is_switched_off(self):
        self.assertFalse(self.did_not_start(("inactive", 0), provision="result=deferred"))
        self.assertFalse(self.did_not_start(("inactive", 0), starts=False))



class BootMigrationNeedsPlaybackRows(unittest.TestCase):
    """The boot unit moves a speaker to v2 only when protected playback rows
    (loud step and thermal ramp) are on record for its AID; a silent
    self-check pass alone does not move it. By hand, `run` still switches."""

    def setUp(self):
        import tempfile, types
        from aurora_speaker_upgrade import upgrade as up
        self.up, self.types = up, types
        self.dir = tempfile.mkdtemp(prefix="sgup-rows-")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def gate_file(self, record, covers=("loud-step", "thermal-ramp")):
        p = os.path.join(self.dir, "gate.json")
        with open(p, "w") as f:
            f.write(record if isinstance(record, str) else
                    json.dumps({"playback_covers": list(covers), "playback_rows": record}))
        return p

    def row(self, covers, evidence="lab row"):
        return {"date": "2026-11-23", "board": "j000", "what": "w", "covers": covers, "evidence": evidence}

    def test_proof_needs_every_cover_and_evidence(self):
        up = self.up
        both = self.row(["loud-step", "thermal-ramp"])
        cases = [
            ({"AID7": [both]}, [both]),
            ({"AID7": [self.row(["loud-step"]), self.row(["thermal-ramp"])]}, 2),
            ({"AID7": [self.row(["loud-step"])]}, []),
            ({"AID7": [self.row(["loud-step", "thermal-ramp"], evidence="")]}, []),
            ({"AID8": [both]}, []),
            ({"AID7": [self.row(["loud-step", "thermal-ramp"], evidence=" ")]}, []),
            ({"AID7": [self.row(["loud-step", "thermal-ramp"], evidence={"x": 1})]}, []),
            ({"AID7": [self.row([{"a": 1}, "loud-step", "thermal-ramp"])]}, []),
            ({"AID7": "yes"}, []),
            (["AID7"], []),
            ("{not json", []),
        ]
        for record, want in cases:
            got = up.playback_proof(7, paths=(self.gate_file(record),))
            if isinstance(want, int):
                self.assertEqual(len(got), want, record)
            else:
                self.assertEqual(got, want, record)
        self.assertEqual(up.playback_proof(7, paths=(self.gate_file({"AID7": [both]}, covers=()),)), [])
        self.assertEqual(up.playback_proof(7, paths=(self.gate_file({"AID7": [both]}, covers=(["x"],)),)), [])
        self.assertEqual(up.playback_proof(7, paths=(os.path.join(self.dir, "missing.json"),)), [])

    def run_with(self, at_boot, proven, switched=False, bundle_unit=None):
        import contextlib, io
        from unittest import mock
        up, types = self.up, self.types
        bundle = {up.audio_tuning.MANIFEST: json.dumps({"unit_id": bundle_unit, "aid": "AID37"})} if bundle_unit else None
        store = types.SimpleNamespace(state=lambda: {"switched": switched}, interface="/x/interface",
                                      read_bundle=lambda: bundle)
        acquired = []
        ident = types.SimpleNamespace(unit="U1", acoustic=37, matches_dt=lambda: True)
        with mock.patch.object(up, "Store", return_value=store), \
                mock.patch.object(up.collect, "Identity", return_value=ident), \
                mock.patch.object(up, "interface_mode", return_value=("v2-only", "AppleJ713")), \
                mock.patch.object(up, "card_identity", return_value="AppleJ713"), \
                mock.patch.object(up, "playback_proof", return_value=[{"evidence": "x"}] if proven else []), \
                mock.patch.object(up, "acquire", side_effect=lambda *x: acquired.append(1) or (_ for _ in ()).throw(up.Retry("stop here"))):
            a = types.SimpleNamespace(store="/x", adt=None, at_boot=at_boot)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                try:
                    rc = up._cmd_run(a)
                except up.Retry:
                    rc = "switching"
        return rc, acquired, err.getvalue()

    def test_boot_leaves_an_unproven_speaker_alone(self):
        rc, acquired, err = self.run_with(True, False)
        self.assertEqual((rc, acquired), (self.up.EXIT_OK, []))
        self.assertIn("AID37: no protected playback row", err)

    def test_a_switched_record_of_another_unit_does_not_skip_the_rule(self):
        # A root file system moved from a switched Mac onto another one.
        rc, acquired, err = self.run_with(True, False, switched=True, bundle_unit="OTHER")
        self.assertEqual((rc, acquired), (self.up.EXIT_OK, []))
        self.assertIn("no protected playback row", err)

    def test_boot_moves_a_proven_speaker(self):
        self.assertEqual(self.run_with(True, True)[:2], ("switching", [1]))

    def test_by_hand_is_not_limited(self):
        self.assertEqual(self.run_with(False, False)[:2], ("switching", [1]))

    def test_a_new_playback_row_retries_a_refusal(self):
        import types
        from unittest import mock
        up, g = self.up, os.path.join(self.dir, "gate.json")
        ident = types.SimpleNamespace(unit="u1")
        with mock.patch.object(up, "GATE", g):
            self.gate_file({})
            k1 = up.refusal_key(ident)
            self.gate_file({"AID37": [self.row(["loud-step", "thermal-ramp"])]})
            self.assertNotEqual(k1, up.refusal_key(ident))

    def test_an_update_of_any_judging_program_retries_a_refusal(self):
        import types
        from unittest import mock
        up, ident = self.up, types.SimpleNamespace(unit="u1")
        libexec, lv2, bin_, own = (os.path.join(self.dir, n) for n in ("libexec", "lv2", "bin", "own"))
        for d in (libexec, os.path.join(lv2, "sgv2.lv2"), bin_, os.path.join(own, "sub")):
            os.makedirs(d)
        files = [os.path.join(libexec, n) for n in ("speakerguardd-provision", "wiring.py", "gen.py", "speakerguardd")]
        files += [os.path.join(lv2, "sgv2.lv2", "libsgv2_lv2.so"), os.path.join(bin_, "aurora-speaker-tuning"),
                  os.path.join(own, "sub", "reader.py")]
        for f in files:
            with open(f, "w") as h:
                h.write("1")
            os.chmod(f, 0o755)
        with mock.patch.multiple(up, LIBEXEC=(libexec,), __file__=os.path.join(own, "upgrade.py")), \
                mock.patch.object(up, "LV2_DIRS", (lv2,), create=True), mock.patch.dict(os.environ, PATH=bin_):
            before = up.refusal_key(ident)
            for f in files:
                with open(f, "w") as h:
                    h.write("2")
                after = up.refusal_key(ident)
                with self.subTest(os.path.basename(f)):
                    self.assertNotEqual(before, after)
                    self.assertEqual(after, up.refusal_key(ident))
                before = after

    def test_reads_the_shipped_gate_data(self):
        # The source tree's gate.json (installed by speakerguardd-v2 as
        # /usr/share/speakerguardd/gate.json): AID44, AID12, AID21, AID37, AID42 and AID49 are proven, AID50 not.
        up = self.up
        paths = up.gate_paths()[1:]
        self.assertTrue(os.path.isfile(paths[0]), paths)
        self.assertTrue(up.playback_proof(44, paths=paths))
        self.assertTrue(up.playback_proof(12, paths=paths))
        self.assertTrue(up.playback_proof(21, paths=paths))
        self.assertTrue(up.playback_proof(37, paths=paths))
        self.assertTrue(up.playback_proof(42, paths=paths))
        self.assertTrue(up.playback_proof(49, paths=paths))
        self.assertEqual(up.playback_proof(50, paths=paths), [])


class DeadAddress(unittest.TestCase):
    """J473, NixOS: IPv6 was up but dead; the first boot's fetch took longer
    than six minutes and said nothing."""

    def setUp(self):
        from aurora_speaker_upgrade import ipsw
        self.ipsw = ipsw
        ipsw._silent.clear()
        self.addCleanup(ipsw._silent.clear)
        # With a proxy in the environment, urllib asks for the proxy's address.
        from unittest import mock
        import urllib.request
        proxies = mock.patch.object(urllib.request, "getproxies", return_value={})
        proxies.start()
        self.addCleanup(proxies.stop)

    def dial(self, dead, addresses=("2001:db8::1", "2001:db8::2", "192.0.2.1")):
        from unittest import mock
        import socket
        tries, made = [], []

        class Socket:
            def __init__(self, *_):
                self.closed, self.timeout = False, None
                made.append(self)

            def settimeout(self, t):
                self.timeout = t

            def connect(self, to):
                tries.append((to[0], self.timeout))
                if to[0] in dead:
                    raise TimeoutError("timed out")

            def close(self):
                self.closed = True
        found = [(socket.AF_INET6 if ":" in x else socket.AF_INET, socket.SOCK_STREAM, 6, "", (x, 443)) for x in addresses]
        said = []
        with mock.patch.object(self.ipsw.socket, "getaddrinfo", return_value=found), \
                mock.patch.object(self.ipsw.socket, "socket", Socket):
            try:
                s = self.ipsw.connect(("apple.example", 443), 60, tell=said.append)
            except OSError as e:
                s = e
        return s, tries, said, made

    def test_a_dead_family_costs_ten_seconds_once(self):
        dead = {"2001:db8::1", "2001:db8::2", "2001:db8::3"}
        s, tries, said, made = self.dial(dead)
        self.assertEqual(tries, [("2001:db8::1", 10), ("192.0.2.1", 10)])
        self.assertEqual(s.timeout, 60)
        self.assertEqual([x.closed for x in made], [True, False])
        self.assertEqual(len(said), 1)
        self.assertIn("2001:db8::1", said[0])
        # The next block goes straight to IPv4, also when the name now gives
        # another IPv6 address (K114s: Apple's does at every lookup).
        self.assertEqual(self.dial(dead, ("2001:db8::3", "192.0.2.2"))[1:3], ([("192.0.2.2", 10)], []))
        # When IPv4 goes away too, IPv6 gets its turn again.
        self.assertEqual([t[0] for t in self.dial({"192.0.2.1"})[1]], ["192.0.2.1", "2001:db8::1"])
        self.assertEqual([t[0] for t in self.dial(set())[1]], ["2001:db8::1"])

    def test_no_address_answers(self):
        s, tries, _, made = self.dial({"192.0.2.1"}, ("192.0.2.1",))
        self.assertIsInstance(s, TimeoutError)
        self.assertEqual(len(tries), 1)
        self.assertTrue(made[0].closed)

    def test_urllib_uses_it(self):
        from unittest import mock
        import urllib.error
        import urllib.request
        self.addCleanup(urllib.request.install_opener, None)
        self.addCleanup(setattr, urllib.request, "HTTPSHandler", urllib.request.HTTPSHandler)
        self.ipsw.use_connect()
        self.ipsw.use_connect()
        with mock.patch.object(self.ipsw, "connect", side_effect=OSError("asked")) as c:
            with self.assertRaisesRegex(urllib.error.URLError, "asked"):
                urllib.request.urlopen("https://apple.example/x", timeout=60)
            self.assertEqual(c.call_args.args[0], ("apple.example", 443))
            # The key request has an opener of its own.
            with mock.patch.object(self.ipsw.aea_ro, "key_url", lambda u: u), \
                    self.assertRaises(self.ipsw.aea_ro.AeaUnavailable):
                self.ipsw.aea_ro.fetch_key("https://wkms-public.apple.com/x")
            self.assertEqual(c.call_args.args[0], ("wkms-public.apple.com", 443))

    def test_the_image_readers_use_it(self):
        # aurora-installer's newer readers open their own connections: a
        # refresh of the vendored copy must not go around connect().
        from unittest import mock
        import urllib.request
        self.addCleanup(urllib.request.install_opener, None)
        self.addCleanup(setattr, urllib.request, "HTTPSHandler", urllib.request.HTTPSHandler)
        self.ipsw.use_connect()
        for reader in (self.ipsw.aea_ro.Ranges, self.ipsw.remotezip.RemoteZip):
            with self.subTest(reader.__name__), \
                    mock.patch.object(self.ipsw, "connect", side_effect=OSError("asked")) as c, \
                    mock.patch.object(self.ipsw.socket, "create_connection", side_effect=OSError("went around it")):
                with self.assertRaisesRegex(Exception, "asked"):
                    reader("https://updates.cdn-apple.com/x.ipsw")
                self.assertEqual(c.call_args.args[0], ("updates.cdn-apple.com", 443))


if __name__ == "__main__":
    unittest.main()


class NoConfirmation(unittest.TestCase):
    """A run switches without a prompt or a flag, from a terminal or not (the
    boot unit); --i-understand-preview is still accepted and changes nothing."""

    def setUp(self):
        import io
        from aurora_speaker_upgrade import upgrade as up
        self.up, self.io = up, io
        self.saved = (up.cmd_run, up.cmd_check, up.cmd_status, up.locked, os.geteuid, sys.stdin)
        self.ran = []
        for name in ("run", "check", "status"):
            setattr(up, f"cmd_{name}", (lambda n: lambda a: self.ran.append(n) or up.EXIT_OK)(name))
        import contextlib
        up.locked = contextlib.nullcontext
        os.geteuid = lambda: 0
        sys.stdin = io.StringIO("")          # not a TTY

    def tearDown(self):
        up = self.up
        up.cmd_run, up.cmd_check, up.cmd_status, up.locked, os.geteuid, sys.stdin = self.saved

    def main(self, *argv):
        import contextlib
        err = self.io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = self.up.main(list(argv) + ["--scratch", "/nonexistent/sgb6-test-scratch"])
        return rc, err.getvalue()

    def test_non_interactive_run_switches(self):
        for argv in (["run"], ["run", "--at-boot"], ["run", "--i-understand-preview"],
                     ["run", "--at-boot", "--i-understand-preview"]):
            self.ran.clear()
            rc, err = self.main(*argv)
            self.assertEqual((rc, self.ran), (self.up.EXIT_OK, ["run"]), argv)
            self.assertNotIn("PREVIEW", err.upper(), argv)

    def test_other_commands_unchanged(self):
        for argv, name in ((["--check"], "check"), (["status"], "status"), (["run", "--no-switch"], "run")):
            self.ran.clear()
            rc, _ = self.main(*argv)
            self.assertEqual((rc, self.ran), (self.up.EXIT_OK, [name]), argv)

    def test_revert_is_refused_and_changes_nothing(self):
        """--revert / --purge went with the older protection: old scripts get
        a clear refusal (exit 1) and nothing runs, root or not."""
        for argv in (["--revert"], ["--revert", "--purge"], ["--purge"], ["revert"]):
            for euid in (0, 1000):
                os.geteuid = lambda e=euid: e
                self.ran.clear()
                rc, err = self.main(*argv)
                self.assertEqual((rc, self.ran), (self.up.EXIT_REFUSED, []), argv)
                self.assertIn("--revert was removed", err)
                self.assertIn("no older one to go back to", err)
                self.assertIn("Nothing changed", err)


class LockLoserKeepsScratch(unittest.TestCase):
    """An invocation refused at the lock leaves the scratch directory to the
    one that holds the lock; the holder still removes it when it is done."""

    def setUp(self):
        import tempfile
        from aurora_speaker_upgrade import upgrade as up
        self.up = up
        self.saved = (up.LOCK, up.cmd_check, os.geteuid)
        self.d = tempfile.mkdtemp()
        up.LOCK = os.path.join(self.d, "lock")
        self.scratch = os.path.join(self.d, "scratch")
        os.geteuid = lambda: 0

    def tearDown(self):
        import shutil
        self.up.LOCK, self.up.cmd_check, os.geteuid = self.saved
        shutil.rmtree(self.d, ignore_errors=True)

    def main(self, *argv):
        with contextlib.redirect_stderr(__import__("io").StringIO()) as err:
            rc = self.up.main(list(argv) + ["--scratch", self.scratch])
        return rc, err.getvalue()

    def test_refused_at_the_lock_keeps_the_holders_scratch(self):
        import fcntl
        up = self.up
        up.cmd_check = lambda a: self.fail("a refused invocation ran its command")
        stage = os.path.join(self.scratch, "scratch-x", "stage-y")
        os.makedirs(stage)
        fd = os.open(up.LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)          # the running invocation
            for cmd in ("check", "run", "collect"):
                argv = [cmd] + (["--out", os.path.join(self.d, "out")] if cmd == "collect" else [])
                rc, err = self.main(*argv)
                self.assertEqual(rc, up.EXIT_RETRY, cmd)
                self.assertIn("another aurora-speaker-upgrade is running", err)
                self.assertTrue(os.path.isdir(stage), cmd)
        finally:
            os.close(fd)

    def test_lock_holder_removes_its_scratch(self):
        up = self.up

        def check(a):
            os.makedirs(os.path.join(a.scratch, "scratch-x"))
            return up.EXIT_OK
        up.cmd_check = check
        rc, _ = self.main("check")
        self.assertEqual(rc, up.EXIT_OK)
        self.assertFalse(os.path.lexists(self.scratch))
