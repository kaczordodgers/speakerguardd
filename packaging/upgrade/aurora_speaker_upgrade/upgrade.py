# SPDX-License-Identifier: MIT
# Copyright (c) 2026 The Aurora Silicon Contributors
"""aurora-speaker-upgrade: put this Mac's speakers on speakerguardd v2,
with this Mac's own tuning.

    aurora-speaker-upgrade [run] [--ipsw URL] [--no-switch]
    aurora-speaker-upgrade --check [--json FILE]                (dry run: /run only, nothing stored or switched)
    aurora-speaker-upgrade status
    aurora-speaker-upgrade collect --out DIR                   (no switch; for checks)
    aurora-speaker-upgrade interface-apply                     (what speakerguardd-gate interface does; kept for scripts)

1. The tuning bundle, the installer's own, built from one source only:
   Apple's restore image of the pinned macOS release (27.2, the speaker
   safety stack's), read by HTTP ranges (ipsw.py). Never from an installed
   macOS, an older bundle or another build; no restore image, no bundle.
   Only this unit's own values come from the Mac (unit.py: the ADT, the
   boot chain's speaker ID, and this unit's installer speaker ID fallback
   when the boot chain lacks one). Short lsm2 presets are filled on Linux
   directly from the pinned restore image's AudioDSP component. Nothing is
   guessed.
2. It is stored root-only in /var/lib/aurora-speaker-upgrade (0700), never
   packaged or sent anywhere.
3. speakerguardd v2 compiles it and its self-check proves it, silently.
4. Only on a pass, the kernel's speaker protection interface switches to v2.
   Any failure switches nothing and starts no older speaker daemon.

speakerguardd v2 is the only speaker protection. This tool never starts,
enables or hands the speakers to an older daemon (speakersafetyd,
speakerguardd 0.1), and never writes the kernel's interface back to the
volume lock ("Speaker Volume Unlock"). `--revert` (and `--purge`) are gone:
there is nothing to go back to. They are refused with that reason, and
nothing changes.
"""
import argparse
import contextlib
import errno
import fcntl
import hashlib
import json
import logging
import os
import pwd
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error

from . import collect, fill_provider, ipsw, lsm2_schema, unit
from .asahi_firmware import aea_ro, apfs_ro
from .asahi_firmware import audio_tuning

log = logging.getLogger("aurora-speaker-upgrade")

STORE = "/var/lib/aurora-speaker-upgrade"
LOCK = "/run/aurora-speaker-upgrade.lock"
SEAT_PENDING = "/run/aurora-speaker-upgrade/seat-pending"
# How often the boot unit starts again in one boot after an unsteady graph.
# Each try stops and starts the user's audio session, so not without end.
UNSTEADY_TRIES = 3
# What the boot unit tells a person who logs in on a terminal (pam_motd reads
# /run/motd.d) while it leaves the speakers at the kernel's floor: why, and
# what to do. Gone after a switch, and with every reboot (/run).
NOTICE = "/run/motd.d/50-aurora-speakers.motd"
# The same for a person who only sees the desktop: speakerguardd-session's
# `notice` shows this text at the login. Only where nothing goes on by itself.
DESKTOP_NOTICE = "/run/aurora-speaker-notice"
EXIT_NO_SEAT = 2
PROVISION_CONF = "/etc/speakerguardd/provision.conf"
PARAMS = "/var/lib/speakerguardd/params.bin"
V2_CONF = "/etc/speakerguardd/speakerguardd.conf"
STATE_V2 = "/var/lib/speakerguardd"
LIBEXEC = ("/usr/libexec/speakerguardd-v2", "/usr/libexec/speakerguardd")
# Where distributions install speakerguardd v2's LV2 plugin.
LV2_DIRS = ("/usr/lib64/lv2", "/usr/lib/lv2", "/run/current-system/sw/lib/lv2")
PLUGIN = "sgv2.lv2/libsgv2_lv2.so"
INTERFACE_CTL = "Speaker Protection Interface"
IF_V2, IF_UNLOCK = "Speaker Protection", "Speaker Volume Unlock"
V2_UNITS = ("speakerguardd-v2.service", "speakerguardd.service")
GRANT_WAIT_S = 30
# How long a boot run waits for v2's own start: after a kernel change its
# switch test runs first (speakerguardd-switchtest, at most 120 s).
V2_START_WAIT_S = 150
# The seat user's audio session stops before the kernel's speaker interface
# switches and starts after it (speakerguardd-provision session-stop,
# session-start). A session left running across the switch keeps starting
# the speaker PCM the new interface refuses (EPERM): PipeWire raises a node
# error for each refused start, and on a loaded host WirePlumber then
# outlived its 90 s stop timeout, longer than the old 60 s restart bound.
# Provisioning's stop is bounded (15 s grace, SIGKILL, 10 s, 15 s slack);
# these limits are above its worst case.
SESSION_STOP_LIMIT_S = 15 + 10 + 15 + 30
# the graph unit (TimeoutStartSec=180) and the units' start wait (30 s)
SESSION_START_LIMIT_S = 180 + 30 + 30
PARITY = ("/usr/share/speakerguardd/parity.json",)
# speakerguardd v2's gate data: its playback_rows record the protected
# playback rows, by speaker (the tuning's AID): sound played through v2's
# protection on that speaker, measured with V/I sense and the Mac's own
# microphone. The boot unit moves a speaker to v2 only when its rows cover
# every item of the record's playback_covers; a silent self-check alone is not
# playback evidence. `run` by hand is not limited by it.
GATE = "/usr/share/speakerguardd/gate.json"
MARK = "# aurora-speaker-upgrade: the bundle collected for this Mac"

EXIT_OK, EXIT_REFUSED, EXIT_RETRY, EXIT_ERROR = 0, 1, 2, 3
# --at-boot only: the restore image was not reachable, seat0 changed hands
# during the switch, or the audio graph was not steady. The boot unit starts
# again after a while on this one (RestartForceExitStatus).
EXIT_AGAIN = 4
# What a refusal leaves: never an older speaker daemon.
NO_SWITCH = ("nothing switched; no older speaker daemon is started (where speakerguardd v2 does not run, the kernel's "
             "own limit holds the speakers)")
AMP_FAULT = f"speakerguardd v2 reported an amplifier fault: {NO_SWITCH}"
REVERT_GONE = ("--revert was removed: speakerguardd v2 is the only speaker protection, so there is no older one to go "
               "back to. Nothing changed. To stop v2 now: systemctl stop speakerguardd-v2 (speakerguardd upstream); "
               "the kernel's own limit then holds the speakers")


class Refused(Exception):
    """No switch; no older speaker daemon is started."""


class AmpFault(Refused):
    """speakerguardd v2 reported an amplifier fault in this start: a refusal
    whatever else went wrong, also when seat0's session changed meanwhile."""


class Retry(Exception):
    """Cannot run now; nothing changed."""


class Unreachable(Retry):
    """The pinned restore image could not be read now (no network yet, DNS,
    a timeout, a server error): a boot run waits a while for it."""


class NoDecoder(Retry):
    """liblzfse is not installed, so the restore image cannot be read. That
    is about the installed packages and not about this Mac: no refusal is
    recorded, and the first boot with it goes on."""


class NoSeatUser(Retry):
    """No regular user exists or has logged in on seat0 yet (first-run setup
    wizard or a multi-user Mac before the first login). The boot unit leaves
    the speakers at the floor without writing refused.json and retries on the
    first seat0 login."""


class SeatMoved(Retry):
    """The switch failed while seat0 changed hands (the first-run wizard's
    session ended and the new user logged in): the failure says nothing about
    this Mac. No refusal is recorded and the boot unit runs again."""


class GraphUnsteady(Retry):
    """The audio graph was not steady, before v2 started or under the live
    check, and the second look did not clear it. That says nothing lasting
    about this Mac: no refusal is recorded. `again`: the boot unit runs the
    switch again in this boot (unsteady_again)."""
    again = False


def say(msg):
    print(f"aurora-speaker-upgrade: {msg}", file=sys.stderr, flush=True)


# --- the store -------------------------------------------------------------

class Store:
    def __init__(self, root=STORE):
        self.root = root
        self.bundle = os.path.join(root, "bundle")
        self.state_path = os.path.join(root, "state.json")
        self.interface = os.path.join(root, "interface")

    def ensure(self):
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        os.chmod(self.root, 0o700)
        st = os.lstat(self.root)
        if st.st_uid != 0 and os.geteuid() == 0:
            raise Refused(f"{self.root} is not owned by root")

    def state(self):
        try:
            with open(self.state_path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def save(self, state):
        tmp = self.state_path + ".new"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(state, f, indent=2, sort_keys=True)
            f.write("\n")
        os.rename(tmp, self.state_path)

    def put_bundle(self, bundle):
        new = self.bundle + ".new"
        collect.rmtree(new)
        collect.write_bundle(bundle, new)
        old = self.bundle + ".old"
        # After an interrupted swap, .old can be the only previous bundle.
        if os.path.lexists(self.bundle):
            collect.rmtree(old)
            os.rename(self.bundle, old)
        try:
            os.rename(new, self.bundle)
        except OSError:
            if os.path.lexists(old):
                os.rename(old, self.bundle)
            raise
        collect.rmtree(old)

    def read_bundle(self):
        if not os.path.isfile(os.path.join(self.bundle, audio_tuning.MANIFEST)):
            return None
        c = audio_tuning.AudioTuningFWCollection.__new__(audio_tuning.AudioTuningFWCollection)
        c.fwfiles, c.bundle = [], {}
        try:
            c.update(self.bundle)
        except Exception:
            return None
        return c.bundle or None


def digest(bundle):
    import hashlib
    return hashlib.sha256(bundle[audio_tuning.MANIFEST]).hexdigest()


# --- acquisition -------------------------------------------------------------

def speaker_id_source(identity, chosen=collect.CHOSEN_SPID, dirs=collect.INSTALLER_BUNDLES):
    """(speaker ID or None, known?, where from): unit.speaker_id."""
    return unit.speaker_id(identity, chosen, dirs)


def from_ipsw(identity, a, spid, known, scratch):
    """(bundle, provenance, AudioDSP SHA-256) from the pinned restore image."""
    # Reaching Apple is not an answer: no network (a laptop whose Wi-Fi
    # connects only after login), a timeout or a server error is Retry, which
    # leaves no refusal record, so the next boot tries again.
    if not aea_ro.have_lzfse():
        raise NoDecoder("the pinned restore image is LZFSE-compressed and liblzfse is not installed "
                        "(install the lzfse package)")
    provider = getattr(a, "fill_provider", None)
    ipsw.use_connect(say)
    say("reading this Mac's speaker tuning from Apple's restore image")
    try:
        vol, rng, build, url = ipsw.open_system(identity.board, url=a.ipsw)
    except ipsw.IpswUnavailable as e:
        raise Unreachable(f"the pinned restore image cannot be read now: {e}") from None
    except ipsw.IpswError as e:
        raise collect.CollectError(str(e)) from None
    say(f"macOS {build} restore image ({url.rsplit('/', 1)[-1]}), by ranges")
    st = tempfile.mkdtemp(prefix="stage-", dir=scratch)
    try:
        collect.stage(vol, identity.acoustic, st)
    except aea_ro.AeaUnavailable as e:
        raise Unreachable(f"the pinned restore image cannot be read now: {e}") from None
    except OSError as e:
        if local_failure(e):
            raise Retry(f"staging the restore image's files failed on this Mac: {e}") from None
        raise Unreachable(f"the pinned restore image cannot be read now: {e}") from None
    except (aea_ro.AeaError, apfs_ro.ApfsError) as e:
        raise collect.CollectError(f"macOS {build} restore image: {e}") from None
    b, sysbuild = collect.collect(st, identity, spid, known)
    if sysbuild != build:
        raise collect.CollectError(f"the restore image's System volume is macOS {sysbuild}, not {build}")
    component = collect.component_sha256(st)
    prov = {"source": url.rsplit("/", 1)[-1], "macos_build": sysbuild}
    if collect.lsm2_fill.needs_fill(b):
        try:
            derived = fill_provider.derive(b, collect.audiodsp_path(st), component, provider=provider)
        except fill_provider.FillError as e:
            raise collect.CollectError(f"Linux lsm2 fill derivation failed: {e}") from None
        if derived is not None:
            b = collect.attach_fill(b, derived, component)
            active = fill_provider.default_provider() if provider is None else provider
            prov["lsm2_fill_from"] = getattr(active, "name", "ipsw")
    say(f"{rng.fetched >> 20} MiB fetched from Apple")
    return b, prov, component


def require_fill(b, fill_from=None):
    """Verify short lsm2 presets carry their IPSW-derived fill; refuse without
    reading any macOS or installer readback."""
    m = json.loads(b[audio_tuning.MANIFEST])
    if not collect.lsm2_fill.needs_fill(b) or m.get("lsm2_param_fill") is not None:
        return b, fill_from
    raise Refused(f"{m.get('aid')} has short lsm2 presets and no IPSW lsm2 parameter fill was derived "
                  f"from the pinned macOS {m.get('macos_build')} restore image. The speakers stay as they are")


# A write or open failing on this Mac (the staging directory on /run is full,
# read-only or not ours) is no network outage: retrying it for minutes only
# repeats it.
LOCAL_ERRNOS = frozenset({errno.ENOSPC, errno.EDQUOT, errno.EROFS, errno.EACCES, errno.EPERM,
                          errno.EMFILE, errno.ENFILE, errno.ENOMEM})


def local_failure(e):
    """Whether an OSError from staging is this Mac's own (not the network)."""
    return not isinstance(e, urllib.error.URLError) and e.errno in LOCAL_ERRNOS


def acquire_waiting(identity, a, wait, sleep=time.sleep, clock=time.monotonic):
    """acquire(), starting a new attempt every 5 s while the pinned restore
    image cannot be reached, as long as the attempt starts within `wait`
    seconds (the last attempt itself is bounded by the reader's HTTP
    timeouts, not by `wait`). Anything else (a refusal, a
    retry for another reason) is passed on at once."""
    deadline = clock() + wait
    told = False
    while True:
        try:
            return acquire(identity, a)
        except Unreachable as e:
            if clock() + 5 > deadline:
                raise
            if not told:
                say(f"waiting up to {wait} s for the network ({e})")
                told = True
            sleep(5)
            if clock() > deadline:
                # A late wake (a suspend, a loaded boot) starts no attempt
                # after the budget.
                raise


def acquire(identity, a):
    """(bundle, provenance) from the pinned restore image, or Refused."""
    spid, known, spid_from = speaker_id_source(identity, a.chosen, a.installer_dirs)
    os.makedirs(a.scratch, mode=0o700, exist_ok=True)
    scratch = tempfile.mkdtemp(prefix="scratch-", dir=a.scratch)
    try:
        try:
            b, prov, component = from_ipsw(identity, a, spid, known, scratch)
        except collect.CollectError as e:
            raise Refused(f"no speaker tuning for this Mac: {e}") from None
    finally:
        collect.rmtree(scratch)
    try:
        b, dropped = collect.for_this_reader(b)
    except collect.CollectError as e:
        raise Refused(str(e)) from None
    if dropped:
        say(f"the bundle carries {', '.join(dropped)}, which this speakerguardd does not read yet; "
            "it is stored without it")
    b, fill_from = require_fill(b, fill_from=prov.get("lsm2_fill_from"))
    m = json.loads(b[audio_tuning.MANIFEST])
    if m.get("unit_id") != identity.unit:
        raise Refused("the bundle does not name this unit")
    prov.update(speaker_id=m.get("speaker_id"), speaker_id_from=spid_from, aid=m.get("aid"),
                macos_build=m.get("macos_build"), lsm2_fill_from=fill_from)
    say(f"tuning {m.get('aid')} from macOS {m.get('macos_build')} ({prov['source']})")
    return b, prov


def collect_key(identity, a):
    """What a collected bundle depends on: this unit's own values, this tool's
    code and the restore image pin. The same key means a new collection would
    give the bundle already stored."""
    h = hashlib.sha256()
    h.update(repr((sorted(vars(identity).items()),
                   speaker_id_source(identity, getattr(a, "chosen", collect.CHOSEN_SPID),
                                     getattr(a, "installer_dirs", collect.INSTALLER_BUNDLES)))).encode())
    here = os.path.dirname(os.path.abspath(__file__))
    for p in own_code() + [ipsw.CATALOG]:
        h.update(f"\0{os.path.relpath(p, here)}\0".encode())
        try:
            with open(p, "rb") as f:
                h.update(hashlib.sha256(f.read()).digest())
        except OSError:
            h.update(b"-")
    return h.hexdigest()


# What acquire() says about a bundle, as the store's state keeps it.
PROVENANCE = ("source", "macos_build", "speaker_id", "speaker_id_from", "aid", "lsm2_fill_from")


def stored_tuning(identity, a, state, have, key):
    """(bundle, provenance) an earlier run stored for this unit, when a new
    collection would give the same one; None otherwise. read_bundle() checked
    every file against the manifest, and the digest binds the manifest."""
    if not have or a.force or a.ipsw or state.get("collect_key") != key or state.get("digest") != digest(have):
        return None
    if json.loads(have[audio_tuning.MANIFEST]).get("unit_id") != identity.unit:
        return None
    return have, {k: state[k] for k in PROVENANCE if k in state}


# --- speakerguardd v2 --------------------------------------------------------

def tool(name):
    for d in LIBEXEC:
        p = os.path.join(d, name)
        if os.access(p, os.X_OK):
            return p
    return None


def run(argv, **kw):
    log.info("+ " + " ".join(argv))
    return subprocess.run(argv, capture_output=True, text=True, **kw)


# This tool runs with umask 077 (its store is root only). speakerguardd v2's
# own programs are written for their units' umask 022: run under 077 in the
# same boot as a switch, provisioning made /run/speakerguardd-graph and its
# subdirectories 0700, so the seat user's session could not read the graph
# state or the generated configuration, the session helper was skipped, and
# the supervisor never granted until a reboot (RC8 E2E B4, M1 Pro + M2).
V2_UMASK = 0o022


def run_v2(argv, **kw):
    return run(argv, umask=V2_UMASK, **kw)


def provision_conf_with(text, path):
    lines = [l for l in (text or "").splitlines() if not l.startswith("SGV2_BUNDLE=") and l != MARK]
    return "\n".join(lines + [MARK, f"SGV2_BUNDLE={path}"]) + "\n"


def make_parents(path, mode=0o755):
    """The directories above a file this tool writes outside its store, at
    `mode` whatever this tool's umask 077. /etc/speakerguardd made here (the
    switch writes provision.conf before v2 ever provisioned) came out 0700,
    and v2's speakerguardd.conf in it was then unreadable for the seat user's
    session: no speaker graph, no sound (J815)."""
    d = os.path.dirname(path)
    missing = []
    while d and not os.path.isdir(d):
        missing.append(d)
        d = os.path.dirname(d)
    for d in reversed(missing):
        os.makedirs(d, exist_ok=True)
        os.chmod(d, mode)


def write_file(path, text, mode=0o644):
    make_parents(path)
    tmp = path + ".aurora-speaker-upgrade.new"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.rename(tmp, path)


def read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None


def gate_paths():
    """The installed gate data, then the source tree's (tests, a checkout)."""
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return (GATE, os.path.join(here, "session", "gate.json"))


def playback_proof(acoustic, paths=None):
    """The recorded protected playback rows for speaker AID<acoustic>, or []
    unless those with evidence together cover the record's playback_covers
    (speakerguardd's gen.playback_rows). A record that cannot be read
    proves nothing."""
    for p in paths or gate_paths():
        try:
            with open(p) as f:
                gate = json.load(f)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            return []
        if not isinstance(gate, dict):
            return []
        covers, record = gate.get("playback_covers"), gate.get("playback_rows")
        if not isinstance(covers, list) or not covers or not isinstance(record, dict):
            return []
        rows = record.get(f"AID{acoustic}")
        if not all(isinstance(c, str) for c in covers):
            return []
        rows = [r for r in rows if isinstance(r, dict) and isinstance(r.get("evidence"), str) and r["evidence"].strip()
                and isinstance(r.get("covers"), list) and all(isinstance(c, str) for c in r["covers"])] \
            if isinstance(rows, list) else []
        return rows if {c for r in rows for c in r["covers"]} >= set(covers) else []
    return []


def mark_seat_pending(path=None, switching=None):
    """Record that this boot's upgrade deferred until the first seat0 login.
    Lives in /run (root-only 0700/0600) so it clears automatically on reboot.
    `switching`: the seat user this run switches for now. seat0 changes again
    while it runs (the first-run wizard's session ends a few seconds after
    the login), and speakerguardd-seat leaves a run for the same user alone."""
    path = path or SEAT_PENDING
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(time.strftime("%Y-%m-%dT%H:%M:%S%z") + "\n")
        if switching:
            f.write(f"switching={switching}\n")
    os.rename(tmp, path)


def write_notice(text, path=None):
    """The login notice (world-readable, never fatal: a notice that cannot be
    written changes nothing about the speakers)."""
    path = path or NOTICE
    with contextlib.suppress(OSError):
        d = os.path.dirname(path)
        if not os.path.isdir(d):
            # The tool's umask is 077; pam_motd's readers need 0755.
            os.makedirs(d, exist_ok=True)
            os.chmod(d, 0o755)
        tmp = path + ".new"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w") as f:
            f.write(text.rstrip("\n") + "\n")
        os.chmod(tmp, 0o644)
        os.rename(tmp, path)


def clear_notice(path=None):
    for p in (path or NOTICE, DESKTOP_NOTICE):
        with contextlib.suppress(OSError):
            os.unlink(p)


def floor_notice(a, mode, why, next_step, desktop=None):
    """The login notice for a boot run that leaves the speakers at the floor.
    Only on a dual kernel: there nothing but this switch puts them on v2. On a
    v2-only kernel v2's own gate may still run them from the installer's
    bundle, so a notice could be wrong. `desktop`: the text for the desktop,
    where the user has to act."""
    if not getattr(a, "at_boot", False) or mode != "dual":
        return
    write_notice(f"Built-in speakers are muted: {why}\n  {next_step}\n"
                 "  Details: sudo aurora-speaker-upgrade status; journalctl -b -u aurora-speaker-upgrade",
                 getattr(a, "notice", None))
    if desktop:
        write_notice(desktop, DESKTOP_NOTICE)


def boot_mode():
    """interface_mode()'s answer for a notice; None when it cannot tell."""
    try:
        return interface_mode()[0]
    except Exception:  # noqa: BLE001 - a notice never fails the run
        return None


def clear_seat_pending(path=None):
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path or SEAT_PENDING)


def note_switching(a):
    """In a boot run that a login may restart (the marker is there): name the
    seat user it runs for."""
    path = getattr(a, "seat_pending", None) or SEAT_PENDING
    if getattr(a, "at_boot", False) and os.path.lexists(path):
        mark_seat_pending(path, seat0_user())


def unsteady_again(a):
    """Whether the boot unit tries once more after an unsteady graph, counted
    in /run. A login's quick restarts of the audio session can use up rtkit's
    budget: PipeWire then has no real-time priority until it starts again
    later (speakerguardd#493)."""
    if not getattr(a, "at_boot", False):
        return False
    path = os.path.join(os.path.dirname(getattr(a, "seat_pending", None) or SEAT_PENDING), "unsteady-tries")
    try:
        tries = int(read_text(path) or 0)
    except (OSError, ValueError):
        tries = UNSTEADY_TRIES
    if tries >= UNSTEADY_TRIES:
        return False
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        write_file(path, f"{tries + 1}\n", 0o600)
    except OSError:
        return False  # without a count there is no end to it
    return True


def _uid_range(path="/etc/login.defs"):
    lo, hi = 1000, 60000
    try:
        with open(path) as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] in ("UID_MIN", "UID_MAX") and p[1].isdigit():
                    if p[0] == "UID_MIN":
                        lo = int(p[1])
                    else:
                        hi = int(p[1])
    except OSError:
        pass
    return lo, hi


def seat0_session():
    """(id, user name, class) of seat0's active session, or None."""
    try:
        sid = subprocess.run(
            ["loginctl", "show-seat", "seat0", "--property=ActiveSession", "--value"],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        if not sid:
            return None
        out = subprocess.run(
            ["loginctl", "show-session", sid, "--property=Name", "--property=Class"],
            capture_output=True, text=True, timeout=10,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    props = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    return sid, props.get("Name", ""), props.get("Class", "")


def seat0_user(etc="/etc"):
    """The regular user of seat0's active session, or None (no session, a
    greeter, no logind). Matches speakerguardd-provision's seat0_user()."""
    session = seat0_session()
    if session is None or session[2] != "user":
        return None
    try:
        pw = pwd.getpwnam(session[1])
    except (KeyError, TypeError):
        return None
    lo, hi = _uid_range(os.path.join(etc, "login.defs"))
    if not (lo <= pw.pw_uid <= hi) or os.path.basename(pw.pw_shell or "") in ("nologin", "false"):
        return None
    return pw.pw_name


def _only_no_seat_reason(stderr):
    """Provisioning older than EXIT_NO_SEAT exits 1 for a missing seat user
    and lists it as its only reason ("  - no seat user: ..."). Current
    provisioning exits 1 only when the missing seat user comes with another
    reason, which is a refusal, not a retry: it lists two or more."""
    reasons = [l.split("  - ", 1)[1] for l in stderr.splitlines() if "  - " in l]
    return len(reasons) == 1 and reasons[0].startswith("no seat user:")


def provision(store, a):
    p = tool("speakerguardd-provision")
    if not p:
        raise Refused("speakerguardd v2 is not installed (no speakerguardd-provision)")
    r = run_v2([p, "run"] + (["--force"] if a.force else []))
    sys.stderr.write(r.stderr[-2000:])
    if r.returncode == EXIT_NO_SEAT or (r.returncode == 1 and _only_no_seat_reason(r.stderr)):
        raise NoSeatUser(
            "no seat user yet (the first login on seat0 retries this switch): "
            "the speakers stay at the kernel's floor until then")
    if r.returncode != 0:
        raise Refused(f"speakerguardd v2 could not compile this Mac's tuning (exit {r.returncode})")


def v2_tuning_args(conf=None):
    """The tuning source the units pass the self-check (SGV2_TUNING)."""
    with contextlib.suppress(OSError):
        with open(conf or V2_CONF) as f:
            for line in f:
                if line.startswith("SGV2_TUNING="):
                    return shlex.split(line.split("=", 1)[1])
    return []


def _cannot_reason(path):
    """The cannot-run step's own detail from `speakerguardd-selfcheck verify --json`."""
    try:
        steps = json.loads(read_text(path) or "{}").get("steps", [])
    except ValueError:
        return None
    for st in steps:
        if isinstance(st, dict) and st.get("result") == "cannot-run" and st.get("detail"):
            name = st.get("name")
            return f"{name}: {st['detail']}" if name else st["detail"]
    return None


def _only_graph_refused(path):
    """Whether verify's audio graph step alone refused: its other steps
    (kernel, hardware, tuning) come first and passed."""
    try:
        steps = json.loads(read_text(path) or "{}").get("steps", [])
    except ValueError:
        return False
    return [st.get("name") for st in steps if isinstance(st, dict) and st.get("result") != "pass"] == ["graph"]


def selfcheck(a, mode=None, sleep=time.sleep):
    """SGFIX's verify: 0 pass, 1 refused, 2 cannot run, 3 error. Until
    `verify` exists: a passing record for this kernel and blob, else a full
    `run`. On a dual kernel the hardware record of this kernel is made
    first (`run --switch-interface`: reused at once when it is bound
    already), with the speakers on the v2 lease, so verify has it. On a
    v2-only kernel the record is made when `check` finds no passing record
    for this kernel and blob yet (a fresh install's first login, or a new
    blob). True when verify left its live pilots to selfcheck_live."""
    p = tool("speakerguardd-selfcheck")
    if not p:
        raise Refused("speakerguardd v2 is not installed (no speakerguardd-selfcheck)")
    js = os.path.join(a.scratch, "selfcheck.json")
    os.makedirs(a.scratch, mode=0o700, exist_ok=True)
    h = run([p, "--help"])
    help_text = h.stdout + h.stderr
    has_verify = bool(re.search(r"\bverify\b", help_text))
    if mode == "dual" and "--switch-interface" in help_text:
        r = run_v2([p, "run", "--switch-interface", "--params", PARAMS, "--", *v2_tuning_args()])
        sys.stderr.write(r.stderr[-3000:])
        if r.returncode != 0:
            raise Refused(f"the silent hardware self-check failed on this kernel (exit {r.returncode}): "
                          f"{NO_SWITCH}")
        # The boot did not prepare v2 on a Mac that was not switched yet (the
        # gate started nothing), and a refusal may have removed the graph:
        # generate it from the record just made and bring the session onto
        # it (as speakerguardd-selfcheck.service's ExecStartPost does at
        # boot), so verify's graph step sees it. The session stopped before
        # the switch (session_stop) starts on it.
        graph_activate()
        session_start()
    elif mode == "v2-only" and has_verify:
        # On a v2-only kernel a fresh install's first login (or a new blob)
        # has no bound hardware record yet: run the silent hardware check
        # first (stopping the seat session and any running v2 so nothing
        # holds the PCMs or "Speaker Protection"), then activate the graph
        # before verify. If a passing record already matches this kernel and
        # blob, leave the running session and v2 alone and only ensure this
        # boot's graph is generated.
        if run_v2([p, "check", "--params", PARAMS]).returncode != 0:
            try:
                session_stop()
                systemctl("stop", v2_unit())
                r = run_v2([p, "run", "--params", PARAMS, "--", *v2_tuning_args()])
                sys.stderr.write(r.stderr[-3000:])
                if r.returncode != 0:
                    raise Refused(f"the silent hardware self-check failed on this kernel (exit {r.returncode}): "
                                  f"{NO_SWITCH}")
                graph_activate()
            finally:
                session_start()
        else:
            graph_activate()
    early = False
    if has_verify:
        # speakerguardd v2 starts only after this check.
        early = "--before-start" in help_text
        argv = [p, "verify", "--params", PARAMS, "--json", js] + (["--before-start"] if early else [])
        with contextlib.suppress(FileNotFoundError):
            os.unlink(js)
        r = run_v2(argv)
        if early and r.returncode == 1 and _only_graph_refused(js):
            # The session has just started, often in the middle of a login:
            # its graph may still be loading.
            sys.stderr.write(r.stderr[-3000:])
            say(f"the speaker graph was not steady yet; checking once more in {LIVE_AGAIN_S} s")
            sleep(LIVE_AGAIN_S)
            os.unlink(js)
            r = run_v2(argv)
            if r.returncode == 1 and _only_graph_refused(js):
                sys.stderr.write(r.stderr[-3000:])
                raise GraphUnsteady("the speaker graph was not steady before speakerguardd v2 started, twice: "
                                    f"{NO_SWITCH}; try again later")
        code = r.returncode
    else:
        r = run_v2([p, "check", "--params", PARAMS])
        code = r.returncode
        if code != 0:
            r = run_v2([p, "run", "--params", PARAMS])
            code = 0 if r.returncode == 0 else 1
    sys.stderr.write(r.stderr[-3000:])
    if code == 0:
        return early
    if code == 2:
        why = _cannot_reason(js)
        if why:
            raise Retry(f"the self-check cannot run now ({why}): try again later")
        raise Retry("the self-check cannot run now (a session holds the speakers, or no card): try again later")
    raise Refused(f"the speaker self-check refused this Mac (exit {code}): {NO_SWITCH}")


# A login's own load can stall the audio graph while the pilots play.
LIVE_AGAIN_S = 10


def selfcheck_live(a, sleep=time.sleep):
    """The whole verify, once v2 runs. True when it played its silent pilots
    (it plays none without a user session). A graph that stalled under the
    pilots gets a second look, which must play them too: a look that played
    nothing cannot clear one that refused. Otherwise the switch does not go
    through, but as GraphUnsteady and not as a refusal of this Mac."""
    js = os.path.join(a.scratch, "selfcheck.json")
    for again in (True, False):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(js)
        r = run_v2([tool("speakerguardd-selfcheck"), "verify", "--params", PARAMS, "--json", js])
        sys.stderr.write(r.stderr[-3000:])
        if r.returncode != 1 or not _only_graph_refused(js):
            break
        if not again:
            raise GraphUnsteady("the speaker graph was not steady under the running speakerguardd v2, twice: "
                                f"{NO_SWITCH}; try again later")
        say(f"the speaker graph was not steady yet; checking once more in {LIVE_AGAIN_S} s")
        sleep(LIVE_AGAIN_S)
    if r.returncode == 2:
        why = _cannot_reason(js)
        if why:
            raise Retry(f"the self-check cannot run on the running speakerguardd v2 now ({why}): try again later")
        raise Retry("the self-check cannot run on the running speakerguardd v2 now: try again later")
    if r.returncode != 0:
        raise Refused(f"the speaker self-check refused the running speakerguardd v2 (exit {r.returncode}): {NO_SWITCH}")
    played = json.loads(read_text(js))["live_pilots"]
    if not again and not played:
        raise GraphUnsteady("the speaker graph was not steady under the running speakerguardd v2, and the second "
                            f"check could not play its silent streams: {NO_SWITCH}; try again later")
    return played


# --- the kernel interlock (SGUP-KI) -------------------------------------------

def _has(card, name):
    # cget, not `amixer controls`: inactive controls are not listed there.
    return run(["amixer", "-c", card, "cget", f"name={name}"]).returncode == 0


def interface_mode():
    """('dual' (the kernel has the interlock switch) | 'v2-only' (a fleet
    kernel: only the v2 interface) | 'legacy-only' | 'none', card)."""
    cards = sorted(c[4:] for c in (os.listdir("/proc/asound") if os.path.isdir("/proc/asound") else [])
                   if re.fullmatch(r"card\d+", c))
    for card in cards:
        if _has(card, INTERFACE_CTL):
            return "dual", card
    for card in cards:
        if _has(card, IF_V2):
            return "v2-only", card
    for card in cards:
        if _has(card, IF_UNLOCK):
            return "legacy-only", card
    return "none", None


# How long a boot run waits for the speaker card. The unit is ordered after
# sound.target, but the card's driver can bind a second after that (J413: the
# card registered 1 s after the run on a fresh boot), and a run that finds no
# card waits for the next boot.
CARD_WAIT_S = 120
# How long a boot run keeps starting new attempts at the pinned restore
# image (a retry-start budget: an attempt started inside it runs to the end
# under the reader's own HTTP timeouts). On a fresh J413 boot
# network-online.target was reached before DNS answered, and the run gave up
# until the next boot.
NET_WAIT_S = 180



def card_identity(card):
    """The card's ALSA id (/proc/asound/cardN/id, e.g. AppleJ413), or None
    when card N is gone. With the number it tells a reprobed or renumbered
    card from the one a run started on."""
    try:
        with open(f"/proc/asound/card{card}/id") as f:
            return f.read().strip()
    except OSError:
        return None


def same_speaker_card(mode, card, ident):
    """Retry unless the kernel still serves `mode` on the same card number
    with the same ALSA id. Called after the restore image fetch, which can
    take minutes at boot, before anything changes provisioning or the
    protection switch."""
    now_mode, now_card = interface_mode()
    now_ident = card_identity(now_card) if now_card is not None else None
    if not ident or not now_ident or (now_mode, now_card) != (mode, card) or now_ident != ident:
        raise Retry(f"the speaker card changed during the fetch (was {mode} on card {card} {ident}, now "
                    f"{now_mode} on card {now_card} {now_ident}): "
                    "nothing changed, try again")


def wait_interface_mode(wait, dt=None, sleep=time.sleep, clock=time.monotonic):
    """interface_mode(), waiting up to `wait` seconds for the speaker card
    while the device tree describes one. A tree with no speaker card is a
    retry at once with the reason: this kernel's device tree lacks the
    speaker nodes, so nothing can register until a kernel/DTB update that
    has them."""
    deadline = clock() + wait
    while True:
        mode, card = interface_mode()
        if mode != "none":
            return mode, card
        if unit.dt_speaker_card(dt) is False:
            raise Retry("the device tree describes no speaker card (no enabled apple,macaudio node with a "
                        "Speaker link): this kernel's device tree lacks the speaker amp nodes; the speakers "
                        "stay at the kernel's own limit until a kernel and boot update that carries them")
        if clock() >= deadline:
            raise Retry(f"no speaker card yet (waited {wait:.0f} s)")
        sleep(0.5)


def interface_get(card):
    """The kernel's current speaker protection interface (IF_V2, IF_UNLOCK)
    on a dual kernel, or None when it cannot be read."""
    r = run(["amixer", "-c", card, "cget", f"name={INTERFACE_CTL}"])
    items = dict(re.findall(r"Item #(\d+) '([^']*)'", r.stdout))
    m = re.search(r"(?m)^\s*: values=(\d+)", r.stdout)
    return items.get(m.group(1)) if r.returncode == 0 and m else None


def interface_set(card, value):
    r = run(["amixer", "-c", card, "-q", "cset", f"name={INTERFACE_CTL}", value])
    if r.returncode != 0:
        raise Refused(f"the kernel refused the interface switch to {value!r}: {r.stderr.strip()}")


def systemctl(*args):
    return run(["systemctl", *args])


def starts_at_boot(unit):
    """Whether the boot starts `unit`: it is enabled (a link in /etc, from
    `systemctl enable` or a preset), or a target pulls it in through a link the
    package ships in /usr/lib (Arch: pacman applies no presets, and
    `systemctl is-enabled` says "disabled" there). Never a masked unit. The
    same test as speakerguardd-provision's."""
    if systemctl("is-enabled", "-q", unit).returncode == 0:
        return True
    r = systemctl("show", "--property=LoadState", "--property=UnitFileState",
                  "--property=WantedBy", "--property=RequiredBy", unit)
    if r.returncode != 0:
        return False
    props = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    if props.get("LoadState") != "loaded" or props.get("UnitFileState", "").startswith("masked"):
        return False
    return bool(props.get("WantedBy", "").split() or props.get("RequiredBy", "").split())


def v2_unit():
    """The v2 supervisor's unit: the distributions name it
    speakerguardd-v2.service beside speakerguardd 0.1; upstream names it
    speakerguardd.service."""
    for u in V2_UNITS:
        r = systemctl("show", "-p", "ExecStart", "--value", u)
        if r.returncode == 0 and "speakerguardd-v2" in r.stdout:
            return u
    return V2_UNITS[0]


def older_units():
    """The older speaker daemons' units, where a distribution still has them
    (speakersafetyd, speakerguardd 0.1 and its K114 build). Only ever
    stopped, never started: on a dual kernel one of them may hold the volume
    lock and the sense PCM the switch needs. Listed by name: v2's own units
    share the speakerguardd prefix."""
    v2 = v2_unit()
    return [u for u in ("speakersafetyd.service", "speakerguardd.service", "speakerguardd-k114.service") if u != v2]


def graph_unit():
    return "speakerguardd-v2-graph.service" if v2_unit() == "speakerguardd-v2.service" else "speakerguardd-graph.service"


def graph_activate():
    p = tool("speakerguardd-provision")
    if not p:
        return
    r = run_v2([p, "activate", "--graph-unit", graph_unit()])
    sys.stderr.write(r.stderr[-1000:])
    if r.returncode != 0:
        raise Refused(f"speakerguardd v2 could not generate this Mac's speaker graph (exit {r.returncode})")


def graph_deactivate():
    """v2's session graph goes too, so the seat user's running session plays
    through the distribution's speaker graph again in this boot."""
    p = tool("speakerguardd-provision")
    if not p or "deactivate" not in run([p, "--help"]).stdout:
        return
    r = run_v2([p, "deactivate", "--graph-unit", graph_unit()])
    sys.stderr.write(r.stderr[-1000:])


def _session(verb, limit):
    p = tool("speakerguardd-provision")
    if not p or verb not in run([p, "--help"]).stdout:
        return None
    argv = [p, verb] + (["--graph-unit", graph_unit()] if verb == "session-start" else [])
    try:
        r = run_v2(argv, timeout=limit)
    except subprocess.TimeoutExpired:
        say(f"speakerguardd-provision {verb} did not finish within {limit} s")
        return False
    sys.stderr.write(r.stderr[-2000:])
    return r.returncode == 0


def session_stop():
    """The seat user's PipeWire, WirePlumber and pipewire-pulse stop before
    the speaker interface switches. A unit that will not stop even after
    SIGKILL refuses the switch."""
    if _session("session-stop", SESSION_STOP_LIMIT_S) is False:
        raise Refused(f"the seat user's audio session did not stop: {NO_SWITCH}")


def session_start():
    """The session session_stop stopped starts again (on whatever graph is
    in place now). Never fails: a session that does not come back only
    means no sound until the user logs in again."""
    _session("session-start", SESSION_START_LIMIT_S)


def older_stop():
    """Stops any older speaker daemon that still runs; nothing starts one
    again."""
    for u in older_units():
        systemctl("stop", u)


def v2_log(unit):
    """The log of the unit's current start, '' when there is none."""
    start = systemctl("show", "-p", "InvocationID", "--value", unit).stdout.strip()
    if not start:
        return ""
    return run(["journalctl", f"_SYSTEMD_INVOCATION_ID={start}", "--no-pager", "-o", "cat"]).stdout


def amp_fault(log):
    return re.search(r"^amp fault, protection withdrawn until restart", log, re.M) is not None


def wait_v2(played, wait=GRANT_WAIT_S):
    """v2 runs and, once something played, its log of this start says it had
    the speakers. An idle v2 may say nothing, and the kernel also logs the
    self-check's own grant. After a hard amp fault v2 keeps running but gives
    the speakers up until it restarts, whatever it had before."""
    unit = v2_unit()
    end = time.monotonic() + wait
    while time.monotonic() < end:
        if systemctl("is-active", "-q", unit).returncode == 0:
            if not played:
                return True
            log = v2_log(unit)
            if amp_fault(log):
                raise AmpFault(AMP_FAULT)
            if re.search(r"^protection granted$", log, re.M):
                return True
        time.sleep(0.5)
    return False


# --- commands ----------------------------------------------------------------

@contextlib.contextmanager
def locked():
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Retry("another aurora-speaker-upgrade is running") from None
    try:
        yield
    finally:
        os.close(fd)


def live_sound_into(root):
    """speakerguardd-provision's --root moves its reads of /proc/asound and
    /dev/snd along with its writes (its tests fake the cards there). A dry
    run compiles against this Mac's live cards, so the test root links them
    in."""
    for path in ("/proc/asound", "/dev/snd"):
        link = os.path.join(root, path.lstrip("/"))
        os.makedirs(os.path.dirname(link), exist_ok=True)
        os.symlink(path, link)


def cmd_check(a):
    """A dry run: collect, compile and self-check this Mac's tuning in the
    /run scratch only. Nothing is stored and no configuration is written.
    On a dual kernel, where no hardware record of this kernel exists before
    a switch, the silent switch test runs into the private root, with the
    interface lent to it for a few seconds (check_hardware). When speakerguardd v2 already owns the speakers
    in this boot, the test does not run and the check cannot run (2): a dry
    run never takes the speakers from v2. Exit codes are the self-check's: 0 pass,
    1 refused, 2 cannot run, 3 error."""
    out = {"result": "error", "kernel": os.uname().release, "steps": []}

    def step(name, result, detail=""):
        out["steps"].append({"name": name, "result": result, "detail": detail})
        say(f"check: {name}: {result}{': ' + detail if detail else ''}")

    def finish(result, code, reason=""):
        out["result"], out["reason"] = result, reason
        if a.json:
            with open(a.json, "w") as f:
                json.dump(out, f, indent=2, sort_keys=True)
                f.write("\n")
        say(f"check: {result.upper()}" + (f": {reason}" if reason else ""))
        return code

    try:
        identity = collect.Identity(a.adt)
        out.update(board=identity.board, acoustic_id=identity.acoustic, unit_bound=identity.matches_dt())
        if not out["unit_bound"]:
            step("identity", "refused", "the Linux device tree and the ADT name different units")
            return finish("refused", EXIT_REFUSED, "the device tree and the ADT name different units")
        step("identity", "pass", f"{identity.board}, AID{identity.acoustic}")
        mode, card = interface_mode()
        out["kernel_interface"] = mode
        try:
            b, prov = acquire(identity, a)
        except Retry as e:
            step("acquire", "cannot-run", str(e))
            return finish("cannot-run", EXIT_RETRY, str(e))
        except Refused as e:
            step("acquire", "refused", str(e))
            return finish("refused", EXIT_REFUSED, str(e).splitlines()[0])
        out.update({k: prov.get(k) for k in ("source", "aid", "macos_build", "speaker_id", "speaker_id_from",
                                              "lsm2_fill_from")},
                   bundle_digest=digest(b))
        step("acquire", "pass", prov["source"])
        os.makedirs(a.scratch, mode=0o700, exist_ok=True)
        work = tempfile.mkdtemp(prefix="check-", dir=a.scratch)
        bdir = os.path.join(work, "bundle")
        collect.write_bundle(b, bdir)
        prov_tool, sc_tool = tool("speakerguardd-provision"), tool("speakerguardd-selfcheck")
        if not prov_tool or not sc_tool:
            step("compile", "cannot-run", "speakerguardd v2 is not installed")
            return finish("cannot-run", EXIT_RETRY, "speakerguardd v2 is not installed: only the bundle was checked")
        root = os.path.join(work, "root")
        live_sound_into(root)
        r = run([prov_tool, "run", "--force", "--bundle", bdir, "--root", root])
        params = os.path.join(root, PARAMS.lstrip("/"))
        if r.returncode != 0 or not os.path.isfile(params):
            step("compile", "refused", r.stderr.strip()[-800:])
            return finish("refused", EXIT_REFUSED, "speakerguardd v2 could not compile this Mac's tuning")
        import hashlib
        with open(params, "rb") as f:
            out["params_sha256"] = hashlib.sha256(f.read()).hexdigest()
        step("compile", "pass", f"blob {out['params_sha256'][:12]}")
        state = os.path.join(root, STATE_V2.lstrip("/"))
        conf = os.path.join(root, V2_CONF.lstrip("/"))
        js = os.path.join(work, "selfcheck.json")
        h = run([sc_tool, "--help"])
        if mode == "dual" and interface_get(card) == IF_V2 \
                and systemctl("is-active", "-q", v2_unit()).returncode == 0:
            # speakerguardd v2 already owns the speakers in this boot: the
            # switch test would need them, and a dry run does not take them.
            step("hardware switch test", "cannot-run", "speakerguardd v2 owns the speakers in this boot")
            return finish("cannot-run", EXIT_RETRY, "speakerguardd v2 owns the speakers in this boot; "
                          "a dry run does not take them (aurora-speaker-upgrade status shows the live setup)")
        if mode == "dual" and "--switch-interface" in h.stdout + h.stderr:
            # No hardware record of this kernel exists before a switch: make
            # one in the private root, the way 'run' does. The silent switch
            # test needs the speakers for a few seconds (the interface is lent
            # to it); nothing is stored outside /run.
            res, detail = check_hardware(sc_tool, card, params, state, conf)
            step("hardware switch test", res, detail)
            if res != "pass":
                code = EXIT_RETRY if res == "cannot-run" else EXIT_REFUSED
                return finish(res, code, detail.splitlines()[0] if detail else "the silent switch test did not pass")
        graph = os.path.join(work, "graph")
        if "--conf" in h.stdout + h.stderr:
            run([sc_tool, "generate", "--state", state, "--pipewire-dir", os.path.join(graph, "pipewire"),
                 "--wireplumber-dir", os.path.join(graph, "wireplumber")])
        if re.search(r"\bverify\b", h.stdout + h.stderr):
            extra = ["--conf", conf, "--graph-dir", graph] if "--conf" in h.stdout + h.stderr else []
            r = run([sc_tool, "verify", "--params", params, "--state", state, "--json", js, *extra])
            code = r.returncode if r.returncode in (0, 1, 2, 3) else EXIT_ERROR
            with contextlib.suppress(OSError, ValueError):
                with open(js) as f:
                    out["selfcheck"] = json.load(f)
            res = {0: "pass", 1: "refused", 2: "cannot-run", 3: "error"}[code]
            step("selfcheck verify", res, r.stderr.strip()[-800:])
            return finish(res, code, "" if code == 0 else "the speaker self-check did not pass")
        # Until SGFIX's verify lands: a passing hardware record of this
        # kernel for exactly this blob (the live one) counts; anything else
        # needs the hardware switch test, which a dry run may not take.
        r = run([sc_tool, "check", "--params", params])
        if r.returncode == 0:
            step("selfcheck", "pass", "a passing self-check record binds this kernel to this exact blob")
            return finish("pass", EXIT_OK)
        step("selfcheck", "cannot-run", "no record for this blob; the silent switch test needs "
             "speakerguardd-selfcheck verify (SGFIX) or the speakers")
        return finish("cannot-run", EXIT_RETRY, "compiled; the hardware self-check could not run in a dry run")
    except collect.CollectError as e:
        step("acquire", "refused", str(e))
        return finish("refused", EXIT_REFUSED, str(e))
    except Exception as e:
        return finish("error", EXIT_ERROR, f"{type(e).__name__}: {e}")


def check_hardware(sc_tool, card, params, state, conf):
    """--check on a dual kernel: the silent switch test into the private
    state, with the speakers lent to it. An older speaker daemon that still
    runs is stopped and stays stopped. The interface goes back to v2's lease
    only when that is where the test found it; from the volume lock the
    kernel returns by itself 30 s after the test's lease closes (this tool
    never writes "Speaker Volume Unlock"). ('pass'|'refused'|'cannot-run',
    detail)."""
    before = interface_get(card)
    older_stop()
    stopped = False
    try:
        session_stop()
        stopped = True
        r = run([sc_tool, "run", "--switch-interface", "--force", "--params", params, "--state", state,
                 "--", *v2_tuning_args(conf)])
    finally:
        if before == IF_V2:
            with contextlib.suppress(Refused):
                interface_set(card, IF_V2)
        if stopped:
            session_start()
    if r.returncode == 0:
        return "pass", "silent switch test passed on this kernel (private record)"
    tail = r.stderr.strip()[-800:]
    if re.search(r"stayed in use|owned by another process|no ALSA card", tail):
        return "cannot-run", tail
    return "refused", tail


def cmd_collect(a):
    identity = collect.Identity(a.adt)
    b, prov = acquire(identity, a)
    collect.write_bundle(b, a.out)
    with open(os.path.join(a.out, "..", os.path.basename(a.out) + ".provenance.json"), "w") as f:
        json.dump(prov, f, indent=2, sort_keys=True)
    say(f"bundle written to {a.out}")
    return EXIT_OK


def switch_failed(a, seat, e):
    """After a failed switch: raises SeatMoved when seat0's session is no
    longer `seat`, the one it started with. What the self-check looked at (the
    session's PipeWire, its user) may have gone away under it. An amplifier
    fault is this Mac's own and stays a refusal."""
    if isinstance(e, AmpFault) or seat0_session() == seat:
        clear_seat_pending(getattr(a, "seat_pending", None))
        return
    if getattr(a, "at_boot", False):
        # The next login retries at once, the unit itself after a while.
        mark_seat_pending(getattr(a, "seat_pending", None))
    raise SeatMoved(f"seat0's session changed during the switch ({str(e).splitlines()[0]})") from None


def unsteady_notice(a, mode, e):
    e.again = unsteady_again(a)
    when = "in about a minute" if e.again else "at the next start"
    floor_notice(a, mode, "the audio system was busy during the check, so speaker protection is not switched "
                 "on yet.", f"It is tried again {when}, or now: sudo aurora-speaker-upgrade.")


def _cmd_run(a):
    store = Store(a.store)
    identity = collect.Identity(a.adt)
    if not identity.matches_dt():
        raise Refused("the Linux device tree and the ADT name different units")
    mode, card = wait_interface_mode(CARD_WAIT_S if getattr(a, "at_boot", False) else 0)
    state = store.state()
    have = store.read_bundle()
    m = json.loads(have[audio_tuning.MANIFEST]) if have else {}
    switched_here = bool(state.get("switched") and have and m.get("unit_id") == identity.unit)
    if switched_here and not getattr(a, "force", False):
        if (mode != "dual" or read_text(store.interface) == "v2\n") \
                and (getattr(a, "at_boot", False) or v2_owns_speakers(mode, card)):
            if getattr(a, "at_boot", False) and mode == "dual" and v2_did_not_start():
                # v2's own units judge every boot, and a new kernel or
                # package can make them refuse. They try again at the next one.
                say("switched on record, but speakerguardd v2 did not start in this boot: the speakers stay at the "
                    "kernel's own limit ('aurora-speaker-upgrade run' switches again)")
                floor_notice(a, mode, "speaker protection did not start in this boot.",
                             "The reason: sudo journalctl -b -u 'speakerguardd*'. To try again now: sudo aurora-speaker-upgrade.",
                             desktop="Speaker protection did not start this time, so the speakers stay muted. To try "
                             "again, connect to the internet and run this in a terminal: sudo aurora-speaker-upgrade. "
                             "It checks this Mac without a sound first, and says why if a check fails.")
                return EXIT_OK
            say(f"nothing to do: speakerguardd v2 owns the speakers with {m.get('aid')} from macOS "
                f"{m.get('macos_build')} ({state.get('source')})")
            clear_notice(getattr(a, "notice", None))
            return EXIT_OK
        if not getattr(a, "at_boot", False):
            # Switched on record, but v2 does not hold the speakers in this
            # boot (for example speakerguardd-v2 was reinstalled or updated
            # since the boot, so its provisioning is gone until it runs
            # again): switch again instead of leaving them at the floor.
            say("switched on record, but speakerguardd v2 does not hold the speakers in this boot: switching again")
    if getattr(a, "at_boot", False) and not switched_here and not playback_proof(identity.acoustic):
        # The boot unit moves a speaker only once protected playback on it
        # is on record; until then the speakers stay as they are (what the
        # installer set up, or the kernel's own limit) and nothing is collected.
        say(f"AID{identity.acoustic}: no protected playback row (loud step, thermal ramp) is on record "
            "for this speaker yet, so the boot unit leaves the speakers as they are "
            "('aurora-speaker-upgrade run' switches by hand)")
        floor_notice(a, mode,
                     f"no protected playback row is on record for this Mac's speakers (AID{identity.acoustic}) yet, "
                     "so speaker protection is not switched on automatically.",
                     "To switch it on by hand: sudo aurora-speaker-upgrade --check (a dry run), "
                     "then sudo aurora-speaker-upgrade.",
                     desktop="Speaker protection does not start by itself on this Mac yet, because its speakers "
                     f"(AID{identity.acoustic}) have no recorded test at full volume. To switch it on, connect to "
                     "the internet and run this in a terminal: sudo aurora-speaker-upgrade. It checks this Mac "
                     "without a sound first, and the speakers stay muted if a check fails.")
        return EXIT_OK
    ident = card_identity(card)
    if not ident:
        raise Retry(f"cannot read the speaker card's ALSA id (card {card}): nothing changed, try again")
    key = collect_key(identity, a)
    # A boot run that already stored the tuning but could not switch (no seat
    # user yet) goes on from the store: the first login needs no network.
    stored = stored_tuning(identity, a, state, have, key) if getattr(a, "at_boot", False) else None
    # Only the first run of a boot waits for the network. A later one (the
    # unit's restart, a login) tries once, so that it does not hold the lock
    # against a run by hand; the unit starts it again.
    wait = NET_WAIT_S if getattr(a, "at_boot", False) \
        and not os.path.lexists(getattr(a, "seat_pending", None) or SEAT_PENDING) else 0
    note_switching(a)
    try:
        b, prov = stored or acquire_waiting(identity, a, wait)
    except NoDecoder:
        floor_notice(a, mode, "speaker protection needs the lzfse package to read this Mac's speaker tuning, and it "
                     "is not installed.",
                     "Install lzfse; it is tried again at the next start, or now: sudo aurora-speaker-upgrade.")
        raise
    except Unreachable:
        if getattr(a, "at_boot", False):
            # A fresh install's first boot often has no network yet (Wi-Fi
            # is joined in the first-run wizard, or by the user after the
            # login). The unit starts this run again every minute
            # (EXIT_AGAIN), and the next regular login on seat0 retries
            # at once (speakerguardd-seat), as for a missing seat user.
            mark_seat_pending(getattr(a, "seat_pending", None))
            floor_notice(a, mode,
                         "speaker protection needs the network once to read this Mac's speaker tuning, and it "
                         "was not reachable at boot.",
                         "It is tried again within about a minute of the network coming up, or now: "
                         "sudo aurora-speaker-upgrade.")
        raise
    if stored:
        say(f"tuning {prov.get('aid')} from macOS {prov.get('macos_build')} ({prov.get('source')}), stored earlier")
    same_speaker_card(mode, card, ident)
    store.ensure()
    if not have or digest(have) != digest(b):
        store.put_bundle(b)
        say(f"stored in {store.bundle} (root only)")
    if "provision_conf_before" not in state:
        state["provision_conf_before"] = read_text(PROVISION_CONF)
    if not stored:
        state["collected"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    state.update(prov, digest=digest(b), collect_key=key, switched=False)
    store.save(state)
    if a.no_switch:
        say("collected; --no-switch: nothing switched")
        return EXIT_OK
    if mode == "legacy-only":
        raise Refused("this kernel has no v2 speaker interface, so no switch is possible: no speaker daemon runs "
                      "and the kernel's own limit holds the speakers (the bundle is stored; run again on a newer kernel)")
    for attempt in range(2):
        seat = seat0_session()
        note_switching(a)  # the login may have come during the download
        write_file(PROVISION_CONF, provision_conf_with(read_text(PROVISION_CONF), store.bundle))
        try:
            if mode == "dual":
                older_stop()
            provision(store, a)
            if mode == "dual":
                # No session may run across the switch: it would keep starting
                # the speaker PCM the lease refuses. It starts again on v2's
                # graph once the self-check made it (selfcheck), or on the
                # distribution's when the switch does not go through (back_to_floor).
                session_stop()
                # The self-check takes a v2 lease itself: v2 must own the
                # interface while it runs; the kernel falls back to its volume
                # lock (from the floor) 30 s after the last owner closes, and
                # speakerguardd's ExecStartPre switches it again when the
                # supervisor starts.
                interface_set(card, IF_V2)
            live_owed = selfcheck(a, mode)
            break
        except NoSeatUser:
            back_to_floor(store, state, mode, card)
            if getattr(a, "at_boot", False):
                mark_seat_pending(getattr(a, "seat_pending", None))
                # Reconcile after publishing seat-pending: a first login that
                # landed between provision() and mark_seat_pending() may have
                # already fired speakerguardd-seat.service before the marker
                # existed, so check active seat0 once and retry immediately.
                if attempt == 0 and seat0_user():
                    say("seat0 user logged in while deferring; retrying now")
                    continue
            raise
        except (Refused, Retry) as e:
            back_to_floor(store, state, mode, card)
            switch_failed(a, seat, e)
            if isinstance(e, GraphUnsteady):
                unsteady_notice(a, mode, e)
            raise
    # v2's gate reads this when v2 starts. The switch itself is on record only
    # after the live check: a run cut short before that is done again.
    write_file(store.interface, "v2\n", 0o600)
    systemctl("daemon-reload")
    systemctl("reset-failed", v2_unit())
    r = systemctl("restart", v2_unit())
    try:
        # The pilots first: with nothing playing v2 has nothing to grant.
        if r.returncode != 0 or not wait_v2(False) or not wait_v2(live_owed and selfcheck_live(a)):
            raise Refused(f"speakerguardd v2 did not take the speakers within {GRANT_WAIT_S} s: {NO_SWITCH}")
    except (Refused, Retry) as failed:
        # A fault under the pilots also fails the live check, as a stalled
        # graph for example: v2's log decides, read before v2 stops.
        e = failed
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            if amp_fault(v2_log(v2_unit())):
                e = AmpFault(AMP_FAULT)
        back_to_floor(store, state, mode, card)
        switch_failed(a, seat, e)
        if isinstance(e, GraphUnsteady):
            unsteady_notice(a, mode, e)
        raise e
    state["switched"] = True
    store.save(state)
    clear_seat_pending(getattr(a, "seat_pending", None))
    clear_notice(getattr(a, "notice", None))
    say(f"done: speakerguardd v2 owns the speakers ({prov.get('aid')}, macOS {prov.get('macos_build')}, "
        f"{prov.get('source')})")
    return EXIT_OK


def own_code():
    """Every Python file of this tool."""
    here = os.path.dirname(os.path.abspath(__file__))
    return sorted(os.path.join(d, f) for d, _, files in os.walk(here) for f in files if f.endswith(".py"))


def judges():
    """speakerguardd v2's programs that a switch depends on: everything in the
    directory of its provisioning (the self-check, the supervisor, and the
    wiring and graph code they import), the tuning compiler and the plugin."""
    provision = tool("speakerguardd-provision")
    paths = []
    if provision:
        here = os.path.dirname(os.path.realpath(provision))
        with contextlib.suppress(OSError):
            paths = sorted(e.path for e in os.scandir(here) if e.is_file())
    return paths + [shutil.which("aurora-speaker-tuning"), *(os.path.join(d, PLUGIN) for d in LV2_DIRS)]


def refusal_key(identity, installer_dirs=collect.INSTALLER_BUNDLES, store_bundle=None):
    """Bind a refusal to the running audio stack, installed tuning manifests, and what judged it."""
    h = hashlib.sha256()
    h.update(f"{identity.unit}\0{os.uname().release}\0".encode())
    # Stage 2 can replace the live speaker DTB without changing uname.
    # Bind only the audio stack, so unrelated per-boot DT data does not
    # invalidate a standing refusal.
    selfcheck_tool = tool("speakerguardd-selfcheck")
    if selfcheck_tool:
        try:
            result = run([selfcheck_tool, "audio-fingerprint"], timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass
        else:
            fingerprint = result.stdout.strip()
            if result.returncode == 0 and re.fullmatch(r"[0-9a-f]{16}", fingerprint):
                h.update(f"audio\0{fingerprint}\0".encode())
    paths = [*own_code(), *judges(), *PARITY, GATE, ipsw.CATALOG]
    paths.extend(os.path.join(d, audio_tuning.MANIFEST) for d in (installer_dirs or ()))
    if store_bundle:
        paths.append(os.path.join(store_bundle, audio_tuning.MANIFEST))
    for p in paths:
        try:
            with open(p or "", "rb") as f:
                h.update(hashlib.sha256(f.read()).digest())
        except OSError:
            h.update(b"-")
    return h.hexdigest()


def _file_bytes(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def cmd_run(a):
    """run, plus the boot unit's refusal record: a Mac the self-check (or the
    collection) refused is not tried again at every boot, which would fetch,
    compile and self-check again each time for the same answer (a new
    pin of restore images counts as new data). The record lives in the
    store and is keyed by refusal_key(); `run` by hand
    always tries again."""
    store = Store(a.store)
    identity = collect.Identity(a.adt)
    record = os.path.join(store.root, "refused.json")
    installer_dirs = getattr(a, "installer_dirs", collect.INSTALLER_BUNDLES)
    stored_manifest = os.path.join(store.bundle, audio_tuning.MANIFEST)
    manifest_before = _file_bytes(stored_manifest)
    key = refusal_key(identity, installer_dirs, store.bundle)
    if getattr(a, "at_boot", False):
        try:
            with open(record) as f:
                old = json.load(f)
        except (OSError, ValueError):
            old = {}
        if old.get("key") == key:
            say(f"refused before for this kernel and this speakerguardd ({old.get('when')}): {old.get('reason')}; "
                "nothing switched (run 'aurora-speaker-upgrade run' to try again)")
            floor_notice(a, boot_mode(), f"speaker protection refused this Mac: {old.get('reason')}",
                         "Nothing is retried until an update; to try again: sudo aurora-speaker-upgrade.")
            return EXIT_OK
    try:
        code = _cmd_run(a)
    except (Refused, collect.CollectError) as e:
        clear_seat_pending(getattr(a, "seat_pending", None))
        with contextlib.suppress(Exception):
            store.ensure()
            if _file_bytes(stored_manifest) != manifest_before:
                key = refusal_key(identity, installer_dirs, store.bundle)
            fd = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"key": key, "reason": str(e).splitlines()[0],
                           "when": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, f, indent=2, sort_keys=True)
                f.write("\n")
        if getattr(a, "at_boot", False):
            floor_notice(a, boot_mode(), f"speaker protection refused this Mac: {str(e).splitlines()[0]}",
                         "Nothing is retried until an update; to try again: sudo aurora-speaker-upgrade.")
        raise
    if code == EXIT_OK:
        clear_seat_pending(getattr(a, "seat_pending", None))
        with contextlib.suppress(FileNotFoundError):
            os.unlink(record)
    return code


def v2_owns_speakers(mode, card):
    """In this boot: the v2 supervisor runs and, on a dual kernel, the
    kernel's interface is v2's (the speakers are not left at the floor)."""
    if systemctl("is-active", "-q", v2_unit()).returncode != 0:
        return False
    return mode != "dual" or interface_get(card) == IF_V2


def v2_did_not_start(wait=V2_START_WAIT_S, sleep=time.sleep, clock=time.monotonic):
    """At boot: v2's supervisor is down with no start under way, although the
    boot starts it. False when it was switched off by hand, and while
    provisioning waits for the first login, which starts it."""
    unit = v2_unit()
    end = clock() + wait
    while True:
        r = systemctl("show", "--property=ActiveState", "--property=Job", unit)
        props = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
        if r.returncode != 0 or props.get("ActiveState") == "active":
            return False
        if props.get("ActiveState") in ("inactive", "failed") and props.get("Job", "") in ("", "0"):
            break
        if clock() >= end:
            return False  # still starting: no answer
        sleep(1)
    waits = "result=deferred" in (read_text(os.path.join(STATE_V2, "provision.bind")) or "").splitlines()
    return not waits and starts_at_boot(unit)


def back_to_floor(store, state, mode, card):
    """A switch that did not go through: the setting and provisioning's
    pointer to the bundle go, and on a dual kernel v2 lets the speakers go.
    No speaker daemon takes over and the interface is not written: the
    kernel returns to its volume lock by itself 30 s after the last lease
    closes, at its own limit."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(store.interface)
    before = state.get("provision_conf_before")
    if before is None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(PROVISION_CONF)
    elif "provision_conf_before" in state:
        write_file(PROVISION_CONF, before)
    state["switched"] = False
    store.save(state)
    if mode == "dual":
        # The session first (it would keep starting the speaker PCM once v2
        # releases it), then v2; the session starts again on the
        # distribution's graph. After a session_stop on the way up this
        # stops nothing and starts what ran before.
        with contextlib.suppress(Refused):
            session_stop()
        systemctl("stop", v2_unit())
        graph_deactivate()
        session_start()
    else:
        # A fleet kernel (v2 interface only): speakerguardd v2 as it ran
        # before (with the installer's bundle, where that qualifies), or
        # nothing.
        if starts_at_boot(v2_unit()):
            systemctl("restart", v2_unit())


def cmd_status(a):
    store = Store(a.store)
    st = store.state()
    mode, card = interface_mode()
    b = store.read_bundle()
    m = json.loads(b[audio_tuning.MANIFEST]) if b else {}
    fill_needed = bool(b) and collect.lsm2_fill.needs_fill(b) and m.get("lsm2_param_fill") is None
    print(json.dumps({"lsm2_fill": "needed, not present" if fill_needed
                      else "present" if m.get("lsm2_param_fill") is not None else "not required",
                      "lsm2_fill_next": "run 'sudo aurora-speaker-upgrade run --force' to derive the fill from the pinned restore image"
                      if fill_needed else None,
                      "lsm2_fill_source": st.get("lsm2_fill_from"),
                      "kernel_interface": mode, "switched": bool(st.get("switched")),
                      "setting": (read_text(store.interface) or "").strip() or None,
                      "source": st.get("source"), "aid": m.get("aid"), "macos_build": m.get("macos_build"),
                      "speaker_id": m.get("speaker_id"), "bundle_digest": st.get("digest"),
                      "boot_migration": boot_migration(a)}, indent=2))
    return EXIT_OK


def boot_migration(a):
    """status: whether the boot unit would move this speaker (its playback
    rows are on record) or leaves it to a run by hand."""
    try:
        acoustic = collect.Identity(getattr(a, "adt", None)).acoustic
    except collect.CollectError:
        return None
    return "playback rows on record" if playback_proof(acoustic) else "by hand only (no playback rows on record)"


def cmd_interface_apply(a):
    """Puts the kernel on the v2 interface when this Mac was upgraded; a
    no-op on kernels without the switch. The supervisor unit does the same
    itself (ExecStartPre=speakerguardd-gate interface); this command stays
    for scripts that call it."""
    store = Store(a.store)
    mode, card = interface_mode()
    if mode != "dual":
        return EXIT_OK
    if read_text(store.interface) == "v2\n":
        interface_set(card, IF_V2)
        say("kernel speaker interface: speakerguardd v2")
    return EXIT_OK


# Accepted and ignored: the boot unit drop-ins and scripts that passed it
# for the earlier confirmation step keep working.
ACK_FLAG = "--i-understand-preview"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aurora-speaker-upgrade", description=__doc__.split("\n\n")[0])
    ap.add_argument("cmd", nargs="?", default="run",
                    choices=["run", "check", "collect", "status", "interface-apply", "revert"])
    # Gone (no older protection to go back to); refused with the reason.
    ap.add_argument("--revert", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--check", action="store_true",
                    help="dry run: collect, compile and self-check in /run only; nothing stored or switched")
    ap.add_argument("--json", help="--check: write the result here")
    ap.add_argument("--purge", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--ipsw", help="read the pinned restore image from this address (a mirror); "
                    "its build must still be a pinned one")
    ap.add_argument("--no-switch", action="store_true", help="collect and store only")
    ap.add_argument("--at-boot", action="store_true",
                    help="run: skip a Mac refused before for the same kernel and speakerguardd (the boot unit)")
    ap.add_argument("--force", action="store_true", help="recompile even if bound")
    ap.add_argument("--out", help="collect: the directory to write the bundle to (must not exist)")
    ap.add_argument("--store", default=STORE)
    ap.add_argument("--adt", help="the ADT (default: /sys/firmware/apple/adt or the 'adt' MTD partition)")
    ap.add_argument("--installer-dir", action="append", dest="installer_dirs")
    ap.add_argument("--chosen", default=collect.CHOSEN_SPID)
    ap.add_argument("--scratch", default=None)
    ap.add_argument("--seat-pending", default=SEAT_PENDING, help=argparse.SUPPRESS)
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument(ACK_FLAG, dest="i_understand_preview", action="store_true",
                    help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING,
                        format="aurora-speaker-upgrade: %(message)s")
    if a.revert or a.purge or a.cmd == "revert":
        say(f"REFUSED: {REVERT_GONE}")
        return EXIT_REFUSED
    if a.check:
        a.cmd = "check"
    a.installer_dirs = a.installer_dirs or list(collect.INSTALLER_BUNDLES)
    # Staging (about 25 MB) in a root-only directory on /run, never in the store.
    a.scratch = a.scratch or "/run/aurora-speaker-upgrade.scratch"
    if os.geteuid() != 0:
        say("run me as root")
        return EXIT_RETRY
    if a.cmd == "collect" and not a.out:
        ap.error("collect needs --out")
    os.umask(0o077)
    cmds = {"run": cmd_run, "check": cmd_check, "collect": cmd_collect, "status": cmd_status,
            "interface-apply": cmd_interface_apply}
    try:
        if a.cmd in ("status", "interface-apply"):
            # Never behind the lock: status only reads, and interface-apply
            # only repeats the gate's switch; neither waits for a run.
            return cmds[a.cmd](a)
        with locked():
            try:
                return cmds[a.cmd](a)
            finally:
                # Only the lock holder owns the scratch directory: a run
                # refused at the lock leaves the running one's files alone.
                if a.cmd in ("run", "collect", "check"):
                    collect.rmtree(a.scratch)
    except Refused as e:
        say(f"REFUSED: {e}")
        return EXIT_REFUSED
    except Retry as e:
        say(f"not now: {e}")
        again = isinstance(e, (Unreachable, SeatMoved)) or getattr(e, "again", False)
        return EXIT_AGAIN if again and a.at_boot else EXIT_RETRY
    except collect.CollectError as e:
        say(f"REFUSED: {e}")
        return EXIT_REFUSED
    except Exception as e:
        say(f"internal error ({type(e).__name__}): {e}; nothing switched")
        return EXIT_ERROR
