#!/usr/bin/env python3
"""Generate the per-machine PipeWire and WirePlumber files of the v2 speaker graph
(and, further down, of the built-in microphone graph).

    python3 -I packaging/session/gen.py            # rewrite the files
    python3 -I packaging/session/gen.py --check    # fail if any file is stale

Every value comes from the machine's own device tree and tuning, recorded in
fixtures/<machine>.json (public device-tree facts and the lane structure of
the tuning's graph, no tuning values): the channel map (wiring.derive) and
the rest of the description (wiring.describe: the card, the model, the amp
and sense counts, the plugin variant, the speaker format and the
transport's buffering). Nothing is written by hand per board. On a Mac with
no fixture, speakerguardd-selfcheck derives the same from the live device
tree, checks it against ALSA, and generates the files.

The graph, per machine:

    voicing sink (the user's speakers) ──► protect stage ──► speaker amps (ALSA)
                                               ▲
                                  sense (ALSA) ┘

- On a Mac with spatial audio (speakerguardd#355) the voicing sink takes
  the 7.1 (8-channel) program, with the spatial renderer in front of the
  voicing in the same filter graph: still the one speaker sink
  (spatial_pipewire_conf). The default endpoint stays at <= 8 channels so
  stock Wine/Proton and PulseAudio PA_STREAM_FIX_CHANNELS clients negotiate
  standard 7.1 surround cleanly (speakerguardd#379).
- The voicing stage is the machine's voicing graph, loaded by WirePlumber's
  software-dsp in front of the protect stage. Its output stream targets the
  node named alsa_output.platform-sound.RawSpeakers, which on v2 is the
  protect stage's input.
- The protect stage is a filter-chain around one sgv2 LV2 instance: the
  program on AUX0.. and the amps' V/I sense after it.
- The speaker amps and the sense are ALSA nodes of their own on the speaker
  card's speaker and sense PCMs (hw:CARD=<card>,DEV=<n>, a name no aurora-audio rule
  matches), in one node.group, so the amps' sink drives the sense at the
  same 512-frame quantum. Their class is internal: no client or policy
  links to them.
- WirePlumber's own node for the speaker PCM is disabled, so aurora-audio's
  rules for it never create a second path to the amps.
- speakerguardd-session makes the links to the amps and the sense only while
  the kernel grants protection, and reports the link set and the carrier to
  the supervisor.
"""
import json
import math
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wiring  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
QUANTUM = 512
PROTECT_INPUT = "alsa_output.platform-sound.RawSpeakers"
SPEAKER_LOOP_NAME = "sgv2-speakers"
SPEAKER_LOOP_CLASS = "sgv2.speakers"


# Where gate.json is: beside this file in the source tree, else where every
# distribution installs it (speakerguardd-gate's default). SGV2_GATE overrides.
GATE_PATHS = (os.path.join(HERE, "gate.json"), "/usr/share/speakerguardd/gate.json")


def load_gate():
    env = os.environ.get("SGV2_GATE")
    for path in ((env,) if env else ()) + GATE_PATHS:
        if os.path.exists(path):
            with open(path) as f:
                return json.load(f)
    raise FileNotFoundError("gate.json: none of " + ", ".join(((env,) if env else ()) + GATE_PATHS))


def board_policy(board, gate=None):
    """Board-level policy from gate.json (deny / malformed policy checks)."""
    gate = load_gate() if gate is None else gate
    overrides = gate.get("board_overrides", {})
    denied = gate.get("denied_boards", [])
    if not isinstance(overrides, dict) or not isinstance(denied, list) or not all(isinstance(b, str) for b in denied):
        raise wiring.Refused("malformed board qualification policy")
    override = overrides.get(board)
    if board in denied or override == "deny":
        raise wiring.Refused(f"{board} is denied by board policy")
    if override not in (None, "allow"):
        raise wiring.Refused(f"invalid board override for {board}")


def qualification_policy(board, units, gate=None):
    """Build-wide parity plus board policy. An allow never replaces proofs."""
    gate = load_gate() if gate is None else gate
    board_policy(board, gate)
    parity = gate.get("units_at_parity", [])
    if not isinstance(parity, list) or any(u not in wiring.PROTECTION_UNITS for u in parity):
        raise wiring.Refused("malformed build parity policy")
    if not units or any(u not in parity for u in units):
        raise wiring.Refused(f"protection types not at parity: {', '.join(u for u in units if u not in parity)}")


def playback_rows(aid, gate=None):
    """The recorded protected playback rows for speaker `aid` ("AID<n>"),
    or [] unless those with evidence together cover gate.json's
    playback_covers. A malformed record proves nothing."""
    gate = load_gate() if gate is None else gate
    covers = gate.get("playback_covers")
    record = gate.get("playback_rows")
    if not isinstance(covers, list) or not covers or not all(isinstance(c, str) for c in covers) \
            or not isinstance(record, dict):
        return []
    rows = record.get(aid) if isinstance(aid, str) else None
    rows = [r for r in rows if isinstance(r, dict) and isinstance(r.get("evidence"), str) and r["evidence"].strip()
            and isinstance(r.get("covers"), list) and all(isinstance(c, str) for c in r["covers"])] \
        if isinstance(rows, list) else []
    return rows if {c for r in rows for c in r["covers"]} >= set(covers) else []


def held_for_playback_rows(units, gate=None):
    """The graph's protection types the build releases only on a speaker
    with protected playback rows on record (units_need_playback_rows)."""
    gate = load_gate() if gate is None else gate
    need = gate.get("units_need_playback_rows", [])
    if not isinstance(need, list) or any(u not in wiring.PROTECTION_UNITS for u in need):
        raise wiring.Refused("malformed playback row policy")
    return [u for u in units if u in need]


def playback_policy(aid, units, gate=None):
    """A protection type the build releases without playback evidence yet
    (units_need_playback_rows, e.g. LSID's static release) runs only on a
    speaker whose protected playback rows are on record."""
    gate = load_gate() if gate is None else gate
    held = held_for_playback_rows(units, gate)
    if held and not playback_rows(aid, gate):
        raise wiring.Refused(f"{', '.join(held)} on {aid}: no protected playback row (loud step, thermal ramp) "
                             "is on record for this speaker yet, so it stays muted")


def voicing_enabled(board, gate=None):
    """Per-board deployment gate. Missing keys/boards keep the interim graph.
    Values must be literal JSON booleans; strings never enable a board.
    This also selects the historical mode of offline fixture artifacts;
    runtime_voicing_enabled supplies the automatic first-boot default.
    """
    if gate is None:
        gate = load_gate()
    return gate.get("voicing_pre", {}).get(board) is True


def runtime_voicing_enabled(board):
    """New boards compile their own full voicing chain automatically.

    Existing explicit deployment choices remain overrides. Offline fixture
    generation keeps its recorded mode; the live generator uses the mode
    actually compiled and bound by provisioning.
    """
    gate = load_gate()
    overrides = gate.get("voicing_pre", {})
    if not isinstance(overrides, dict):
        raise wiring.Refused("malformed voicing deployment overrides")
    if board in overrides:
        return voicing_enabled(board)
    return True


SPEAKER_KEY = re.compile(r"AID[0-9]+")


def speaker_table(name, gate):
    """A gate.json table keyed by the speaker identity a tuning bundle names
    (its AID). The values belong to the speaker, not the board, so a Mac
    with the same speakers gets the same entry and no entry names a board.
    A key that is not a speaker identity refuses the table: an entry left
    under a board name would otherwise be skipped without a word.
    """
    t = gate.get(name, {})
    if not isinstance(t, dict) or not all(isinstance(k, str) and SPEAKER_KEY.fullmatch(k) for k in t):
        raise ValueError(f"{name}: keys must be speaker identities (AID<n>), got {sorted(t) if isinstance(t, dict) else type(t).__name__}")
    return t


def speaker_identity(c):
    """The speaker identity (AID<n>) of the bundle a description was made
    from. Only that form can match a speaker table's key, so anything else
    (missing, "-", "13", "aid13", a placeholder) refuses the voicing rather
    than reading no entry and silently dropping a speaker's bound."""
    aid = c.get("aid")
    if not isinstance(aid, str) or not SPEAKER_KEY.fullmatch(aid):
        raise ValueError(f"{c.get('board', c.get('key'))}: the description names no speaker identity "
                         f"(aid {aid!r}, want AID<n>)")
    return aid


def voicing_bound(aid, gate=None):
    """Interim never-louder bound for a speaker's generated voicing: one gain
    in dB (<= 0) per unit lane, applied after the voicing plugin, from
    gate.json voicing_pre_bound_db, keyed by the bundle's speaker identity.
    It exists only while a voicing law is still open (it keeps every lane at
    or below macOS on the full-chain safety scan) and goes when the law is
    exact. Anything malformed, any positive value or a wrong lane count
    refuses the voicing.
    """
    if gate is None:
        gate = load_gate()
    b = speaker_table("voicing_pre_bound_db", gate).get(aid)
    if b is None:
        return None
    if not isinstance(b, list) or not all(isinstance(x, (int, float)) and not isinstance(x, bool) and -12.0 <= x <= 0.0 for x in b):
        raise ValueError(f"voicing_pre_bound_db for {aid}: want a list of dB values in [-12, 0]")
    return [float(x) for x in b]


def operating_volume_cap_db(board, gate=None):
    """gate.json's cap on `board`'s operating volume, in dB on the volume
    control's own TLV, or None (no entry: no cap below 0 dB). The operating
    volume itself is the machine's: the ceiling the card reports under the
    grant (every amp volume's TLV maximum: 0 dB, or on a machine whose
    speaker only a lease may lift, macaudio's spk_fixed_ceiling, its
    ceiling). The cap can only lower it: the supervisor grants only at the
    card's ceiling, and only while that is at or below the cap; a card that
    reports no ceiling is never granted, cap or not. The self-check records
    the cap. Anything malformed, above 0 dB or below -40 dB refuses the
    board.
    """
    if gate is None:
        gate = load_gate()
    table = gate.get("operating_volume_cap_db", {})
    if not isinstance(table, dict):
        raise wiring.Refused("malformed operating_volume_cap_db")
    v = table.get(board)
    if v is None:
        return None
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not -40.0 <= v <= 0.0:
        raise wiring.Refused(f"operating_volume_cap_db for {board}: want a volume in dB from -40 to 0")
    return float(v)


LOWPASS_ORDERS = (2, 4, 6, 8, 10, 12)


def voicing_lowpass(aid, gate=None):
    """INTERIM never-louder band limit for a speaker's generated voicing,
    from gate.json voicing_pre_lowpass, keyed by the bundle's speaker
    identity: {"hz": corner, "order": even Butterworth order}. It is not a macOS law. It exists only because one voicing law is
    still open and makes a board louder than macOS in a band no lane trim
    can hold: on the j700 (AID44) v2's ControlFreak lacks the AU's
    reconstruction low-pass, so above ~17 kHz the box is up to +23 dB
    (+30 dB at full scale) louder than macOS, and its saturation folds a
    loud high-frequency input back into the band (aliases at 9-16.5 kHz).
    The low-pass therefore sits in front of the voicing plugin, so neither
    the excess band nor the aliases reach the output; a filter after the
    plugin cannot remove the aliases. Each section is PipeWire's builtin
    bq_lowpass (RBJ) at the corner with the Butterworth Q of its pole pair,
    so the cascade is the bilinear Butterworth response, monotonic and
    never above 0 dB. It goes when the ControlFreak law is exact. Anything
    malformed refuses the voicing.
    """
    if gate is None:
        gate = load_gate()
    lp = speaker_table("voicing_pre_lowpass", gate).get(aid)
    if lp is None:
        return None
    hz = lp.get("hz") if isinstance(lp, dict) else None
    order = lp.get("order") if isinstance(lp, dict) else None
    if (
        not isinstance(lp, dict)
        or set(lp) != {"hz", "order"}
        or not isinstance(hz, (int, float))
        or isinstance(hz, bool)
        or not 1000.0 <= hz <= 23000.0
        or not isinstance(order, int)
        or isinstance(order, bool)
        or order not in LOWPASS_ORDERS
    ):
        raise ValueError(f"voicing_pre_lowpass for {aid}: want {{\"hz\": 1000..23000, \"order\": one of {LOWPASS_ORDERS}}}")
    return float(hz), order


def butterworth_q(order):
    """Q of each pole pair of an even-order Butterworth low-pass."""
    return [1.0 / (2.0 * math.sin((2 * k - 1) * math.pi / (2 * order))) for k in range(1, order // 2 + 1)]


# Keep both internal playback stages out of WirePlumber mixer restore.
# A stale stream mute would otherwise silence the chain even when the
# user-facing speaker sink is unmuted and protection has been granted.
def voicing_conf(m, c, w, spatial=False):
    """One stereo chain, in unit-lane order, mapped to physical AUX ports
    with the same map as the protection input. Volume is handled by the
    chain control, so PipeWire must not attenuate the audio a second time.

    With `spatial`, the same sink takes the 7.1 (8-channel) program instead:
    the spatial renderer (8 channels to stereo, docs/SPATIAL-AUDIO.md) runs in
    the same filter graph in front of the voicing, so the Mac still has one
    speaker sink, under the same name and with the same volume control, and
    the voicing, its output stream and everything after it are unchanged.
    Stereo programs leave FC..SR silent, and the renderer passes FL and FR
    through bit-exact. The module carries a load condition on the context
    property spatial_property(m), which only the spatial fragment
    provisioning links (spatial_pipewire_conf) sets: the stereo module
    loads without it, this one with it, never both.
    """
    amps = c["amps"]
    unit = w[0]
    aid = speaker_identity(c)
    bound = voicing_bound(aid)
    if bound is not None and len(bound) != amps:
        raise ValueError(f"voicing_pre_bound_db for {aid}: {len(bound)} lanes, this Mac has {amps}")
    trims = {k: bound[k] for k in range(amps) if bound and bound[k] < 0.0}
    outputs = " ".join(f'"b{unit[p]}:Out"' if unit[p] in trims else f'"voicing:out_{unit[p]}"' for p in range(amps))
    extra_nodes = "".join(
        f' {{ type = builtin name = b{k} label = linear control = {{ "Mult" = {10.0 ** (t / 20.0):.9f} "Add" = 0.0 }} }}'
        for k, t in sorted(trims.items())
    )
    links = "".join(f' {{ output = "voicing:out_{k}" input = "b{k}:In" }}' for k in sorted(trims))
    inputs = '"voicing:in_0" "voicing:in_1"'
    pre_nodes = ""
    lp = voicing_lowpass(aid)
    if lp is not None:
        hz, order = lp
        if hz >= c["rate"] / 2:
            raise ValueError(f"voicing_pre_lowpass for {aid}: {hz} Hz is not below Nyquist at {c['rate']} Hz")
        qs = butterworth_q(order)
        for ch in (0, 1):
            pre_nodes += "".join(
                f' {{ type = builtin name = lp{ch}s{k} label = bq_lowpass control = {{ "Freq" = {hz:.1f} "Q" = {q:.9f} }} }}'
                for k, q in enumerate(qs)
            )
            chain = [f"lp{ch}s{k}" for k in range(len(qs))]
            links += "".join(f' {{ output = "{a}:Out" input = "{b}:In" }}' for a, b in zip(chain, chain[1:]))
            links += f' {{ output = "{chain[-1]}:Out" input = "voicing:in_{ch}" }}'
        inputs = '"lp0s0:In" "lp1s0:In"'
    channels, positions, condition, spatial_node, spatial_prop = 2, "[ FL FR ]", "", "", ""
    if spatial:
        # the renderer's stereo output takes the place of the sink's two
        # inputs; the sink's inputs are the renderer's eight (7.1)
        stereo = inputs.split()
        links = "".join(f' {{ output = "spatial:out_{ch}" input = {stereo[ch]} }}' for ch in (0, 1)) + links
        inputs = " ".join(f'"spatial:in_{i}"' for i in range(SPATIAL_CHANNELS))
        spatial_node = f' {{ type = lv2 name = spatial plugin = "{SPATIAL_PLUGIN}" }}'
        channels, positions = SPATIAL_CHANNELS, SPATIAL_POSITIONS
        spatial_prop = f"\n               sgv2.spatial = true"
    if spatial_variant(c):
        condition = f"\n       condition = [ {{ {spatial_property(m)} = {'true' if spatial else '!true'} }} ]"
    links_line = f"\n               links = [{links} ]" if links else ""
    return f"""
    {{ name = libpipewire-module-filter-chain
       flags = [ nofail ]{condition}
       args = {{
           node.description = "{speakers_name(c)}"
           media.name = "{speakers_name(c)}"
           filter.graph = {{
               nodes = [{spatial_node}{pre_nodes} {{ type = lv2 name = voicing plugin = "https://aurora-silicon.org/lv2/sgv2#voicing-{amps}ch" }}{extra_nodes} ]{links_line}
               inputs = [ {inputs} ]
               outputs = [ {outputs} ]
               # soft-mute = false: a mute or a zero volume reaches the
               # graph only as voicing:volume = 0, which the plugin fades
               # over 20 ms. Without it PipeWire also mutes the stream ahead
               # of the graph, the voicing filters see their input cut in one
               # cycle and ring (a burst on mute and on unmute). PipeWire
               # without the key logs it as unexpected and keeps cutting.
               capture.volumes = [ {{ control = "voicing:volume" min = 0.0 max = 1.0 scale = cubic soft-mute = false }} ]
           }}
           capture.props = {{
               node.name = "sgv2.voicing.{m}"
               node.description = "{speakers_name(c)}"
               media.class = "Audio/Sink"
               # The sink the user sees. A filter-chain sink defaults to
               # node.virtual, and pipewire-pulse then reports it without
               # PA_SINK_HARDWARE, which desktop volume panels drop as a
               # virtual device. The microphone source below opts out the
               # same way.
               node.virtual = false
               device.icon-name = "audio-speakers"
               audio.rate = {c['rate']}
               # Held at the PCM rate like the amps' sink: while the amps
               # wait for a grant this sink runs on another driver, which
               # takes a playing client's rate (44.1 kHz), and the amps can
               # then never start (resampling is off).
               node.force-rate = {c['rate']}
               # And at the speaker PCM's quantum: before the grant this
               # chain runs on another driver, whose quantum a client's
               # latency sets (pw-cat asks 100 ms, clamped to 2048 frames).
               # When the amps' sink takes over at {QUANTUM}, the buffer
               # already queued at 2048 is cut to its first {QUANTUM} frames
               # and the rest (32 ms) of the opening is dropped (#417).
               node.force-quantum = {QUANTUM}
               audio.channels = {channels}
               audio.position = {positions}
               # PipeWire's filter-graph omits softMute/softVolumes when a Props
               # update repeats the current mute or channelVolumes (e.g.
               # `wpctl set-mute 0` when already unmuted), causing audioconvert
               # to clear have_soft_volume and apply channelVolumes a second
               # time ahead of voicing:volume. Pin channelmix gain to unity so
               # audioconvert never attenuates or boosts the stream;
               # voicing:volume owns volume attenuation and, with soft-mute =
               # false above, the mute (silencing at 0.0).
               channelmix.min-volume = 1.0
               channelmix.max-volume = 1.0
               # The first volume in a session that saved none: a new user,
               # and the login screen. WirePlumber starts a node with no
               # device route at 100 %. 0.064 is the 40 % (cubic) it gives
               # a device sink; a saved volume still wins.
               state.default-volume = 0.064
               priority.session = 1000
               node.group = "sgv2.pregrant.{m}"
               node.loop.name = "{SPEAKER_LOOP_NAME}"
               node.loop.class = "{SPEAKER_LOOP_CLASS}"
               sgv2.stage = "voicing-pre"
               sgv2.machine = "{m}"{spatial_prop}
           }}
           playback.props = {{
               node.name = "sgv2.voicing.{m}.out"
               state.restore-props = false
               target.object = "{PROTECT_INPUT}"
               audio.rate = {c['rate']}
               audio.channels = {amps}
               audio.position = {aux(amps)}
               node.group = "sgv2.pregrant.{m}"
               node.loop.name = "{SPEAKER_LOOP_NAME}"
               node.loop.class = "{SPEAKER_LOOP_CLASS}"
               node.passive = true
               stream.dont-remix = true
               channelmix.disable = true
               resample.disable = true
           }}
       }}
    }}
"""


def names(m):
    return {
        "protect": PROTECT_INPUT,
        "protect_out": f"sgv2.protect.{m}.out",
        "speaker": f"sgv2.speaker.{m}",
        "sense": f"sgv2.sense.{m}",
        "group": f"sgv2.speakers.{m}",
        "pregrant_group": f"sgv2.pregrant.{m}",
        "hold": f"sgv2.hold.{m}",
    }


def aux(n, base=0):
    return "[ " + " ".join(f"AUX{base + i}" for i in range(n)) + " ]"


def fixture(m):
    """The machine's recorded device tree and tuning trace, if any."""
    path = os.path.join(HERE, "fixtures", f"{m}.json")
    if not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


def machines():
    """The machines with a fixture, by key."""
    d = os.path.join(HERE, "fixtures")
    return sorted(f[: -len(".json")] for f in os.listdir(d) if f.endswith(".json"))


def machine(m):
    """(description, (unit_channels, sense_ports, wiring hash)) of a
    machine, derived from its fixture."""
    fx = fixture(m)
    if fx is None:
        raise SystemExit(f"{m}: no fixture")
    try:
        w = wiring.derive(fx["hw"], fx["tuning"])
        c = wiring.describe(fx["hw"], w)
    except wiring.Refused as e:
        raise SystemExit(f"{m}: {e}")
    if c["key"] != m:
        raise SystemExit(f"fixtures/{m}.json: its device tree names machine {c['key']}")
    # the speaker tables (voicing_pre_bound_db, voicing_pre_lowpass) are
    # keyed by the bundle's speaker identity, as on a running Mac
    return dict(c, aid=w["aid"], **FIXTURE_DEVICES), (w["unit_channels"], w["sense_ports"], w["hash"])


# Numbers used by offline fixture generation. Runtime graph generation
# requires both device fields from the self-check's live ALSA PCM info.
# hwfact-ok: offline fixtures reproduce the legacy config and never probe or open a card
FIXTURE_DEVICES = {"speaker_dev": 1, "sense_dev": 2}


def pcm_matches(card, pcms):
    # PipeWire's ALSA SPA device emits these properties before WirePlumber
    # applies monitor rules (UCM, ACP/Pro Audio including busy-at-probe PCMs
    # that omit alsa.device, and non-ACP api.alsa.pcm.device nodes).
    paths, ids, pro_paths, non_acp = [], [], [], []
    for dev, direction in pcms:
        if dev is None:
            continue
        stream = "playback" if direction == "p" else "capture"
        match = f'api.alsa.pcm.stream = "{stream}"'
        paths.append(f'            {{ api.alsa.path = "hw:{card},{dev}", {match} }}')
        ids.append(f'            {{ alsa.id = "{card}", alsa.device = {dev}, {match} }}')
        pro_paths.append(f'            {{ alsa.id = "{card}", api.alsa.path = "~^hw:[0-9]+,{dev}(,|$)", {match} }}')
        non_acp.append(f'            {{ api.alsa.card.id = "{card}", api.alsa.pcm.device = {dev}, {match} }}')
    return "\n".join(paths + ids + pro_paths + non_acp)


def raw_matches(card, devices):
    return pcm_matches(card, ((devices[role], direction) for (_, direction), role in wiring.SPEAKER_PCM_IDS.items()))


def pipewire_conf(m, c, w, source=None, voicing_pre=None):
    """The PipeWire file for description `c` (wiring.describe) and map `w`
    (unit_channels, sense_ports, wiring hash)."""
    enabled = voicing_enabled(c.get("board", m)) if voicing_pre is None else voicing_pre
    n = names(m)
    amps, sense = c["amps"], c["sense"]
    # The PCMs' own widths (wiring.pcm_widths). A self-check record written
    # before the description carried them is of a Mac whose PCMs are as wide
    # as its amps: nothing else passed the switch test.
    speaker_pcm, sense_pcm = c.get("speaker_pcm", amps), c.get("sense_pcm", sense)
    speaker_dev = c["speaker_dev"]
    sense_dev = c["sense_dev"]
    uri = f"https://aurora-silicon.org/lv2/sgv2#{c['plugin']}"
    # filter-chain feeds capture channel i to inputs[i] and playback channel
    # j from outputs[j]: the lists put each physical channel on its unit port.
    unit, sense_ports, whash = w[:3]
    # the graph carries sense only to a unit that takes it (wiring.describe)
    sense_ports = sense_ports if sense else []
    inputs = [f'"sgv2:in_{unit[p]}"' for p in range(amps)] + [f'"sgv2:sense_{s}"' for s in sense_ports]
    outputs = [f'"sgv2:out_{unit[p]}"' for p in range(amps)]
    sense_obj = ""
    # A sense PCM whose pointer advances in small chunks (the AOP sense ring:
    # 120 frames) is not period-batched: PipeWire's batch handling would
    # halve its period to 256 and add 256 frames of headroom, and its
    # follower then resyncs (drops frames) on ordinary chunk jitter.
    sense_batch = "" if c["sense_batch"] else "\n            api.alsa.disable-batch = true"
    # The sense is a follower without resampling: PipeWire resyncs it (drops
    # or skips frames, shifting it against the program) when its delay is off
    # target by more than max((quantum + headroom) / 2, 256) frames, so the
    # headroom sets how late a graph cycle may run before the sense shifts.
    if sense:
        sense_obj = f"""
    {{   factory = adapter
        flags = [ nofail ]
        args = {{
            factory.name           = api.alsa.pcm.source
            node.name              = "{n['sense']}"
            state.restore-props    = false
            node.description       = "{c['name']} speaker sense (protection only)"
            media.class            = "Audio/Source/Internal"
            node.link-group        = "{n['group']}"
            api.alsa.path          = "hw:CARD={c['card']},DEV={sense_dev}"
            audio.format           = "S16LE"
            audio.rate             = {c['rate']}
            audio.channels         = {sense_pcm}
            audio.position         = {aux(sense_pcm)}
            api.alsa.period-size   = {QUANTUM}
            api.alsa.headroom      = {c['sense_headroom']}{sense_batch}
            node.group             = "{n['group']}"
            node.loop.name         = "{SPEAKER_LOOP_NAME}"
            node.loop.class        = "{SPEAKER_LOOP_CLASS}"
            node.passive           = true
            priority.driver        = 0
            priority.session       = 0
            node.autoconnect       = false
            node.pause-on-idle     = false
            resample.disable       = true
            channelmix.disable     = true
            # Any volume or mute on the sense source drops the carrier and
            # withdraws the grant: refuse them.
            channelmix.lock-volumes = true
            monitor.channel-volumes = false
        }}
    }}"""
    # The speaker driver wakes on the audio clock where the transport raises
    # period interrupts (wiring.TRANSPORTS speaker_irq): an NTP slew of the
    # system clock then cannot drift the sense follower against it.
    speaker_irq = "\n            api.alsa.disable-tsched = true" if c.get("speaker_irq") else ""
    text = f"""# Generated by packaging/session/gen.py from {source or f'fixtures/{m}.json'}; do not edit.
# speakerguardd v2: the protect stage, the speaker amps and the sense of the {c['name']}.

context.properties = {{
    # Dedicated RT data loop for the speaker protection graph: keeps the
    # 512-frame speaker period deadline isolated from heavier graphs on
    # data-loop.0 (such as the built-in microphone filter-chain in
    # full-duplex calls). Non-speaker nodes default to class data.rt and
    # stay on data-loop.0; only nodes naming {SPEAKER_LOOP_CLASS} use this loop.
    context.data-loops = [
        {{
            loop.rt-prio = -1
            loop.class   = data.rt
            thread.name  = data-loop.0
        }}
        {{
            loop.rt-prio = -1
            loop.class   = {SPEAKER_LOOP_CLASS}
            thread.name  = {SPEAKER_LOOP_NAME}
        }}
    ]
}}

context.objects = [
    {{   factory = adapter
        flags = [ nofail ]
        args = {{
            factory.name           = api.alsa.pcm.sink
            node.name              = "{n['speaker']}"
            state.restore-props    = false
            node.description       = "{c['name']} speaker amps (protected path only)"
            media.class            = "Audio/Sink/Internal"
            # One link group with the sense (the same set as node.group, so
            # scheduling is unchanged): session tools list the pair as part
            # of the protection graph, never as a device sink or source.
            node.link-group        = "{n['group']}"
            api.alsa.path          = "hw:CARD={c['card']},DEV={speaker_dev}"
            audio.format           = "{c['speaker_format']}"
            audio.rate             = {c['rate']}
            audio.channels         = {speaker_pcm}
            audio.position         = {aux(speaker_pcm)}
            api.alsa.period-size   = {QUANTUM}
            api.alsa.headroom      = {c['speaker_headroom']}{speaker_irq}
            node.group             = "{n['group']}"
            node.loop.name         = "{SPEAKER_LOOP_NAME}"
            node.loop.class        = "{SPEAKER_LOOP_CLASS}"
            node.force-quantum     = {QUANTUM}
            node.lock-quantum      = true
            # The PCM runs at audio.rate only and resampling is off. A
            # node's allowed rates do not hold the graph rate: a driver that
            # (re)starts takes the highest rate of its followers, so a lone
            # 44.1 kHz client would move the graph to 44.1 kHz.
            node.force-rate        = {c['rate']}
            priority.driver        = 2000
            priority.session       = 0
            node.autoconnect       = false
            # Idle (unlinked) means paused: the kernel refuses every start
            # without a grant, and a driver kept running here retried its
            # start every quantum after each withdrawal.
            node.pause-on-idle     = true
            resample.disable       = true
            channelmix.disable     = true
            # channelmix.disable still applies volumes, up to +20 dB, and
            # here they would act behind the limiter: refuse them, and any
            # filter graph.
            channelmix.lock-volumes = true
            audioconvert.filter-graph.disable = true
            monitor.channel-volumes = false
        }}
    }}{sense_obj}
    {{   factory = adapter
        flags = [ nofail ]
        args = {{
            factory.name           = support.null-audio-sink
            node.name              = "{n['hold']}"
            node.description       = "{c['name']} speaker protection hold (no device)"
            media.class            = "Audio/Sink/Internal"
            # No device, outside the amps' group, acting as the priority-0
            # timer driver for {n['pregrant_group']} while the amps are
            # unlinked (pre-grant and post-withdrawal hold). Keeps the speaker
            # chain's forced {QUANTUM}-frame quantum off unrelated hardware
            # drivers such as the built-in microphone array (#431) without
            # waking the amps before the grant, and avoids support.node.driver's
            # upstream withdrawal catch-up burst (stale last_time when yielding
            # to a higher-priority driver). The session helper also links the
            # protect stage's output here while the speakers are wanted so the
            # stage keeps running between a stream's end and the grant's end;
            # with nothing playing and unlinked it pauses at 0 cycles.
            audio.rate             = {c['rate']}
            node.force-rate        = {c['rate']}
            # at the amps' quantum from the first frame (see the voicing sink)
            node.force-quantum     = {QUANTUM}
            node.lock-quantum      = true
            audio.channels         = {amps}
            audio.position         = {aux(amps)}
            node.group             = "{n['pregrant_group']}"
            node.loop.name         = "{SPEAKER_LOOP_NAME}"
            node.loop.class        = "{SPEAKER_LOOP_CLASS}"
            node.driver            = true
            priority.driver        = 0
            priority.session       = 0
            node.autoconnect       = false
            node.pause-on-idle     = true
            resample.disable       = true
            channelmix.disable     = true
            monitor.channel-volumes = false
        }}
    }}
]

context.modules = [
    {{   name = libpipewire-module-filter-chain
        flags = [ nofail ]
        args = {{
            node.description = "{c['name']} speaker protection"
            media.name       = "{c['name']} speaker protection"
            filter.graph = {{
                nodes = [
                    {{ type = lv2 name = sgv2 plugin = "{uri}" }}
                ]
                inputs  = [ {" ".join(inputs)} ]
                outputs = [ {" ".join(outputs)} ]
            }}
            capture.props = {{
                node.name          = "{n['protect']}"
                state.restore-props = false
                node.description   = "{c['name']} speaker protection input (internal)"
                # Internal, like the amps' sink: desktops neither offer it as
                # an output nor resolve their volume keys through the voicing
                # to it (its name looks like hardware), where any volume or
                # mute drops the carrier and the grant.
                media.class        = "Audio/Sink/Internal"
                audio.rate         = {c['rate']}
                node.force-rate    = {c['rate']}
                # at the amps' quantum from the first frame (see the voicing sink)
                node.force-quantum = {QUANTUM}
                audio.channels     = {amps + sense}
                audio.position     = {aux(amps + sense)}
                priority.session   = 0
                priority.driver    = 0
                node.group         = "{n['pregrant_group']}"
                node.loop.name     = "{SPEAKER_LOOP_NAME}"
                node.loop.class    = "{SPEAKER_LOOP_CLASS}"
                node.lock-quantum  = true
                node.pause-on-idle = false
                # Runs while anything feeds it or its output is linked (the
                # amps, or the hold while the speakers are wanted), on
                # whichever driver that brings: the plugin beats before the
                # grant, which waits for it, and before the amps are linked.
                # With nothing playing it stops, as macOS stops its speaker
                # engine after the last client.
                stream.dont-remix  = true
                channelmix.disable = true
                # Its name is the legacy raw speaker sink, so WirePlumber or a
                # mixer may target it; any volume or mute drops the carrier and
                # withdraws the grant: refuse them.
                channelmix.lock-volumes = true
                resample.disable   = true
                sgv2.stage         = "protect"
                sgv2.machine       = "{m}"
                # The wiring this stage was built with; the session helper
                # reports it, and the supervisor grants only for the wiring
                # the self-check proved.
                sgv2.wiring        = "{whash}"
            }}
            playback.props = {{
                node.name          = "{n['protect_out']}"
                state.restore-props = false
                node.description   = "{c['name']} speaker protection output"
                audio.rate         = {c['rate']}
                audio.channels     = {amps}
                audio.position     = {aux(amps)}
                node.group         = "{n['pregrant_group']}"
                node.loop.name     = "{SPEAKER_LOOP_NAME}"
                node.loop.class    = "{SPEAKER_LOOP_CLASS}"
                node.autoconnect   = false
                node.dont-reconnect = true
                # Not passive: a link from here (to the amps, or to the hold)
                # keeps the stage and the amps running with no client, until
                # the session helper unlinks it.
                node.passive       = false
                node.pause-on-idle = false
                stream.dont-remix  = true
                channelmix.disable = true
                # Behind the limiter, as the amps' sink: mixers can list this
                # stream, and neither a volume set on it nor a filter graph
                # loaded into it may reach the amps.
                channelmix.lock-volumes = true
                audioconvert.filter-graph.disable = true
                resample.disable   = true
            }}
        }}
    }}
]
"""
    if not enabled:
        return text
    modules = voicing_conf(m, c, w)
    if spatial_variant(c):
        modules += voicing_conf(m, c, w, spatial=True)
    return text.rsplit("]", 1)[0] + modules + "]\n"


RAW_RULES = "59-sgv2-raw.conf"
SPEAKER_TARGET = "sgv2-speaker-target.lua"
SPEAKER_TARGET_DIR = "/run/speakerguardd-graph/wireplumber"
# Exists while this boot's raw-PCM rules are in force: speakerguardd v2 owns
# the speaker PCM. alsa-ucm-conf-aurora's macaudio HiFi verb then has no
# Speaker device (its node would be disabled anyway), so desktops list no
# "Speakers" port of the card beside the voicing sink, and WirePlumber's UCM
# probe never opens the raw speaker PCM.
UCM_MARKER = "speakerguardd-owns-speakers"


def wireplumber_raw_conf(card, devices, card_name=None, speakers_only=False):
    """Only the rules that keep WirePlumber off the raw speaker and sense
    PCMs: written by provisioning on
    every v2 boot and linked for every user from the start of the session,
    before the self-check has generated the graph. Without them a session
    that starts during the self-check probes the raw PCMs (open, hw_params,
    prepare, close on the shared speaker port), which latched 'bad TDM
    clock' on an amp of the MacBook Air M2 (KFIX 11-07).

    With the card's name (api.alsa.card.name, the macaudio card's short
    name), the card's ALSA device gets no pro-audio profile: it offers only
    the same raw PCMs again, and probing it opens every PCM of the card.
    A card with no PCM but the speaker and sense ones (speakers_only, the
    J616s: its jack is a card of its own) is hidden from clients as well
    (asahi.hide-device, asahi-audio's asahi-hide-devices.lua): its only
    port is the speakers, which the voicing sink is. WirePlumber keeps the
    device and its profile, whose verb sets the speaker front-end's mux."""
    device = ""
    if card_name:
        hide = "\n                asahi.hide-device = true" if speakers_only else ""
        device = f"""
    # The speaker card's ALSA device{" (speakers and sense only)" if speakers_only else ""}.
    {{
        matches = [
            {{ device.name = "~alsa_card.*", api.alsa.card.name = "{card_name}" }}
        ]
        actions = {{
            update-props = {{
                api.acp.disable-pro-audio = true{hide}
            }}
        }}
    }}"""
    return f"""# Generated by speakerguardd-provision; do not edit.
# speakerguardd v2 owns the speaker card {card}: no WirePlumber node for its raw speaker or sense PCM.

monitor.alsa.rules = [
    {{
        matches = [
{raw_matches(card, devices)}
        ]
        actions = {{
            update-props = {{
                node.disabled = true
            }}
        }}
    }}{device}
]
"""


def speaker_target_hook():
    """Never pick internal protection-boundary nodes as WirePlumber targets."""
    return """-- Generated by speakerguardd for the speaker protection graph.
-- Never pick internal protection-boundary nodes as WirePlumber targets (#478).
local cutils = require ("common-utils")
local lutils = require ("linking-utils")
local log = Log.open_topic ("s-linking")

local function is_protected_target (target)
  local name = target and target.properties ["node.name"]
  return type (name) == "string" and (
    name:match ("^sgv2%.speaker%.") ~= nil or
    name:match ("^sgv2%.sense%.") ~= nil or
    name:match ("^sgv2%.hold%.") ~= nil
  )
end

local function clear_target (event, si_flags)
  event:set_data ("target", nil)
  si_flags.has_defined_target = false
  si_flags.has_node_defined_target = false
  si_flags.can_passthrough = false
end

SimpleEventHook {
  name = "linking/sgv2-speaker-target-defined",
  after = "linking/find-defined-target",
  before = {
    "linking/find-audio-group-target",
    "linking/find-filter-target",
    "linking/find-media-role-target",
    "linking/find-media-role-sink-target",
    "linking/find-default-target",
    "linking/find-best-target",
    "linking/get-filter-from-target",
    "linking/prepare-link",
  },
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "select-target" },
    },
  },
  execute = function (event)
    local _, _, si, si_props, si_flags, target =
        lutils:unwrap_select_target_event (event)
    if not is_protected_target (target) then
      return
    end
    log:info (si, string.format ("... refusing internal sgv2 target: %s (%s)",
        tostring (target.properties ["node.name"]),
        tostring (target.properties ["node.id"])))
    clear_target (event, si_flags)
    if cutils.parseBool (si_props ["node.dont-fallback"]) then
      if not cutils.parseBool (si_props ["node.linger"]) then
        local node = si:get_associated_proxy ("node")
        lutils.sendClientError (event, node, -2, "defined target not found")
        node:request_destroy ()
        log:info (si, "... destroyed node as internal sgv2 target is not linkable")
      else
        log:info (si, "... waiting as dont-fallback is set on refused internal sgv2 target")
      end
      event:stop_processing ()
    end
  end
}:register ()

SimpleEventHook {
  name = "linking/sgv2-speaker-target",
  after = {
    "linking/find-defined-target",
    "linking/find-audio-group-target",
    "linking/find-filter-target",
    "linking/find-media-role-target",
    "linking/find-media-role-sink-target",
    "linking/find-default-target",
    "linking/find-best-target",
    "linking/get-filter-from-target",
  },
  before = "linking/prepare-link",
  interests = {
    EventInterest {
      Constraint { "event.type", "=", "select-target" },
    },
  },
  execute = function (event)
    local _, _, si, _, si_flags, target =
        lutils:unwrap_select_target_event (event)
    if not is_protected_target (target) then
      return
    end
    log:info (si, string.format ("... refusing internal sgv2 target: %s (%s)",
        tostring (target.properties ["node.name"]),
        tostring (target.properties ["node.id"])))
    clear_target (event, si_flags)
  end
}:register ()
"""


def wireplumber_conf(m, c, source=None, voicing_pre=None, hook=None):
    enabled = voicing_enabled(c.get("board", m)) if voicing_pre is None else voicing_pre
    hook = hook or os.path.join(SPEAKER_TARGET_DIR, SPEAKER_TARGET)
    card = c["card"]
    devices = {role: c[role] for role in wiring.SPEAKER_PCM_IDS.values()}
    text = f"""# Generated by packaging/session/gen.py from {source or f'fixtures/{m}.json'}; do not edit.
# speakerguardd v2 on the {c['name']}: the only path to the speaker amps is the protect stage.

# Keep the standard linking policy usable even if the optional hook fails.
wireplumber.components = [
    {{ name = {json.dumps(hook)}, type = script/lua, provides = hooks.linking.sgv2-speaker-target }}
    {{ type = virtual, provides = policy.sgv2-speaker, wants = [ hooks.linking.sgv2-speaker-target ] }}
]
wireplumber.profiles = {{
    main = {{ policy.sgv2-speaker = required }}
    policy = {{ policy.sgv2-speaker = required }}
}}

monitor.alsa.rules = [
    # WirePlumber's own nodes for the speaker PCM and the sense PCM (UCM and
    # pro-audio profiles alike): never created, so no rule (aurora-audio's
    # software-dsp, volume locks) can make a second path to the amps. These
    # rules see only the ALSA monitor's nodes, never sgv2's own.
    {{
        matches = [
{raw_matches(card, devices)}
        ]
        actions = {{
            update-props = {{
                node.disabled = true
            }}
        }}
    }}
]

node.software-dsp.rules = [
    # The machine's voicing in front of the protect stage. Not hidden: the
    # session helper must see the protect stage's ports.
    {{
        matches = [
            {{ node.name = "{PROTECT_INPUT}", sgv2.stage = "protect", sgv2.machine = "{m}" }}
        ]
        actions = {{
            create-filter = {{
                filter-path = "/usr/share/asahi-audio/{m}/graph.json"
            }}
        }}
    }}
]
"""
    if enabled:
        # Do not create the interim software-dsp filter as well.
        text = text[:text.index("node.software-dsp.rules = [")] + "node.software-dsp.rules = []\n"
    return text


# ---------------------------------------------------------------- microphones
#
# The built-in microphone graph, per machine with a microphone array
# (wiring.read_mic_dt; recorded in the fixture's "mic"):
#
#     microphone array (ALSA, raw channels) ──► sgv2_mic ──► "<Mac> Microphone"
#
# - The array's capture PCM is an ALSA node of sgv2's own, opened as
#   hw:CARD=<card>,DEV=<n>. It is Audio/Source/Internal: the filter captures
#   it by name, desktops and applications list only the processed source,
#   named as macOS names it ("MacBook Air Microphone", wiring.family_name).
# - The processed source is a filter-chain around the sgv2_mic plugin, which
#   runs the blob provisioning compiled from this Mac's own tuning
#   (/run/speakerguardd/mic.bin). It has the priority aurora-audio gives its
#   microphone filter, so the headset rules that sit above that still do.
# - WirePlumber's own node for the array's PCM is disabled. aurora-audio's
#   microphone filter (its node.software-dsp rule for hw:<card>,<n>) is
#   attached to that node, so with these files there is exactly one
#   processed source, and without them aurora-audio's is unchanged.
# - The processed source follows the card's "Internal Mic Jack" (the lid,
#   the control UCM's JackControl names for the distribution's own graph):
#   the filter-chain is its own PipeWire client (`pipewire -c` the chain
#   file), which speakerguardd-session's `mic` watcher, started by PipeWire
#   with the PipeWire file (context.exec), runs only while the jack reads
#   connected. With the lid closed the source is gone, so applications move
#   to another input and desktops stop offering it; with the lid open it is
#   back under its name, so WirePlumber restores it as the default input it
#   was. A card without that control keeps the chain running always.
# These files are never installed statically: speakerguardd-provision
# writes them into /run only after the blob compiled and the packaged plugin
# ran it, and removes them otherwise; a session links the pair or neither
# (the chain file is not linked: the watcher runs it by its path).
MIC_PIPEWIRE = "sgv2-mic-{}.conf"
MIC_WIREPLUMBER = "61-sgv2-mic-{}.conf"
MIC_CHAIN = "sgv2-mic-{}.chain.conf"
MIC_TARGET = "sgv2-mic-target.lua"
# Where provisioning writes the chain file, and the helper that runs it, as
# the shipped reference files name them (provisioning names its own).
MIC_CHAIN_DIR = "/run/speakerguardd-graph/mic/chain"
MIC_HELPER = "/usr/libexec/speakerguardd/speakerguardd-session"
MIC_PRIORITY = 2005
MIC_RAW_PRIORITY = 100
MIC_PARAMS = "/run/speakerguardd/mic.bin"

SPATIAL_PIPEWIRE = "sgv2-spatial-{}.conf"
SPATIAL_PARAMS = "/run/speakerguardd/spatial.bin"
SPATIAL_PLUGIN = "https://aurora-silicon.org/lv2/sgv2#spatial-8ch"
SPATIAL_CHANNELS = 8
SPATIAL_POSITIONS = "[ FL FR FC LFE RL RR SL SR ]"
# The rate every spatial blob is compiled for (provisioning's spatial_step);
# the renderer is silent at any other.
SPATIAL_RATE = 48000


def spatial_property(m):
    """The PipeWire context property that selects the spatial speaker sink
    of machine `m`: set only by the spatial fragment."""
    return f"sgv2.spatial.{m}"


def spatial_variant(c):
    """Whether the speaker graph of description `c` carries the spatial
    variant of its sink: a Mac with more than one speaker amp (the ones
    provisioning compiles a spatial blob for, when the bundle advertises
    spatial playback) at the rate the blob is compiled for. A mono Mac's
    graph stays exactly as it was."""
    return c["amps"] >= 2 and c["rate"] == SPATIAL_RATE


def spatial_pipewire_conf(m, name, rate=SPATIAL_RATE, source=None, family=None):
    """The spatial fragment: selects the 7.1 variant of `sgv2.voicing.<m>`.

    Written into /run/speakerguardd-graph/spatial/pipewire only when
    provisioning compiles a valid bound spatial blob for this Mac, and
    linked for the session only while that blob is whole (spatial_ready).
    It sets one context property; the speaker graph (pipewire_conf) loads
    its sink with the spatial renderer in front of the voicing when the
    property is set, and the stereo sink otherwise. So the Mac lists one
    speaker sink, "<Mac> Speakers", either way, as macOS does: no second
    sink, no node of its own, and nothing after the voicing changes.
    """
    spk = speakers_name({"family": family or wiring.family_name(None, name), "name": name})
    return f"""# Generated by packaging/session/gen.py from {source or f'fixtures/{m}.json'}; do not edit.
# speakerguardd v2: 7.1 spatial audio for the {spk}.
# The speaker graph (sgv2-{m}.conf) then loads "{spk}" with the spatial
# renderer in front of the voicing: one speaker sink, 8 channels in
# (stereo passes through bit-exact), the same name and volume.

context.properties = {{
    {spatial_property(m)} = true
}}
"""


def speakers_name(c):
    """The voicing sink's name, the only speaker node desktops list: what
    macOS calls the Mac's speakers ("MacBook Air Speakers"), from the
    device tree (wiring.family_name)."""
    family = c.get("family") or wiring.family_name(None, c.get("name"))
    return f"{family} Speakers" if family else f"{c['name']} speakers"


def mic_name(d):
    """The processed microphone's name, as macOS calls the Mac's built-in
    microphone ("MacBook Air Microphone")."""
    family = d.get("family") or wiring.family_name(d.get("machine_model"), d.get("kind"))
    return f"{family} Microphone" if family else "Built-in Microphone"


def mic_names(k):
    return {"raw": f"sgv2.mic.raw.{k}", "capture": f"sgv2.mic.{k}.in", "source": f"sgv2.mic.{k}"}


def mic_machine(m):
    """The description (wiring.describe_mic) of fixture `m`'s microphone
    array, or None when the machine has none."""
    fx = fixture(m)
    if fx is None:
        raise SystemExit(f"{m}: no fixture")
    if not fx.get("mic"):
        return None
    mic = dict(fx["mic"])
    # Fixtures predate the root model: name the Mac from its speaker card.
    mic.setdefault("kind", wiring.family_name(fx["hw"].get("machine_model"), fx["hw"].get("model")))
    try:
        d = wiring.describe_mic(mic)
    except wiring.Refused as e:
        raise SystemExit(f"{m}: {e}")
    if d["key"] != m:
        raise SystemExit(f"fixtures/{m}.json: its microphone card is the {d['key']}'s")
    return d


def mic_pipewire_conf(d, source=None, helper=MIC_HELPER, chain=None):
    """The PipeWire file for microphone description `d` (wiring.describe_mic;
    on a running Mac with the live card's PCM): the raw array, and the
    watcher that runs the processed source's filter-chain (`chain`, the
    file mic_chain_conf writes) while the card's mic jack reads connected."""
    k, n, ch = d["key"], mic_names(d["key"]), d["channels"]
    chain = chain or os.path.join(MIC_CHAIN_DIR, MIC_CHAIN.format(k))
    return f"""# Generated by packaging/session/gen.py from {source or f'fixtures/{k}.json'}; do not edit.
# speakerguardd v2: the built-in microphone of the {k.upper()}, processed with the Mac's own tuning.

context.objects = [
    {{   factory = adapter
        flags = [ nofail ]
        args = {{
            factory.name           = api.alsa.pcm.source
            node.name              = "{n['raw']}"
            node.description       = "{mic_name(d)} raw array (internal)"
            # Internal: the filter captures it by name; desktops and
            # apps list only the processed source.
            media.class            = "Audio/Source/Internal"
            # The same PCM as hw:{d['card']},{d['dev']}, under the name no
            # aurora-audio rule matches (WirePlumber's own node for it is
            # disabled while this file is linked).
            api.alsa.path          = "hw:CARD={d['card']},DEV={d['dev']}"
            audio.rate             = {d['rate']}
            audio.channels         = {ch}
            audio.position         = {aux(ch)}
            # Internal: never listed or chosen as a user default.
            priority.driver        = {MIC_RAW_PRIORITY}
            priority.session       = {MIC_RAW_PRIORITY}
            channelmix.disable     = true
            monitor.channel-volumes = false
            device.icon-name       = "audio-input-microphone"
        }}
    }}
]

# The processed source ("{mic_name(d)}") is the filter-chain in
# {os.path.basename(chain)}, a PipeWire client of its own. The watcher runs it
# while {d['card']}'s "Internal Mic Jack" reads connected (the lid is open),
# and always on a card without that control. It ends with this PipeWire.
context.exec = [
    {{   path = "{helper}"
        args = [ "mic" "--card" "{d['card']}" "--chain" "{chain}" ]
    }}
]
"""


def mic_chain_conf(d, source=None):
    """The processed source's filter-chain for microphone description `d`,
    a PipeWire client configuration (`pipewire -c`, as PipeWire's own
    filter-chain.conf): speakerguardd-session's `mic` watcher runs it while
    the card's mic jack reads connected."""
    k, n, ch = d["key"], mic_names(d["key"]), d["channels"]
    inputs = " ".join(f'"mic:in_{i}"' for i in range(ch))
    return f"""# Generated by packaging/session/gen.py from {source or f'fixtures/{k}.json'}; do not edit.
# speakerguardd v2: the built-in microphone of the {k.upper()}, processed with the Mac's own tuning.
# A PipeWire client (pipewire -c this file), run by speakerguardd-session's
# microphone watcher while the card's "Internal Mic Jack" reads connected.

context.spa-libs = {{
    audio.convert.* = audioconvert/libspa-audioconvert
    support.*       = support/libspa-support
}}

context.modules = [
    {{   name = libpipewire-module-rt
        args = {{ }}
        flags = [ ifexists nofail ]
    }}
    {{   name = libpipewire-module-protocol-native }}
    {{   name = libpipewire-module-client-node }}
    {{   name = libpipewire-module-adapter }}
    {{   name = libpipewire-module-filter-chain
        args = {{
            node.description = "{mic_name(d)}"
            media.name       = "{mic_name(d)}"
            filter.graph = {{
                nodes = [
                    {{ type = lv2 name = mic plugin = "https://aurora-silicon.org/lv2/sgv2#mic-{ch}ch" }}
                ]
                inputs  = [ {inputs} ]
                outputs = [ "mic:out" ]
            }}
            # The blob is for this rate only (the plugin is silent at any
            # other): both streams stay at it, and their converters
            # resample when the graph runs at another rate.
            capture.props = {{
                node.name          = "{n['capture']}"
                node.description   = "{mic_name(d)} input (internal)"
                audio.rate         = {d['rate']}
                audio.channels     = {ch}
                audio.position     = {aux(ch)}
                target.object      = "{n['raw']}"
                # Only ever the array: never moved to another source.
                node.dont-fallback = true
                node.passive       = true
                stream.dont-remix  = true
                sgv2.stage         = "mic"
                sgv2.machine       = "{k}"
            }}
            playback.props = {{
                node.name          = "{n['source']}"
                node.description   = "{mic_name(d)}"
                media.class        = "Audio/Source"
                audio.rate         = {d['rate']}
                audio.channels     = 1
                audio.position     = [ MONO ]
                priority.driver    = {MIC_PRIORITY}
                priority.session   = {MIC_PRIORITY}
                node.passive       = true
                node.virtual       = false
                device.icon-name   = "audio-input-microphone"
                sgv2.stage         = "mic"
                sgv2.machine       = "{k}"
            }}
        }}
    }}
]
"""


def mic_target_hook(d):
    """Keep an explicit capture target across a temporary headset fallback."""
    name = mic_names(d["key"])["source"]
    return f"""-- Generated by speakerguardd for the processed built-in microphone.
local lutils = require ("linking-utils")
SimpleEventHook {{
  name = "linking/sgv2-mic-target",
  after = "linking/find-defined-target",
  before = "linking/prepare-link",
  interests = {{
    EventInterest {{
      Constraint {{ "event.type", "=", "select-target" }},
    }},
  }},
  execute = function (event)
    local _, _, _, props, flags = lutils:unwrap_select_target_event (event)
    -- When the lid closes, find-defined-target clears has_defined_target
    -- but can leave has_node_defined_target from the previous scan. Then
    -- prepare-link treats the fallback headset as the requested device
    -- and writes target.node = -1, masking the mic name on reopen (#433).
    if props ["target.object"] == {json.dumps(name)} and
        props ["media.class"] == "Stream/Input/Audio" and not flags.has_defined_target then
      flags.has_node_defined_target = false
    end
  end
}}:register ()
"""


def mic_wireplumber_conf(d, source=None, hook=None):
    hook = hook or os.path.join(MIC_CHAIN_DIR, MIC_TARGET)
    k = d["key"]
    # The low-power microphone's PCM (lpai), where the running card has one,
    # is never a user source: it stays a kernel ALSA device (behind its own
    # capture indicator), so WirePlumber's node for it is disabled as well.
    matches = pcm_matches(d["card"], ((d["dev"], "c"), (d.get("lpmic_dev"), "c")))
    return f"""# Generated by packaging/session/gen.py from {source or f'fixtures/{k}.json'}; do not edit.
# speakerguardd v2 on the {k.upper()}: the built-in microphone is sgv2's processed source.

# Keep the standard linking policy usable even if the optional hook fails.
wireplumber.components = [
    {{ name = {json.dumps(hook)}, type = script/lua, provides = hooks.linking.sgv2-mic-target }}
    {{ type = virtual, provides = policy.sgv2-mic, wants = [ hooks.linking.sgv2-mic-target ] }}
]
wireplumber.profiles = {{
    main = {{ policy.sgv2-mic = required }}
    policy = {{ policy.sgv2-mic = required }}
}}

monitor.alsa.rules = [
    # WirePlumber's own node for the microphone array's PCM (UCM and
    # pro-audio profiles alike): never created, so aurora-audio's microphone
    # filter, which is attached to it, is not created either. sgv2's own
    # nodes (sgv2-mic-{k}.conf) are the array and the processed source.
    {{
        matches = [
{matches}
        ]
        actions = {{
            update-props = {{
                node.disabled = true
            }}
        }}
    }}
]
"""



SELFCHECK_BOUND = ("board", "kernel", "params_sha256", "wiring", "audio")


def _read_bind(path):
    try:
        with open(path) as f:
            return dict(l.split("=", 1) for l in f.read().splitlines() if "=" in l)
    except OSError:
        return {}


def _write_atomic(path, text, mode=0o644):
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, text.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)


def selfcheck_record_matches(report, bind):
    """Require agreement between the flat proof and its graph description."""
    r = report["record"]
    c = report.get("machine")
    if bind.get("result") != "pass" or r.get("result") != "pass" or not c:
        return False
    for key in SELFCHECK_BOUND:
        default = "-" if key == "audio" else None
        if str(r.get(key, default)) != bind.get(key, default):
            return False
    return all(k in r and k in c and r[k] == c[k] and str(r[k]) == bind.get(k)
               for k in wiring.SPEAKER_ENDPOINT_FIELDS)


def generate_graph(state, pipewire_dir, wireplumber_dir, log=None):
    """Generate the PipeWire and WirePlumber speaker graph files from a
    passing, bound self-check record."""
    with open(os.path.join(state, "selfcheck.json")) as f:
        report = json.load(f)
    rec, w, c = report["record"], report["wiring"], report.get("machine")
    if rec["result"] != "pass":
        raise SystemExit("the self-check has not passed: nothing to generate")
    if not c:
        raise SystemExit("the self-check record has no machine description: run it again")
    units = wiring.qualification(state, rec["board"], os.uname().release)
    qualification_policy(rec["board"], units)
    m = rec["key"]
    c = dict(c, board=rec["board"], aid=w.get("aid"))
    enabled = runtime_voicing_enabled(rec["board"])
    bind_path = os.path.join(state, "provision.bind")
    bound_mode = False
    if os.path.exists(bind_path):
        with open(bind_path) as f:
            bound_mode = any(line.strip() == "voicing_pre=true" for line in f)
    if enabled != bound_mode:
        raise SystemExit("voicing gate changed since compilation: run speakerguardd-provision again")
    try:
        with open(os.path.join(state, "provision.json")) as f:
            provisioned = json.load(f)
    except (OSError, ValueError) as e:
        raise SystemExit(f"the provisioning record cannot be read ({e}): run speakerguardd-provision again")
    # The graph and raw-PCM exclusions must describe the same ALSA
    # endpoints. Older records without device numbers are regenerated.
    for field in wiring.SPEAKER_ENDPOINT_FIELDS:
        if field not in c or field not in provisioned or c[field] != provisioned[field]:
            raise SystemExit(f"{field} changed between provisioning and self-check: run both again")
    if not selfcheck_record_matches(report, _read_bind(os.path.join(state, "selfcheck.bind"))):
        raise SystemExit("the self-check report and binding disagree: run it again")
    if type(c["speaker_dev"]) is not int or (c["sense"] and type(c["sense_dev"]) is not int):
        raise SystemExit("the self-check record does not identify the required speaker PCMs: run it again")
    if enabled and provisioned.get("aid") != c["aid"]:
        raise SystemExit(f"the self-check record names speaker identity {c['aid']!r}, the provisioned bundle "
                         f"{provisioned.get('aid')!r}: run speakerguardd-provision and the self-check again")
    src = f"the self-check of {rec['board']} ({rec['kernel']})"
    hook = os.path.abspath(os.path.join(wireplumber_dir, SPEAKER_TARGET))
    for d, name, text in (
        (pipewire_dir, f"sgv2-{m}.conf", pipewire_conf(m, c, (w["unit_channels"], w["sense_ports"], w["hash"]), src, voicing_pre=enabled)),
        (wireplumber_dir, SPEAKER_TARGET, speaker_target_hook()),
        (wireplumber_dir, f"60-sgv2-{m}.conf", wireplumber_conf(m, c, src, voicing_pre=enabled, hook=hook)),
    ):
        os.makedirs(d, mode=0o755, exist_ok=True)
        os.chmod(d, 0o755)  # the seat user's PipeWire and WirePlumber read it, whatever the caller's umask
        _write_atomic(os.path.join(d, name), text)
        if log is not None:
            log(f"wrote {os.path.join(d, name)}")


def outputs():
    for m in machines():
        c, w = machine(m)
        yield os.path.join(PKG, "pipewire", f"sgv2-{m}.conf"), pipewire_conf(m, c, w)
        yield os.path.join(PKG, "wireplumber", f"60-sgv2-{m}.conf"), wireplumber_conf(m, c)
        d = mic_machine(m)
        if d is not None:
            yield os.path.join(PKG, "pipewire", MIC_PIPEWIRE.format(m)), mic_pipewire_conf(d)
            yield os.path.join(PKG, "pipewire", MIC_CHAIN.format(m)), mic_chain_conf(d)
            yield os.path.join(PKG, "wireplumber", MIC_WIREPLUMBER.format(m)), mic_wireplumber_conf(d)


def main():
    check = "--check" in sys.argv[1:]
    stale = 0
    for path, text in outputs():
        old = open(path).read() if os.path.exists(path) else None
        if old == text:
            continue
        if check:
            print(f"stale: {os.path.relpath(path, PKG)}")
            stale += 1
        else:
            with open(path, "w") as f:
                f.write(text)
            print(f"wrote {os.path.relpath(path, PKG)}")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
