#!/usr/bin/env python3
"""Professional Amastan pilot film — creative mix of VIDEOS STOCK B-roll, UI, and cards."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import edge_tts
import imageio_ffmpeg

STOCK = Path("/home/odinzero/Desktop/VIDEOS STOCK")
ROOT = Path(__file__).resolve().parents[2] / "docs/video/pilot-2026-07"
WORK = ROOT / ".montage-stock-pro"
OUT = ROOT / "Amastan-Pilot-Professional-Stock.mp4"
DESK_OUT = STOCK / "Amastan-Pilot-Professional-Stock.mp4"

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
W, H, FPS = 1920, 1080, 24
NAVY = "0x070D1A"
VOICE = "en-US-AndrewNeural"
RATE = "+5%"
XFADE = 0.55
PAD = 0.30

CEO = STOCK / "_STUDIO/01-PRIMARY-EXPORTS/video-1-ceo"
CARDS = STOCK / "_STUDIO/graphics/cards"
IT1 = STOCK / "video-3-it1"
SCREENS = IT1 / "screen-record/clips"
TITLES = IT1 / "titles"

# Narrative arc: open → problem → platform → user journeys → ops → vision → CTA
SCENES = [
    {
        "id": "open",
        "kind": "card",
        "src": CARDS / "v1-open.png",
        "xfade": "fade",
        "say": (
            "Amastan — secure web gateway for the modern enterprise. "
            "Protection at the edge, governance in one place."
        ),
    },
    {
        "id": "ch-a",
        "kind": "card",
        "src": TITLES / "v3-chapter-a.png",
        "xfade": "wipeleft",
        "say": "Part one — architecture built for your infrastructure.",
    },
    {
        "id": "05",
        "kind": "broll",
        "src": CEO / "05-lanes-merge.mp4",
        "xfade": "slideright",
        "say": (
            "Security teams juggle too many tools. Amastan merges policy, AI classification, "
            "and audit into one lane — fast at the edge, explainable to leadership."
        ),
    },
    {
        "id": "00a",
        "kind": "broll",
        "src": STOCK / "video-2-roadmap/R02/R02-coverr-glass-building-entrance.mp4",
        "xfade": "fade",
        "say": (
            "Legacy gateways are costly, slow to change, and hard to defend in audits. "
            "You need one answer: what was allowed, blocked, or isolated — and why."
        ),
    },
    {
        "id": "06",
        "kind": "broll",
        "src": CEO / "06-sovereignty.mp4",
        "xfade": "circleopen",
        "say": (
            "Unlike cloud-only options, Amastan runs in your VPC or data center. "
            "Data stays sovereign. Latency stays low. Visibility stays complete."
        ),
    },
    {
        "id": "ch-b",
        "kind": "card",
        "src": TITLES / "v3-chapter-b.png",
        "xfade": "wipeleft",
        "say": "Part two — decisions in real time.",
    },
    {
        "id": "dash",
        "kind": "screen",
        "src": SCREENS / "I10-overview-security.mp4",
        "xfade": "fade",
        "say": (
            "The executive dashboard shows throughput, threat activity, and platform health — "
            "allows, blocks, isolation sessions, and trends your board can trust."
        ),
    },
    {
        "id": "11",
        "kind": "screen",
        "src": SCREENS / "I11-traffic-log.mp4",
        "xfade": "slideleft",
        "say": (
            "Traffic is the live decision feed: who, where, allow or block, and why — "
            "not a slide deck, the running system."
        ),
    },
    {
        "id": "15",
        "kind": "broll",
        "src": CEO / "10-allow-lobby.mp4",
        "xfade": "fade",
        "say": "For employees, trusted sites simply work. Security stays invisible.",
    },
    {
        "id": "15b",
        "kind": "broll",
        "src": CEO / "11-rbi-museum.mp4",
        "xfade": "circleopen",
        "say": (
            "When a site is risky but still required, users browse in remote browser isolation — "
            "content sealed away from the endpoint."
        ),
    },
    {
        "id": "block",
        "kind": "screen",
        "src": ROOT / "scenes/live/16-block-with-typing.mp4",
        "xfade": "fade",
        "say": (
            "When risk is too high, access stops with a branded block page and a clear appeal path — "
            "not a confusing browser error."
        ),
    },
    {
        "id": "ch-c",
        "kind": "card",
        "src": TITLES / "v3-chapter-c.png",
        "xfade": "wipeleft",
        "say": "Part three — monitor and prove it.",
    },
    {
        "id": "18",
        "kind": "screen",
        "src": SCREENS / "I18-grafana-overview.mp4",
        "xfade": "slideright",
        "say": (
            "Grafana is embedded for deeper observability — the same metrics stack "
            "your IT team already knows."
        ),
    },
    {
        "id": "19",
        "kind": "screen",
        "src": SCREENS / "I19-windows-agent-ui.mp4",
        "xfade": "fade",
        "say": (
            "The Windows agent keeps company PCs on the Amastan path — enrolled endpoints, "
            "heartbeat, and proxy policy applied at logon."
        ),
    },
    {
        "id": "ch-d",
        "kind": "card",
        "src": TITLES / "v3-chapter-d.png",
        "xfade": "wipeleft",
        "say": "Part four — govern and improve.",
    },
    {
        "id": "appeal",
        "kind": "screen",
        "src": SCREENS / "I15-appeals-access-review.mp4",
        "xfade": "fade",
        "say": (
            "Appeals and access review close the loop — users can request access, "
            "and security teams approve with full context."
        ),
    },
    {
        "id": "16b",
        "kind": "broll",
        "src": CEO / "13-learning-yard.mp4",
        "xfade": "circleopen",
        "say": (
            "With every decision, Amastan learns from your traffic. "
            "Classification sharpens. Protection improves over time."
        ),
    },
    {
        "id": "14",
        "kind": "broll",
        "src": CEO / "14-roadmap-corridors.mp4",
        "xfade": "slideleft",
        "say": (
            "From pilot to production, the roadmap is clear — edge protection today, "
            "deeper integrations tomorrow."
        ),
    },
    {
        "id": "24",
        "kind": "card",
        "src": CARDS / "end-pilot-cta.png",
        "xfade": "fade",
        "say": (
            "Amastan is ready for your paid pilot evaluation. "
            "Edge protection on your infrastructure. Governance in one platform. "
            "Contact us to start. Thank you for watching."
        ),
    },
]


def run(cmd: list[str]) -> None:
    print("+", " ".join(str(c) for c in cmd[:14]), ("..." if len(cmd) > 14 else ""))
    subprocess.run(cmd, check=True)


def probe_duration(path: Path) -> float:
    p = subprocess.run([FFMPEG, "-i", str(path)], capture_output=True, text=True)
    for line in (p.stderr or "").splitlines():
        if "Duration:" in line:
            part = line.split("Duration:")[1].split(",")[0].strip()
            h, m, s = part.split(":")
            return int(h) * 3600 + int(m) * 60 + float(s)
    raise RuntimeError(f"No duration for {path}")


async def synth_vo() -> dict[str, Path]:
    audio = WORK / "audio"
    audio.mkdir(parents=True, exist_ok=True)
    out: dict[str, Path] = {}
    for sc in SCENES:
        p = audio / f"{sc['id']}.mp3"
        if not p.exists() or p.stat().st_size == 0:
            await edge_tts.Communicate(sc["say"], VOICE, rate=RATE).save(str(p))
        out[sc["id"]] = p
        print(f"VO {sc['id']}: {probe_duration(p):.1f}s")
    return out


def grade_vf() -> str:
    return (
        f"scale={W}:{H}:force_original_aspect_ratio=decrease,"
        f"pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:{NAVY},"
        f"eq=brightness=-0.03:saturation=0.88,"
        f"fps={FPS},settb=1/{FPS},format=yuv420p"
    )


def fit_broll(src: Path, dst: Path, target: float) -> None:
    src_d = probe_duration(src)
    play = min(src_d * 1.2, target)
    setpts = play / max(src_d, 0.1)
    freeze = max(0.0, target - play)
    vf = grade_vf() + f",setpts={setpts:.4f}*PTS"
    if freeze > 0.05:
        vf += f",tpad=stop_mode=clone:stop_duration={freeze:.3f}"
    run(
        [
            FFMPEG, "-y", "-i", str(src), "-an", "-vf", vf,
            "-t", f"{target:.3f}",
            "-c:v", "libx264", "-preset", "medium", "-crf", "17",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def fit_screen(src: Path, dst: Path, target: float) -> None:
    vf = grade_vf()
    run(
        [
            FFMPEG, "-y", "-stream_loop", "-1", "-i", str(src), "-an",
            "-vf", vf, "-t", f"{target:.3f}",
            "-c:v", "libx264", "-preset", "medium", "-crf", "16",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def fit_card(src: Path, dst: Path, target: float) -> None:
    frames = max(1, int(target * FPS))
    zoom = (
        f"zoompan=z='min(1.05,1+0.0003*on)':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':"
        f"d=1:s={W}x{H}:fps={FPS}"
    )
    vf = (
        f"scale={W}:{H}:force_original_aspect_ratio=increase,crop={W}:{H},"
        f"{zoom},settb=1/{FPS},format=yuv420p"
    )
    run(
        [
            FFMPEG, "-y", "-loop", "1", "-i", str(src), "-an",
            "-vf", vf, "-frames:v", str(frames), "-t", f"{target:.3f}",
            "-c:v", "libx264", "-preset", "medium", "-crf", "17",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def pad_vo(vo: Path, clip_dur: float, out: Path) -> None:
    vo_d = probe_duration(vo)
    silence = max(0.0, clip_dur - vo_d)
    af = f"apad=pad_dur={silence:.3f}" if silence > 0.05 else "anull"
    run(
        [
            FFMPEG, "-y", "-i", str(vo), "-af", af,
            "-t", f"{clip_dur:.3f}", "-ar", "48000", "-ac", "2",
            str(out),
        ]
    )


def mux_av(video: Path, audio: Path, out: Path) -> None:
    """Mux with exact duration match (no -shortest drift)."""
    dur = probe_duration(video)
    run(
        [
            FFMPEG, "-y", "-i", str(video), "-i", str(audio),
            "-map", "0:v", "-map", "1:a",
            "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
            "-t", f"{dur:.3f}", str(out),
        ]
    )


def make_bed(total: float, path: Path) -> None:
    filt = (
        f"anoisesrc=color=pink:amplitude=0.010:duration={total},"
        f"lowpass=f=140,highpass=f=40,volume=0.28,"
        f"afade=t=in:st=0:d=2.5,afade=t=out:st={max(0, total - 5)}:d=5"
    )
    run(
        [
            FFMPEG, "-y", "-f", "lavfi", "-i", filt,
            "-f", "lavfi", "-i", f"sine=frequency=110:duration={total}",
            "-f", "lavfi", "-i", f"sine=frequency=165:duration={total}",
            "-filter_complex",
            "[1:a]volume=0.012[a1];[2:a]volume=0.008[a2];[0:a][a1][a2]amix=inputs=3:duration=first[out]",
            "-map", "[out]", "-c:a", "aac", "-b:a", "128k", str(path),
        ]
    )


def xfade_merge(clips: list[Path], transitions: list[str], out_v: Path) -> None:
    if len(clips) == 1:
        run([FFMPEG, "-y", "-i", str(clips[0]), "-c", "copy", str(out_v)])
        return

    durs = [probe_duration(c) for c in clips]
    inputs: list[str] = []
    for c in clips:
        inputs += ["-i", str(c)]

    # Normalize timebase/fps on every input — required for xfade chain
    norm_v = [f"[{i}:v]fps={FPS},settb=1/{FPS},format=yuv420p[v{i}n]" for i in range(len(clips))]
    norm_a = [f"[{i}:a]aresample=48000,aformat=sample_rates=48000:channel_layouts=stereo[a{i}n]" for i in range(len(clips))]

    v_parts = norm_v[:]
    a_parts = norm_a[:]
    off = durs[0] - XFADE
    v_prev, a_prev = "[v0n]", "[a0n]"
    for i in range(1, len(clips)):
        v_out = f"[v{i}]" if i < len(clips) - 1 else "[vout]"
        a_out = f"[a{i}]" if i < len(clips) - 1 else "[aout]"
        tr = transitions[i] if i < len(transitions) else "fade"
        v_parts.append(
            f"{v_prev}[v{i}n]xfade=transition={tr}:duration={XFADE}:offset={off:.3f}{v_out}"
        )
        a_parts.append(f"{a_prev}[a{i}n]acrossfade=d={XFADE}{a_out}")
        v_prev, a_prev = v_out, a_out
        off += durs[i] - XFADE

    fc = ";".join(v_parts + a_parts)
    run(
        [
            FFMPEG, "-y", *inputs, "-filter_complex", fc,
            "-map", "[vout]", "-map", "[aout]",
            "-c:v", "libx264", "-preset", "medium", "-crf", "17",
            "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart",
            str(out_v),
        ]
    )


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    clips_dir = WORK / "clips"
    clips_dir.mkdir(exist_ok=True)

    missing = [sc for sc in SCENES if not sc["src"].exists()]
    if missing:
        for sc in missing:
            print(f"MISSING: {sc['src']}", file=sys.stderr)
        sys.exit(1)

    print("==> Synthesizing VO")
    vo_map = asyncio.run(synth_vo())
    targets = {sc["id"]: probe_duration(vo_map[sc["id"]]) + PAD for sc in SCENES}
    total = sum(targets.values()) - XFADE * (len(SCENES) - 1)
    print(f"Target picture: ~{total:.0f}s ({total / 60:.1f} min)")

    scene_clips: list[Path] = []
    transitions: list[str] = ["fade"]
    for sc in SCENES:
        sid, kind, src = sc["id"], sc["kind"], sc["src"]
        target = targets[sid]
        raw = clips_dir / f"{sid}-raw.mp4"
        final = clips_dir / f"{sid}.mp4"
        print(f"==> Scene {sid} ({kind}) -> {target:.1f}s")
        if kind == "broll":
            fit_broll(src, raw, target)
        elif kind == "screen":
            fit_screen(src, raw, target)
        elif kind == "card":
            fit_card(src, raw, target)
        else:
            raise ValueError(kind)
        pad_vo(vo_map[sid], probe_duration(raw), WORK / f"vo_{sid}.wav")
        mux_av(raw, WORK / f"vo_{sid}.wav", final)
        scene_clips.append(final)
        transitions.append(sc.get("xfade", "fade"))

    merged = WORK / "merged.mp4"
    print("==> Crossfade merge (19 scenes)")
    xfade_merge(scene_clips, transitions, merged)

    bed_d = probe_duration(merged)
    bed = WORK / "bed.aac"
    make_bed(bed_d + 1, bed)

    print("==> Final mix")
    run(
        [
            FFMPEG, "-y", "-i", str(merged), "-i", str(bed),
            "-filter_complex",
            "[0:a]loudnorm=I=-16:TP=-1.5:LRA=11[vo];[1:a]volume=0.12[bed];"
            "[vo][bed]amix=inputs=2:duration=first:normalize=0[a]",
            "-map", "0:v", "-map", "[a]", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
            "-movflags", "+faststart", str(OUT),
        ]
    )
    if DESK_OUT != OUT:
        run([FFMPEG, "-y", "-i", str(OUT), "-c", "copy", str(DESK_OUT)])

    meta = {
        "output": str(OUT),
        "desktop_copy": str(DESK_OUT),
        "duration_sec": probe_duration(OUT),
        "scenes": len(SCENES),
    }
    (WORK / "manifest.json").write_text(json.dumps(meta, indent=2))
    print(f"DONE {OUT} ({meta['duration_sec']:.1f}s / {meta['duration_sec'] / 60:.1f} min)")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        print("ffmpeg failed", e, file=sys.stderr)
        sys.exit(1)
