#!/usr/bin/env python3
"""
Amastan explainer film — style inspired by enterprise SWG explainers:
  - https://www.youtube.com/watch?v=pQPeeHdhOZc  (What is NG-SWG?)
  - https://www.youtube.com/watch?v=dqqupWwvSBk  (8 things about SWG)

Structure: question hook → why it matters → numbered pillars → product proof → CTA.
Uses badge cards + B-roll + cropped UI recordings from VIDEOS STOCK.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path

import edge_tts
import imageio_ffmpeg

STOCK = Path("/home/odinzero/Desktop/VIDEOS STOCK")
ROOT = Path(__file__).resolve().parents[2] / "docs/video/pilot-2026-07"
WORK = ROOT / ".montage-explainer-v2"
OUT = ROOT / "Amastan-Pilot-Explainer-v2.mp4"
DESK_OUT = STOCK / "Amastan-Pilot-Explainer-v2.mp4"

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
W, H, FPS = 1920, 1080, 24
NAVY = "0x070D1A"
VOICE = "en-US-GuyNeural"
RATE = "+0%"
XFADE = 0.5
PAD = 0.45
CARD_PAD = 0.55

CEO = STOCK / "_STUDIO/01-PRIMARY-EXPORTS/video-1-ceo"
CARDS = STOCK / "_STUDIO/graphics/cards"
SCREENS = STOCK / "video-3-it1/screen-record/clips"

# Explainer script — pedagogical like the reference videos
SCENES = [
    {
        "id": "hook",
        "kind": "card",
        "src": CARDS / "v1-open.png",
        "xfade": "fade",
        "say": (
            "What does a modern secure web gateway need to do? "
            "Amastan is a self-hosted gateway that protects your workforce "
            "from web threats — with visibility, control, and proof built in."
        ),
    },
    {
        "id": "why",
        "kind": "card",
        "src": CARDS / "v2-open.png",
        "xfade": "fade",
        "say": (
            "Why does this matter? Legacy gateways worked when everyone sat in an office "
            "and most traffic was plain HTTP. Today, encrypted cloud apps, remote users, "
            "and shadow IT leave critical gaps — unless your gateway was built for now."
        ),
    },
    {
        "id": "prob",
        "kind": "broll",
        "src": STOCK / "clip-06/clip-06-mixkit-datacenter-hallway.mp4",
        "xfade": "fade",
        "say": (
            "Traditional SWGs filter websites, but struggle to inspect modern applications, "
            "explain decisions to auditors, or deploy inside your own network. "
            "Security teams need one platform — not another blind spot."
        ),
    },
    {
        "id": "f1",
        "kind": "badge",
        "src": CARDS / "v2-r01-badge.png",
        "xfade": "fade",
        "say": (
            "First — complete visibility. See every request: who, where, allow, block, or isolate. "
            "No shadow decisions. Every verdict is logged with context your leadership can trust."
        ),
    },
    {
        "id": "dash",
        "kind": "screen",
        "src": SCREENS / "I10-overview-security.mp4",
        "xfade": "fade",
        "say": (
            "The executive dashboard brings throughput, threat activity, and platform health "
            "into one real-time view — allows, blocks, isolation sessions, and trends."
        ),
    },
    {
        "id": "f2",
        "kind": "badge",
        "src": CARDS / "v2-r05-badge.png",
        "xfade": "fade",
        "say": (
            "Second — real-time application control. "
            "Dynamic policies enforce who can reach which sites, how they browse, "
            "and what happens when risk changes — not a static allow list from last year."
        ),
    },
    {
        "id": "traffic",
        "kind": "screen",
        "src": SCREENS / "I11-traffic-log.mp4",
        "xfade": "fade",
        "say": (
            "Traffic is the live decision feed. "
            "Each row is a real verdict — not a slide, the running system."
        ),
    },
    {
        "id": "f3",
        "kind": "badge",
        "src": CARDS / "v2-r03-badge.png",
        "xfade": "fade",
        "say": (
            "Third — advanced threat defense. "
            "AI classification for unknown URLs, plus policy that stops phishing "
            "and high-risk destinations before they reach the endpoint."
        ),
    },
    {
        "id": "block",
        "kind": "broll",
        "src": CEO / "12-block-page-kenburns.mp4",
        "xfade": "fade",
        "say": (
            "When risk is too high, access stops with a branded block page "
            "and a clear appeal path — not a confusing browser error."
        ),
    },
    {
        "id": "f4",
        "kind": "badge",
        "src": CARDS / "v2-r08-badge.png",
        "xfade": "fade",
        "say": (
            "Fourth — robust data protection. "
            "When a site is risky but still required, users browse in remote browser isolation — "
            "content stays sealed away from the endpoint."
        ),
    },
    {
        "id": "rbi",
        "kind": "broll",
        "src": CEO / "11-rbi-museum.mp4",
        "xfade": "fade",
        "say": "Risky pages open in isolation. Sensitive data never touches the laptop.",
    },
    {
        "id": "f5",
        "kind": "badge",
        "src": CARDS / "v2-r04-badge.png",
        "xfade": "fade",
        "say": (
            "Fifth — deploy on your infrastructure. "
            "Unlike cloud-only gateways, Amastan runs in your VPC or data center. "
            "Lower latency, data sovereignty, and direct-to-internet edge protection."
        ),
    },
    {
        "id": "rack",
        "kind": "broll",
        "src": STOCK / "clip-15/clip-15-coverr-network-rack-cable-install.mp4",
        "xfade": "fade",
        "say": (
            "Install the appliance on hardware you control. "
            "Integrate with Grafana, LDAP, and the tools your IT team already uses."
        ),
    },
    {
        "id": "graf",
        "kind": "screen",
        "src": SCREENS / "I18-grafana-overview.mp4",
        "xfade": "fade",
        "say": (
            "Embedded Grafana gives your operations team the metrics stack they already know — "
            "latency, verdicts, capacity, and health in one place."
        ),
    },
    {
        "id": "agent",
        "kind": "screen",
        "src": STOCK / "Windows Agent look like.mp4",
        "xfade": "fade",
        "say": (
            "The Windows agent keeps company PCs on the Amastan path — "
            "enrolled endpoints, heartbeat, and proxy policy applied at logon."
        ),
    },
    {
        "id": "learn",
        "kind": "broll",
        "src": CEO / "13-learning-yard.mp4",
        "xfade": "fade",
        "say": (
            "With every allow, block, and isolation decision, Amastan learns from your traffic. "
            "Protection improves over time."
        ),
    },
    {
        "id": "sum",
        "kind": "card",
        "src": CARDS / "v2-honest-bounds.png",
        "xfade": "fade",
        "say": (
            "To sum up: Amastan delivers comprehensive web security for modern cloud applications "
            "and remote work — visibility, control, threat defense, isolation, and edge deployment "
            "in one self-hosted platform."
        ),
    },
    {
        "id": "cta",
        "kind": "card",
        "src": CARDS / "end-pilot-cta.png",
        "xfade": "fade",
        "say": (
            "Amastan is ready for your paid pilot evaluation. "
            "Contact us to run it on your traffic. Thank you for watching."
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


async def synth_vo(force: bool = False) -> dict[str, Path]:
    audio = WORK / "audio"
    audio.mkdir(parents=True, exist_ok=True)
    out: dict[str, Path] = {}
    for sc in SCENES:
        p = audio / f"{sc['id']}.mp3"
        if force and p.exists():
            p.unlink()
        if not p.exists() or p.stat().st_size == 0:
            await edge_tts.Communicate(sc["say"], VOICE, rate=RATE).save(str(p))
        out[sc["id"]] = p
        print(f"VO {sc['id']}: {probe_duration(p):.1f}s")
    return out


def broll_vf() -> str:
    return (
        f"scale={W}:{H}:force_original_aspect_ratio=decrease,"
        f"pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:{NAVY},"
        f"eq=brightness=-0.04:saturation=0.85,"
        f"fps={FPS},settb=1/{FPS},format=yuv420p"
    )


def screen_vf() -> str:
    # Crop browser chrome + lab URL bar; fill frame
    return (
        f"crop=iw-60:ih-90:30:85,"
        f"scale={W}:{H}:force_original_aspect_ratio=decrease,"
        f"pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:{NAVY},"
        f"fps={FPS},settb=1/{FPS},format=yuv420p"
    )


def fit_broll(src: Path, dst: Path, target: float) -> None:
    src_d = probe_duration(src)
    play = min(src_d * 1.15, target)
    setpts = play / max(src_d, 0.1)
    freeze = max(0.0, target - play)
    vf = broll_vf() + f",setpts={setpts:.4f}*PTS"
    if freeze > 0.05:
        vf += f",tpad=stop_mode=clone:stop_duration={freeze:.3f}"
    run(
        [
            FFMPEG, "-y", "-i", str(src), "-an", "-vf", vf,
            "-t", f"{target:.3f}", "-c:v", "libx264", "-preset", "medium", "-crf", "17",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def fit_screen(src: Path, dst: Path, target: float) -> None:
    src_d = probe_duration(src)
    # Use real clip; loop only if shorter than target
    loop = ["-stream_loop", "-1"] if src_d < target else []
    vf = screen_vf()
    run(
        [
            FFMPEG, "-y", *loop, "-i", str(src), "-an", "-vf", vf,
            "-t", f"{target:.3f}", "-c:v", "libx264", "-preset", "medium", "-crf", "16",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def fit_card(src: Path, dst: Path, target: float, slow: bool = False) -> None:
    frames = max(1, int(target * FPS))
    rate = "0.0002" if slow else "0.00035"
    zoom = (
        f"zoompan=z='min(1.06,1+{rate}*on)':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':"
        f"d=1:s={W}x{H}:fps={FPS}"
    )
    vf = (
        f"scale={W}:{H}:force_original_aspect_ratio=increase,crop={W}:{H},"
        f"{zoom},settb=1/{FPS},format=yuv420p"
    )
    run(
        [
            FFMPEG, "-y", "-loop", "1", "-i", str(src), "-an", "-vf", vf,
            "-frames:v", str(frames), "-t", f"{target:.3f}",
            "-c:v", "libx264", "-preset", "medium", "-crf", "17",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def pad_vo(vo: Path, clip_dur: float, out: Path) -> None:
    vo_d = probe_duration(vo)
    silence = max(0.0, clip_dur - vo_d)
    af = f"apad=pad_dur={silence:.3f}" if silence > 0.05 else "anull"
    run(
        [FFMPEG, "-y", "-i", str(vo), "-af", af, "-t", f"{clip_dur:.3f}", "-ar", "48000", "-ac", "2", str(out)]
    )


def mux_av(video: Path, audio: Path, out: Path) -> None:
    dur = probe_duration(video)
    run(
        [
            FFMPEG, "-y", "-i", str(video), "-i", str(audio),
            "-map", "0:v", "-map", "1:a", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
            "-t", f"{dur:.3f}", str(out),
        ]
    )


def make_bed(total: float, path: Path) -> None:
    # Soft corporate ambient (no harsh noise)
    run(
        [
            FFMPEG, "-y",
            "-f", "lavfi", "-i", f"sine=frequency=220:duration={total}",
            "-f", "lavfi", "-i", f"sine=frequency=330:duration={total}",
            "-f", "lavfi", "-i", f"sine=frequency=440:duration={total}",
            "-filter_complex",
            (
                f"[0:a]volume=0.004,afade=t=in:st=0:d=3,afade=t=out:st={max(0, total-6)}:d=6[a0];"
                f"[1:a]volume=0.003,afade=t=in:st=0:d=3,afade=t=out:st={max(0, total-6)}:d=6[a1];"
                f"[2:a]volume=0.002,afade=t=in:st=0:d=3,afade=t=out:st={max(0, total-6)}:d=6[a2];"
                f"[a0][a1][a2]amix=inputs=3:duration=first[out]"
            ),
            "-map", "[out]", "-c:a", "aac", "-b:a", "128k", str(path),
        ]
    )


def xfade_merge(clips: list[Path], out_v: Path) -> None:
    durs = [probe_duration(c) for c in clips]
    inputs: list[str] = []
    for c in clips:
        inputs += ["-i", str(c)]
    norm_v = [f"[{i}:v]fps={FPS},settb=1/{FPS},format=yuv420p[v{i}n]" for i in range(len(clips))]
    norm_a = [f"[{i}:a]aresample=48000,aformat=sample_rates=48000:channel_layouts=stereo[a{i}n]" for i in range(len(clips))]
    v_parts, a_parts = norm_v[:], norm_a[:]
    off = durs[0] - XFADE
    v_prev, a_prev = "[v0n]", "[a0n]"
    for i in range(1, len(clips)):
        v_out = f"[v{i}]" if i < len(clips) - 1 else "[vout]"
        a_out = f"[a{i}]" if i < len(clips) - 1 else "[aout]"
        v_parts.append(f"{v_prev}[v{i}n]xfade=transition=fade:duration={XFADE}:offset={off:.3f}{v_out}")
        a_parts.append(f"{a_prev}[a{i}n]acrossfade=d={XFADE}{a_out}")
        v_prev, a_prev = v_out, a_out
        off += durs[i] - XFADE
    fc = ";".join(v_parts + a_parts)
    run(
        [
            FFMPEG, "-y", *inputs, "-filter_complex", fc,
            "-map", "[vout]", "-map", "[aout]",
            "-c:v", "libx264", "-preset", "medium", "-crf", "17",
            "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart",
            str(out_v),
        ]
    )


def main() -> None:
    force = "--force" in sys.argv
    if force and WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True, exist_ok=True)
    clips_dir = WORK / "clips"
    clips_dir.mkdir(exist_ok=True)

    missing = [sc for sc in SCENES if not sc["src"].exists()]
    if missing:
        for sc in missing:
            print(f"MISSING: {sc['src']}", file=sys.stderr)
        sys.exit(1)

    print("==> Synthesizing explainer VO (GuyNeural)")
    vo_map = asyncio.run(synth_vo(force=force))
    pad_map = {sc["id"]: CARD_PAD if sc["kind"] in ("card", "badge") else PAD for sc in SCENES}
    targets = {sc["id"]: probe_duration(vo_map[sc["id"]]) + pad_map[sc["id"]] for sc in SCENES}
    total = sum(targets.values()) - XFADE * (len(SCENES) - 1)
    print(f"Target: ~{total:.0f}s ({total / 60:.1f} min)")

    scene_clips: list[Path] = []
    for sc in SCENES:
        sid, kind, src = sc["id"], sc["kind"], sc["src"]
        target = targets[sid]
        raw = clips_dir / f"{sid}-raw.mp4"
        final = clips_dir / f"{sid}.mp4"
        print(f"==> {sid} ({kind}) -> {target:.1f}s")
        if kind == "broll":
            fit_broll(src, raw, target)
        elif kind == "screen":
            fit_screen(src, raw, target)
        elif kind in ("card", "badge"):
            fit_card(src, raw, target, slow=(kind == "badge"))
        else:
            raise ValueError(kind)
        pad_vo(vo_map[sid], probe_duration(raw), WORK / f"vo_{sid}.wav")
        mux_av(raw, WORK / f"vo_{sid}.wav", final)
        scene_clips.append(final)

    merged = WORK / "merged.mp4"
    print("==> Merge (fade-only, explainer pace)")
    xfade_merge(scene_clips, merged)

    bed_d = probe_duration(merged)
    bed = WORK / "bed.aac"
    make_bed(bed_d + 1, bed)

    print("==> Final mix")
    run(
        [
            FFMPEG, "-y", "-i", str(merged), "-i", str(bed),
            "-filter_complex",
            "[0:a]loudnorm=I=-16:TP=-1.5:LRA=11[vo];[1:a]volume=0.10[bed];"
            "[vo][bed]amix=inputs=2:duration=first:normalize=0[a]",
            "-map", "0:v", "-map", "[a]", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
            "-movflags", "+faststart", str(OUT),
        ]
    )
    if DESK_OUT != OUT:
        run([FFMPEG, "-y", "-i", str(OUT), "-c", "copy", str(DESK_OUT)])

    meta = {"output": str(OUT), "desktop": str(DESK_OUT), "duration_sec": probe_duration(OUT), "scenes": len(SCENES)}
    (WORK / "manifest.json").write_text(json.dumps(meta, indent=2))
    print(f"DONE {OUT} ({meta['duration_sec']:.1f}s)")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        print("ffmpeg failed", e, file=sys.stderr)
        sys.exit(1)
