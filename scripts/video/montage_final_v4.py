#!/usr/bin/env python3
"""
Amastan pilot film v4 — full regeneration.

Story arc:
  welcome → stakes (traffic) → problem (governance chaos) → cracked legacy shield
  → inspection metaphor → solution pipeline → one gateway → sovereignty
  → allow / block / isolate → dashboard proof → calm operator → agent
  → learning → animated thank-you end card.

Assets: /home/odinzero/Desktop/VIDEOS STOCK/pictures/ (cinematic Veo B-roll,
diagram stills, product UI) + Windows agent clip.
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
PIC = STOCK / "pictures"
ROOT = Path(__file__).resolve().parents[2] / "docs/video/pilot-2026-07"
WORK = ROOT / ".montage-final-v4"
OUT = ROOT / "Amastan-Pilot-Final-v4.mp4"
DESK_OUT = STOCK / "Amastan-Pilot-Final-v4.mp4"

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
W, H, FPS = 1920, 1080, 24
NAVY = "0x070D1A"
VOICE = "en-US-BrianNeural"
RATE = "+2%"
XFADE = 0.6
PAD = 0.55
CARD_PAD = 0.65

# kind: video (motion clip, subtle push-in) | prezi (still, zoom to focal point)
SCENES = [
    {
        "id": "welcome",
        "kind": "video",
        "src": PIC / "finaaaaaaaaaaaaaaaaaaaaaaal.mp4",
        "trim_start": 0.0,
        "say": (
            "Welcome to Amastan. "
            "The AI secure web gateway that protects your workforce — without slowing your business."
        ),
    },
    {
        "id": "stakes",
        "kind": "video",
        "src": PIC / "d0651304eb7892ced6b463e5f6b2c9f8.mp4",
        "say": (
            "Every hour, your organization depends on thousands of web requests. "
            "Each one is a decision: safe, dangerous, or somewhere in between."
        ),
    },
    {
        "id": "problem",
        "kind": "video",
        "src": PIC / "Scene 00a.mp4",
        "say": (
            "But when leadership asks what was allowed, what was blocked, and why — "
            "most teams are stuck stitching answers from a dozen disconnected tools."
        ),
    },
    {
        "id": "cracked",
        "kind": "prezi",
        "src": PIC / "defendless-door.png",
        "z_start": 1.05,
        "z_end": 1.95,
        "fx": 0.42,
        "fy": 0.40,
        "fx_end": 0.52,
        "fy_end": 0.48,
        "say": (
            "Legacy gateways were built for another era. "
            "Under encrypted, cloud-first traffic, they crack."
        ),
    },
    {
        "id": "inspect",
        "kind": "video",
        "src": PIC / "Scene 00b.mp4",
        "say": (
            "Amastan inspects every request with machine precision. "
            "Known traffic is handled instantly at the edge. Unknown URLs go to AI classification."
        ),
    },
    {
        "id": "pipeline",
        "kind": "prezi",
        "src": PIC / "image 3 solution.png",
        "z_start": 1.6,
        "z_end": 1.6,
        "fx": 0.22,
        "fy": 0.48,
        "fx_end": 0.78,
        "fy_end": 0.38,
        "say": (
            "Edge policy. AI classification. Decision proof. Audit log. "
            "One pipeline — and it learns from your traffic."
        ),
    },
    {
        "id": "bridge",
        "kind": "video",
        "src": PIC / "Scene 00c.mp4",
        "say": (
            "One gateway between your people and the open internet. "
            "Simple to explain. Powerful to enforce."
        ),
    },
    {
        "id": "sovereign",
        "kind": "video",
        "src": PIC / "Scene 00f .mp4",
        "say": (
            "And unlike cloud-only vendors, Amastan runs inside your VM, your VPC, or your data center. "
            "Your traffic never leaves your control."
        ),
    },
    {
        "id": "dc",
        "kind": "prezi",
        "src": PIC / "dc.png",
        "z_start": 1.85,
        "z_end": 1.15,
        "fx": 0.50,
        "fy": 0.48,
        "fx_end": 0.50,
        "fy_end": 0.44,
        "say": "Data sovereignty. Lower latency. Full visibility into every decision.",
    },
    {
        "id": "allow",
        "kind": "video",
        "src": PIC / "Scene 15.mp4",
        "say": (
            "Three outcomes. First — allow. "
            "Trusted sites simply work. Employees never feel the security layer."
        ),
    },
    {
        "id": "block",
        "kind": "video",
        "src": PIC / "Scene 16.mp4",
        "say": (
            "Second — block. When risk is too high, access stops with a branded page "
            "and a clear appeal path. Not a confusing browser error."
        ),
    },
    {
        "id": "isolate",
        "kind": "video",
        "src": PIC / "Scene 15b.mp4",
        "say": (
            "Third — isolate. Risky but necessary sites open in a sealed remote browser. "
            "Users see the page. The endpoint never touches it."
        ),
    },
    {
        "id": "rbi",
        "kind": "prezi",
        "src": PIC / "rbi.png",
        "z_start": 1.55,
        "z_end": 1.55,
        "fx": 0.75,
        "fy": 0.50,
        "fx_end": 0.25,
        "fy_end": 0.50,
        "say": "Only safe pixels reach the local machine. Threats stay on the other side of the glass.",
    },
    {
        "id": "dash",
        "kind": "screen",
        "src": PIC / "dashboard.mp4",
        "say": (
            "Everything lands in one executive dashboard — requests, verdicts, appeals, and health. "
            "Real numbers from the running system, ready for your board and your auditors."
        ),
    },
    {
        "id": "calm",
        "kind": "prezi",
        "src": PIC / "amastan confortable.png",
        "z_start": 1.1,
        "z_end": 1.7,
        "fx": 0.62,
        "fy": 0.45,
        "fx_end": 0.35,
        "fy_end": 0.38,
        "say": (
            "For your team, that means fewer fires and more confidence. "
            "Protection, visibility, and compliance — on one screen."
        ),
    },
    {
        "id": "agent",
        "kind": "video",
        "src": STOCK / "Windows Agent look like.mp4",
        "trim_start": 4.0,
        "say": (
            "On company PCs, the lightweight Windows agent keeps every endpoint on the Amastan path — "
            "enrolled, licensed, and reporting heartbeat."
        ),
    },
    {
        "id": "learn",
        "kind": "video",
        "src": PIC / "Scene 16b.mp4",
        "say": (
            "And with every decision, Amastan learns from your organization's traffic. "
            "The longer it runs, the sharper it gets."
        ),
    },
    {
        "id": "cta",
        "kind": "video",
        "src": PIC / "laaaaaaaaaaaaaaaaaaaaaaaaaaaaaast.mp4",
        "say": (
            "Amastan is ready for your pilot. "
            "Run it on your infrastructure, on your traffic, on your timeline. "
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


def prezi_zoom(
    src: Path,
    dst: Path,
    target: float,
    z_start: float,
    z_end: float,
    fx: float,
    fy: float,
    fx_end: float | None = None,
    fy_end: float | None = None,
) -> None:
    """Ken Burns with focal-point drift: zoom AND pan so stills always move."""
    frames = max(1, int(target * FPS))
    if fx_end is None:
        fx_end = fx
    if fy_end is None:
        fy_end = fy
    z_expr = f"if(lte(on,{frames}),{z_start}+({z_end}-{z_start})*on/{frames},{z_end})"
    x_expr = f"({fx}+({fx_end}-{fx})*on/{frames})*iw-iw/zoom/2"
    y_expr = f"({fy}+({fy_end}-{fy})*on/{frames})*ih-ih/zoom/2"
    zoom = f"zoompan=z='{z_expr}':x='{x_expr}':y='{y_expr}':d={frames}:s={W}x{H}:fps={FPS}"
    vf = (
        f"scale=3840:2160:force_original_aspect_ratio=decrease,"
        f"pad=3840:2160:(ow-iw)/2:(oh-ih)/2:{NAVY},{zoom},format=yuv420p"
    )
    run(
        [
            FFMPEG, "-y", "-loop", "1", "-i", str(src), "-an", "-vf", vf,
            "-frames:v", str(frames), "-t", f"{target:.3f}",
            "-c:v", "libx264", "-preset", "medium", "-crf", "16",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def fit_video(src: Path, dst: Path, target: float, trim_start: float = 0.0) -> None:
    """Motion clip with lively push-in; slow down slightly if source is shorter than VO."""
    src_d = max(0.1, probe_duration(src) - trim_start)
    frames = max(1, int(target * FPS))
    # Keep footage lively: slow at most 1.2x; loop if still short
    slow = min(1.2, max(1.0, target / src_d))
    need_loop = src_d * slow < target - 0.05
    loop = ["-stream_loop", "-1"] if need_loop else []
    setpts = f"setpts={slow:.4f}*PTS," if slow > 1.01 else ""
    z_expr = f"if(lte(on,{frames}),1.0+0.10*on/{frames},1.10)"
    zoom = f"zoompan=z='{z_expr}':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:s={W}x{H}:fps={FPS}"
    vf = (
        f"{setpts}scale=3840:2160:force_original_aspect_ratio=decrease,"
        f"pad=3840:2160:(ow-iw)/2:(oh-ih)/2:{NAVY},{zoom},format=yuv420p"
    )
    run(
        [
            FFMPEG, "-y", "-ss", f"{trim_start:.3f}", *loop, "-i", str(src), "-an", "-vf", vf,
            "-frames:v", str(frames), "-t", f"{target:.3f}",
            "-c:v", "libx264", "-preset", "medium", "-crf", "16",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def fit_screen(src: Path, dst: Path, target: float) -> None:
    """Real UI recording: speed up to fit VO so the interface visibly moves,
    with a slow push-in on top."""
    src_d = max(0.1, probe_duration(src))
    speed = max(1.0, min(3.0, src_d / target))
    frames = max(1, int(target * FPS))
    z_expr = f"if(lte(on,{frames}),1.02+0.08*on/{frames},1.10)"
    zoom = f"zoompan=z='{z_expr}':x='iw/2-(iw/zoom/2)':y='ih*0.30-(ih/zoom/2)':d={frames}:s={W}x{H}:fps={FPS}"
    vf = (
        f"setpts=PTS/{speed:.4f},fps={FPS},"
        f"scale=3840:2160:force_original_aspect_ratio=decrease,"
        f"pad=3840:2160:(ow-iw)/2:(oh-ih)/2:{NAVY},{zoom},format=yuv420p"
    )
    run(
        [
            FFMPEG, "-y", "-i", str(src), "-an", "-vf", vf,
            "-frames:v", str(frames), "-t", f"{target:.3f}",
            "-c:v", "libx264", "-preset", "medium", "-crf", "16",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def pad_vo(vo: Path, clip_dur: float, out: Path) -> None:
    vo_d = probe_duration(vo)
    silence = max(0.0, clip_dur - vo_d)
    af = f"apad=pad_dur={silence:.3f}" if silence > 0.05 else "anull"
    run([FFMPEG, "-y", "-i", str(vo), "-af", af, "-t", f"{clip_dur:.3f}", "-ar", "48000", "-ac", "2", str(out)])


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
    run(
        [
            FFMPEG, "-y",
            "-f", "lavfi", "-i", f"sine=frequency=196:duration={total}",
            "-f", "lavfi", "-i", f"sine=frequency=294:duration={total}",
            "-filter_complex",
            (
                f"[0:a]volume=0.005,afade=t=in:st=0:d=4,afade=t=out:st={max(0, total-7)}:d=7[a0];"
                f"[1:a]volume=0.003,afade=t=in:st=0:d=4,afade=t=out:st={max(0, total-7)}:d=7[a1];"
                f"[a0][a1]amix=inputs=2:duration=first[out]"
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
    norm_a = [
        f"[{i}:a]aresample=48000,aformat=sample_rates=48000:channel_layouts=stereo[a{i}n]"
        for i in range(len(clips))
    ]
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

    print("==> VO (GuyNeural)")
    vo_map = asyncio.run(synth_vo(force=force))
    pad_map = {sc["id"]: CARD_PAD if sc["kind"] == "prezi" else PAD for sc in SCENES}
    targets = {sc["id"]: probe_duration(vo_map[sc["id"]]) + pad_map[sc["id"]] for sc in SCENES}
    total = sum(targets.values()) - XFADE * (len(SCENES) - 1)
    print(f"Target ~{total:.0f}s ({total / 60:.1f} min), {len(SCENES)} scenes")

    scene_clips: list[Path] = []
    for sc in SCENES:
        sid = sc["id"]
        target = targets[sid]
        raw = clips_dir / f"{sid}-raw.mp4"
        final = clips_dir / f"{sid}.mp4"
        print(f"==> {sid} ({sc['kind']}) -> {target:.1f}s")
        if sc["kind"] == "prezi":
            prezi_zoom(
                sc["src"], raw, target,
                sc["z_start"], sc["z_end"], sc["fx"], sc["fy"],
                sc.get("fx_end"), sc.get("fy_end"),
            )
        elif sc["kind"] == "screen":
            fit_screen(sc["src"], raw, target)
        else:
            fit_video(sc["src"], raw, target, sc.get("trim_start", 0.0))
        pad_vo(vo_map[sid], probe_duration(raw), WORK / f"vo_{sid}.wav")
        mux_av(raw, WORK / f"vo_{sid}.wav", final)
        scene_clips.append(final)

    merged = WORK / "merged.mp4"
    print("==> Merge")
    xfade_merge(scene_clips, merged)

    bed_d = probe_duration(merged)
    make_bed(bed_d + 1, WORK / "bed.aac")

    print("==> Final mix")
    run(
        [
            FFMPEG, "-y", "-i", str(merged), "-i", str(WORK / "bed.aac"),
            "-filter_complex",
            "[0:a]loudnorm=I=-16:TP=-1.5:LRA=11[vo];[1:a]volume=0.09[bed];"
            "[vo][bed]amix=inputs=2:duration=first:normalize=0[a]",
            "-map", "0:v", "-map", "[a]", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
            "-movflags", "+faststart", str(OUT),
        ]
    )
    if DESK_OUT != OUT:
        run([FFMPEG, "-y", "-i", str(OUT), "-c", "copy", str(DESK_OUT)])

    meta = {
        "output": str(OUT),
        "desktop": str(DESK_OUT),
        "duration_sec": probe_duration(OUT),
        "scenes": len(SCENES),
    }
    (WORK / "manifest.json").write_text(json.dumps(meta, indent=2))
    print(f"DONE {OUT} ({meta['duration_sec']:.1f}s)")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        print("ffmpeg failed", e, file=sys.stderr)
        sys.exit(1)
