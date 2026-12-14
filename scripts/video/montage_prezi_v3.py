#!/usr/bin/env python3
"""
Amastan Prezi-style investor film.

Techniques from Prezi (https://prezi.com/):
  - Spatial canvas: camera flies between focal points on rich slides
  - Zoom-in transitions: dive from overview → detail → next topic
  - One idea per beat with motion, not static slide cuts

Assets: /home/odinzero/Desktop/VIDEOS STOCK/pictures/ (+ clips subfolders)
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
WORK = ROOT / ".montage-prezi-v3"
OUT = ROOT / "Amastan-Pilot-Prezi-v3.mp4"
DESK_OUT = STOCK / "Amastan-Pilot-Prezi-v3.mp4"

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()
W, H, FPS = 1920, 1080, 24
NAVY = "0x070D1A"
VOICE = "en-US-GuyNeural"
RATE = "-2%"
XFADE = 0.65
PAD = 0.50
CARD_PAD = 0.65

# Prezi journey: welcome lobby → solution pillars → allow/block/isolate → proof → CTA
SCENES = [
    {
        "id": "open",
        "kind": "video",
        "src": PIC / "finaaaaaaaaaaaaaaaaaaaaaaal.mp4",
        "trim_start": 0.0,
        "say": (
            "Welcome to Amastan — the AI secure web gateway built to protect your workforce "
            "without slowing the business."
        ),
    },
    {
        "id": "s00",
        "kind": "video",
        "src": PIC / "Scene 00.mp4",
        "say": (
            "Legacy gateways were built for the office era. "
            "Amastan merges policy, AI classification, and audit into one platform — "
            "fast at the edge, explainable to leadership."
        ),
    },
    {
        "id": "solution",
        "kind": "prezi",
        "src": PIC / "image 3 solution.png",
        "z_start": 1.0,
        "z_end": 1.9,
        "fx": 0.50,
        "fy": 0.48,
        "say": (
            "One gateway. Three clear outcomes. "
            "Allow trusted traffic. Block high-risk destinations. Isolate what sits in between."
        ),
    },
    {
        "id": "feat_pan",
        "kind": "prezi_pan",
        "src": PIC / "img/amastan-ai-swg-features.png",
        "z": 2.05,
        "fx_start": 0.13,
        "fx_end": 0.87,
        "fy": 0.42,
        "say": (
            "Visibility for your security team. Isolation for amber-risk sites. "
            "Blocking for coral-level threats. Resilience deployed on your infrastructure."
        ),
    },
    {
        "id": "abc_wide",
        "kind": "prezi",
        "src": PIC / "08-allow-block-isolate.png",
        "z_start": 1.0,
        "z_end": 1.35,
        "fx": 0.50,
        "fy": 0.50,
        "say": "Every request follows one of three paths — with a reason logged every time.",
    },
    {
        "id": "allow",
        "kind": "prezi",
        "src": PIC / "08-allow-block-isolate.png",
        "z_start": 1.35,
        "z_end": 2.25,
        "fx": 0.24,
        "fy": 0.30,
        "say": (
            "Allow — trusted destinations simply work. "
            "Productivity stays high while security runs silently in the background."
        ),
    },
    {
        "id": "s15",
        "kind": "video",
        "src": PIC / "Scene 15.mp4",
        "say": "Employees browse the web normally. No friction. No workaround culture.",
    },
    {
        "id": "block",
        "kind": "video",
        "src": PIC / "Scene 16.mp4",
        "say": (
            "Block — when risk is too high, access stops with a branded page and a clear appeal path — "
            "not a confusing browser error."
        ),
    },
    {
        "id": "isolate",
        "kind": "video",
        "src": PIC / "Scene 15b.mp4",
        "say": (
            "Isolate — risky but required sites open in remote browser isolation. "
            "Content stays sealed away from the endpoint."
        ),
    },
    {
        "id": "sov",
        "kind": "prezi",
        "src": PIC / "05-sovereignty.png",
        "z_start": 1.0,
        "z_end": 2.05,
        "fx": 0.72,
        "fy": 0.58,
        "say": (
            "Unlike cloud-only gateways, Amastan runs inside your VPC or data center. "
            "You retain data sovereignty, reduce latency, and maintain full visibility into every decision."
        ),
    },
    {
        "id": "dash",
        "kind": "video",
        "src": PIC / "dashboard.mp4",
        "say": (
            "The executive dashboard shows allows, blocks, isolation sessions, and platform health — "
            "one real-time view your board can trust."
        ),
    },
    {
        "id": "kpis",
        "kind": "prezi",
        "src": PIC / "06-dashboard-kpis.png",
        "z_start": 1.0,
        "z_end": 1.95,
        "fx": 0.50,
        "fy": 0.55,
        "say": (
            "Throughput, block rate, threat feed coverage, and RBI sessions — "
            "the metrics that matter, not vanity charts."
        ),
    },
    {
        "id": "rack",
        "kind": "broll",
        "src": PIC / "clip-15/clip-15-mixkit-server-rack-hallway.mp4",
        "say": (
            "Deploy on hardware you control. Integrate with Grafana, LDAP, and the stack your IT team already runs."
        ),
    },
    {
        "id": "agent",
        "kind": "video",
        "src": STOCK / "Windows Agent look like.mp4",
        "say": (
            "The Windows agent keeps company PCs on the Amastan path — "
            "enrolled endpoints, heartbeat, and proxy policy at logon."
        ),
    },
    {
        "id": "learn",
        "kind": "video",
        "src": PIC / "Scene 16b.mp4",
        "say": (
            "With every allow, block, and isolation decision, Amastan learns from your traffic. "
            "Protection improves over time."
        ),
    },
    {
        "id": "smart",
        "kind": "prezi",
        "src": PIC / "get smarter.png",
        "z_start": 1.0,
        "z_end": 1.8,
        "fx": 0.50,
        "fy": 0.50,
        "say": "Classification sharpens with use. Your gateway gets smarter as it sees your organization's traffic.",
    },
    {
        "id": "cta",
        "kind": "prezi",
        "src": PIC / "img/24-closing-cta.png",
        "z_start": 1.0,
        "z_end": 1.65,
        "fx": 0.50,
        "fy": 0.52,
        "say": (
            "Amastan is pilot-ready. Start your evaluation on your infrastructure. "
            "Contact us today. Thank you for watching."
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
    """Prezi camera: zoom from z_start→z_end while centered on focal point(s)."""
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


def prezi_pan(
    src: Path,
    dst: Path,
    target: float,
    z: float,
    fx_start: float,
    fx_end: float,
    fy: float,
) -> None:
    """Prezi fly: hold zoom, pan horizontally across canvas (feature columns)."""
    frames = max(1, int(target * FPS))
    z_expr = str(z)
    x_expr = f"({fx_start}+({fx_end}-{fx_start})*on/{frames})*iw-iw/zoom/2"
    y_expr = f"{fy}*ih-ih/zoom/2"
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


def fit_broll(src: Path, dst: Path, target: float) -> None:
    src_d = probe_duration(src)
    play = min(src_d * 1.12, target)
    setpts = play / max(src_d, 0.1)
    freeze = max(0.0, target - play)
    vf = (
        f"scale={W}:{H}:force_original_aspect_ratio=decrease,"
        f"pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:{NAVY},"
        f"eq=brightness=-0.04:saturation=0.88,setpts={setpts:.4f}*PTS,"
        f"fps={FPS},settb=1/{FPS},format=yuv420p"
    )
    if freeze > 0.05:
        vf += f",tpad=stop_mode=clone:stop_duration={freeze:.3f}"
    run(
        [
            FFMPEG, "-y", "-i", str(src), "-an", "-vf", vf,
            "-t", f"{target:.3f}", "-c:v", "libx264", "-preset", "medium", "-crf", "17",
            "-pix_fmt", "yuv420p", "-vsync", "cfr", str(dst),
        ]
    )


def fit_video_prezi(src: Path, dst: Path, target: float, trim_start: float = 0.0) -> None:
    """Scale scene clip to 1080p with subtle Prezi push-in; optional trim from source."""
    src_d = probe_duration(src) - trim_start
    loop = ["-stream_loop", "-1"] if src_d < target else []
    frames = max(1, int(target * FPS))
    z_end = 1.08 if trim_start == 0.0 else 1.12
    z_expr = f"if(lte(on,{frames}),1.0+({z_end}-1.0)*on/{frames},{z_end})"
    zoom = f"zoompan=z='{z_expr}':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:s={W}x{H}:fps={FPS}"
    vf = (
        f"scale=3840:2160:force_original_aspect_ratio=decrease,"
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
    """Prezi-style zoom-in transitions between beats."""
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
        v_parts.append(
            f"{v_prev}[v{i}n]xfade=transition=zoomin:duration={XFADE}:offset={off:.3f}{v_out}"
        )
        a_parts.append(f"{a_prev}[a{i}n]acrossfade=d={XFADE}{a_out}")
        v_prev, a_prev = v_out, a_out
        off += durs[i] - XFADE
    fc = ";".join(v_parts + a_parts)
    run(
        [
            FFMPEG, "-y", *inputs, "-filter_complex", fc,
            "-map", "[vout]", "-map", "[aout]",
            "-c:v", "libx264", "-preset", "medium", "-crf", "16",
            "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart",
            str(out_v),
        ]
    )


def render_scene(sc: dict, target: float, raw: Path) -> None:
    kind = sc["kind"]
    src = sc["src"]
    if kind == "prezi":
        prezi_zoom(
            src, raw, target,
            sc.get("z_start", 1.0), sc.get("z_end", 1.8),
            sc.get("fx", 0.5), sc.get("fy", 0.5),
        )
    elif kind == "prezi_pan":
        prezi_pan(src, raw, target, sc.get("z", 2.0), sc["fx_start"], sc["fx_end"], sc.get("fy", 0.42))
    elif kind == "broll":
        fit_broll(src, raw, target)
    elif kind == "video":
        fit_video_prezi(src, raw, target, sc.get("trim_start", 0.0))
    else:
        raise ValueError(kind)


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

    print("==> Prezi film VO")
    vo_map = asyncio.run(synth_vo(force=force))
    pad_map = {
        sc["id"]: CARD_PAD if sc["kind"] in ("prezi", "prezi_pan") else PAD for sc in SCENES
    }
    targets = {sc["id"]: probe_duration(vo_map[sc["id"]]) + pad_map[sc["id"]] for sc in SCENES}
    total = sum(targets.values()) - XFADE * (len(SCENES) - 1)
    print(f"Target ~{total:.0f}s ({total / 60:.1f} min) · {len(SCENES)} Prezi beats")

    scene_clips: list[Path] = []
    for sc in SCENES:
        sid = sc["id"]
        target = targets[sid]
        raw = clips_dir / f"{sid}-raw.mp4"
        final = clips_dir / f"{sid}.mp4"
        print(f"==> {sid} ({sc['kind']}) -> {target:.1f}s")
        render_scene(sc, target, raw)
        pad_vo(vo_map[sid], probe_duration(raw), WORK / f"vo_{sid}.wav")
        mux_av(raw, WORK / f"vo_{sid}.wav", final)
        scene_clips.append(final)

    merged = WORK / "merged.mp4"
    print("==> Prezi zoom-in merge")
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

    meta = {"output": str(OUT), "desktop": str(DESK_OUT), "duration_sec": probe_duration(OUT), "scenes": len(SCENES)}
    (WORK / "manifest.json").write_text(json.dumps(meta, indent=2))
    print(f"DONE {OUT} ({meta['duration_sec']:.1f}s)")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        print("ffmpeg failed", e, file=sys.stderr)
        sys.exit(1)
