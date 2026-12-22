#!/usr/bin/env python3
"""Refuse ai-lite weights whose ONNX input length is not the length ai-lite sends.

W6F-AI-WEIGHTS: Community images shipped a page model fixed at [batch, 128] tokens while ai-lite
sends 256; every page-model call failed. Used by build-qcow2.sh (stage_ai_weights) and
stage-weights.sh before weights are shipped or staged.

    check-onnx-input-length.py WEIGHTS_DIR [--max-length-edge N] [--max-length-heavy N]

Lengths default to ai-lite's own (DEFAULT_MAX_LENGTH in ai-lite/app/inference.py, read without
importing it). For each of edge_ai/model.onnx and heavy_ai/model.onnx, the sequence dim (index 1)
of input_ids and attention_mask must equal that length, or be dynamic (a named dim).

Python standard library only: it reads the few protobuf fields it needs (ModelProto.graph ->
GraphProto.input -> ValueInfoProto type/shape) and skips the weights without loading them, so the
build host needs neither onnx nor onnxruntime. Exit 0: every model matches. Exit 1: a length does
not match. Exit 2: a model or ai-lite's lengths could not be read; this never passes.
"""
from __future__ import annotations

import argparse
import ast
import mmap
import sys
from pathlib import Path

INFERENCE_PY = Path(__file__).resolve().parents[1] / "app" / "inference.py"
MODELS = ("edge_ai", "heavy_ai")
ENV_NAME = {"edge_ai": "AI_LITE_MAX_LENGTH_EDGE", "heavy_ai": "AI_LITE_MAX_LENGTH_HEAVY"}
INPUTS = ("input_ids", "attention_mask")


class Unreadable(Exception):
    pass


def default_lengths(path: Path = INFERENCE_PY) -> dict[str, int]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "DEFAULT_MAX_LENGTH" for t in node.targets):
                value = ast.literal_eval(node.value)
                if all(isinstance(value.get(m), int) and value[m] > 0 for m in MODELS):
                    return {m: value[m] for m in MODELS}
    except (OSError, SyntaxError, ValueError, AttributeError) as exc:
        raise Unreadable(f"cannot read DEFAULT_MAX_LENGTH from {path}: {exc}") from exc
    raise Unreadable(f"no DEFAULT_MAX_LENGTH with edge_ai and heavy_ai in {path}")


# --- protobuf wire format: varint, 64-bit, length-delimited, 32-bit --------------------------------


def _varint(buf, pos: int, end: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        if pos >= end or shift > 63:
            raise Unreadable("truncated or invalid varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def _fields(buf, start: int, end: int):
    """Yield (field_number, wire_type, value) where value is an int or a (start, end) span."""
    pos = start
    while pos < end:
        key, pos = _varint(buf, pos, end)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, pos = _varint(buf, pos, end)
        elif wire == 1:
            value, pos = None, pos + 8
        elif wire == 2:
            length, pos = _varint(buf, pos, end)
            value, pos = (pos, pos + length), pos + length
        elif wire == 5:
            value, pos = None, pos + 4
        else:
            raise Unreadable(f"unsupported protobuf wire type {wire}")
        if pos > end or field == 0:
            raise Unreadable("protobuf field runs past its message")
        yield field, wire, value


def _sub(buf, span, field_no: int) -> list[tuple[int, int]]:
    return [v for f, w, v in _fields(buf, *span) if f == field_no and w == 2]


def input_shapes(path: Path) -> dict[str, list[int | str | None]]:
    """Graph input name -> dims (int fixed, str named/dynamic, None unknown)."""
    try:
        with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as buf:
            graphs = _sub(buf, (0, len(buf)), 7)  # ModelProto.graph
            if len(graphs) != 1:
                raise Unreadable("not an ONNX model (no single ModelProto.graph)")
            shapes: dict[str, list[int | str | None]] = {}
            for vi in _sub(buf, graphs[0], 11):  # GraphProto.input (ValueInfoProto)
                name, dims = None, None
                for f, w, v in _fields(buf, *vi):
                    if f == 1 and w == 2:
                        name = bytes(buf[v[0]:v[1]]).decode("utf-8", "replace")
                    elif f == 2 and w == 2:  # TypeProto
                        for tensor in _sub(buf, v, 1):  # TypeProto.tensor_type
                            for shape in _sub(buf, tensor, 2):  # Tensor.shape
                                dims = []
                                for dim in _sub(buf, shape, 1):  # TensorShapeProto.dim
                                    d: int | str | None = None
                                    for df, dw, dv in _fields(buf, *dim):
                                        if df == 1 and dw == 0:
                                            d = dv
                                        elif df == 2 and dw == 2:
                                            d = bytes(buf[dv[0]:dv[1]]).decode("utf-8", "replace")
                                    dims.append(d)
                if name is not None:
                    shapes[name] = dims if dims is not None else []
            return shapes
    except (OSError, ValueError) as exc:  # ValueError: mmap of an empty file
        raise Unreadable(f"cannot read {path}: {exc}") from exc


def check(weights: Path, lengths: dict[str, int]) -> tuple[list[str], list[str]]:
    """Return (ok lines, problems). Raises Unreadable when a model cannot be inspected."""
    ok, problems = [], []
    for model in MODELS:
        path = weights / model / "model.onnx"
        if not path.is_file():
            raise Unreadable(f"missing {path}")
        shapes = input_shapes(path)
        want = lengths[model]
        for inp in INPUTS:
            dims = shapes.get(inp)
            if dims is None:
                raise Unreadable(f"{model}/model.onnx has no input {inp!r} (inputs: {sorted(shapes)})")
            if len(dims) != 2:
                raise Unreadable(f"{model}/model.onnx input {inp} has shape {dims}, expected [batch, sequence]")
            seq = dims[1]
            if isinstance(seq, int):
                if seq != want:
                    problems.append(
                        f"{model}/model.onnx takes {seq} tokens ({inp} {dims}) but ai-lite sends {want} "
                        f"({ENV_NAME[model]}); every {model} call would fail"
                    )
                    continue
                ok.append(f"{model}: {inp} {dims} matches {want} tokens")
            else:
                ok.append(f"{model}: {inp} {dims} has a dynamic sequence dim; ai-lite sends {want} tokens")
    return ok, problems


def _tokens(raw: str) -> int:
    """A length given on the command line: an integer >= 1 (0 is a usage error, never "not set")."""
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise argparse.ArgumentTypeError(f"{raw!r} is not a token count (want an integer >= 1)")
    return value


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("weights", type=Path)
    ap.add_argument("--max-length-edge", type=_tokens)
    ap.add_argument("--max-length-heavy", type=_tokens)
    args = ap.parse_args(argv)
    try:
        lengths = default_lengths()
        if args.max_length_edge is not None:
            lengths["edge_ai"] = args.max_length_edge
        if args.max_length_heavy is not None:
            lengths["heavy_ai"] = args.max_length_heavy
        ok, problems = check(args.weights, lengths)
    except Unreadable as exc:
        print(f"check-onnx-input-length: REFUSED: {exc}. A model whose input length cannot be read is not shipped.", file=sys.stderr)
        return 2
    for line in ok:
        print(f"check-onnx-input-length: {line}")
    if problems:
        for line in problems:
            print(f"check-onnx-input-length: REFUSED: {line}", file=sys.stderr)
        print(
            "check-onnx-input-length: stage the weights this ai-lite expects "
            "(ai-lite/scripts/stage-weights.sh, default profile distilbert) and build again.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
