#!/usr/bin/env python3
"""Write a minimal ONNX ModelProto (no weights) whose graph inputs are input_ids and attention_mask
with shape [batch, SEQ]. SEQ is an int (fixed) or a name (dynamic). Standard library only.

    make-onnx-stub.py OUT.onnx SEQ [--extra-field]

--extra-field puts a large unrelated field (a fake initializer) before the inputs, as real exports
do, so the reader must skip it rather than parse it.
"""
from __future__ import annotations

import sys


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _ld(field: int, payload: bytes) -> bytes:
    return _varint(field << 3 | 2) + _varint(len(payload)) + payload


def _vi(field: int, value: int) -> bytes:
    return _varint(field << 3) + _varint(value)


def _dim(d) -> bytes:
    return _ld(1, _vi(1, d) if isinstance(d, int) else _ld(2, str(d).encode()))


def _value_info(name: str, dims) -> bytes:
    shape = b"".join(_dim(d) for d in dims)
    tensor = _vi(1, 7) + _ld(2, shape)  # elem_type INT64, shape
    return _ld(1, name.encode()) + _ld(2, _ld(1, tensor))


def model(seq, extra_field: bool = False) -> bytes:
    graph = _ld(2, b"stub")  # GraphProto.name
    if extra_field:
        graph += _ld(5, _ld(8, b"w") + _ld(9, b"\0" * 4096))  # initializer: name + raw_data
    for name in ("input_ids", "attention_mask"):
        graph += _ld(11, _value_info(name, ["batch", seq]))
    graph += _ld(12, _value_info("logits", ["batch", 2]))
    return _vi(1, 8) + _ld(2, b"stub") + _ld(7, graph) + _ld(8, _ld(1, b"") + _vi(2, 17))


def main() -> int:
    out, seq = sys.argv[1], sys.argv[2]
    extra = "--extra-field" in sys.argv[3:]
    with open(out, "wb") as fh:
        fh.write(model(int(seq) if seq.isdigit() else seq, extra))
    return 0


if __name__ == "__main__":
    sys.exit(main())
