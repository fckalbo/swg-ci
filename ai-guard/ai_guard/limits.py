from dataclasses import dataclass


@dataclass(frozen=True)
class Limits:
    body_cap: int = 1_048_576
    decompressed_cap: int = 4_194_304
    max_decompress_ratio: int = 100
    json_max_depth: int = 64
    json_max_nodes: int = 100_000
    blob_decode_depth: int = 2
    blob_max_bytes: int = 262_144
    time_budget_ms: int = 800


class CannotCheck(Exception):
    """The guard could not inspect the input. reason is one of:
    over_cap, undecodable, bad_encoding, too_deep, time_budget."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason
