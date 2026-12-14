from dataclasses import dataclass


@dataclass(frozen=True)
class ReadResult:
    app: str
    level: str                    # "universal" | "raw"
    texts: tuple[str, ...]        # every string found, then one extra entry: all of them joined with no separator
                                  # (universal: per view, and only for a view of two or more strings)
    uploads_skipped: int
    reader_version: str           # "universal-1" | "raw-1"
    # Indexes in texts of the joined entries. The pipeline keeps only near_certain hits from them and
    # leaves their grouped shapes out of R40: the glue makes numbers and words that were never written.
    joined: tuple[int, ...] = ()
