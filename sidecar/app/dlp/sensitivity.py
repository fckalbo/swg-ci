"""Shared sensitivity classification: Public → Restricted.

Signal order of trust (highest first):
1. Explicit labels (MIP/AIP/custom metadata)
2. Company markers / PDF signatures
3. Document fingerprints (exact + similarity)
4. Content patterns (regex pack hits)
5. Path / owner context
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

SensitivityClass = Literal["Public", "Internal", "Confidential", "Restricted"]

_CLASS_RANK: dict[str, int] = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}

_LABEL_MAP = {
    "public": "Public",
    "general": "Public",
    "internal": "Internal",
    "confidential": "Confidential",
    "secret": "Restricted",
    "restricted": "Restricted",
    "highly confidential": "Restricted",
}


@dataclass
class SensitivityResult:
    sensitivity_class: SensitivityClass
    signals: list[str] = field(default_factory=list)
    score: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "sensitivity_class": self.sensitivity_class,
            "signals": list(self.signals),
            "score": self.score,
        }


def _max_class(a: SensitivityClass, b: SensitivityClass) -> SensitivityClass:
    return a if _CLASS_RANK[a] >= _CLASS_RANK[b] else b


def classify_from_label(label: str | None) -> SensitivityResult | None:
    if not label:
        return None
    key = label.strip().lower()
    mapped = _LABEL_MAP.get(key)
    if not mapped:
        for needle, cls in _LABEL_MAP.items():
            if needle in key:
                mapped = cls
                break
    if not mapped:
        return None
    return SensitivityResult(
        sensitivity_class=mapped,  # type: ignore[arg-type]
        signals=[f"label:{label.strip()}"],
        score=_CLASS_RANK[mapped] * 25,
    )


def classify_from_markers(text: str, markers: list[str]) -> SensitivityResult | None:
    body = text or ""
    hits: list[str] = []
    for marker in markers:
        m = (marker or "").strip()
        if not m:
            continue
        if re.search(re.escape(m), body, re.IGNORECASE):
            hits.append(f"marker:{m[:64]}")
    if not hits:
        return None
    # Company markers default to Confidential; "RESTRICTED" wording upgrades.
    cls: SensitivityClass = "Confidential"
    joined = " ".join(hits).upper()
    if "RESTRICTED" in joined or "SECRET" in joined:
        cls = "Restricted"
    return SensitivityResult(sensitivity_class=cls, signals=hits, score=_CLASS_RANK[cls] * 20)


def classify_from_patterns(signature_ids: list[str]) -> SensitivityResult | None:
    if not signature_ids:
        return None
    restricted_ids = {"OPENSSH_PRIVATE_KEY", "GENERIC_PRIVATE_KEY_PEM", "AWS_SECRET_KEY_PAIR"}
    confidential_ids = {"PCI_PAN_LUHN", "US_SSN", "FR_NIR", "IBAN_MOD97", "DZ_CIN", "DZ_NIF", "DZ_NSS"}
    cls: SensitivityClass = "Internal"
    signals: list[str] = []
    for sid in signature_ids:
        signals.append(f"pattern:{sid}")
        if sid in restricted_ids:
            cls = "Restricted"
        elif sid in confidential_ids:
            cls = _max_class(cls, "Confidential")
        elif sid.startswith("CUSTOM_"):
            cls = _max_class(cls, "Confidential")
    return SensitivityResult(sensitivity_class=cls, signals=signals, score=_CLASS_RANK[cls] * 18)


def classify_from_path(path: str | None) -> SensitivityResult | None:
    if not path:
        return None
    lower = path.lower()
    if any(x in lower for x in ("/finance/", "\\finance\\", "/hr/", "\\hr\\", "payroll", "secret")):
        return SensitivityResult(
            sensitivity_class="Confidential",
            signals=[f"path:{path[:128]}"],
            score=30,
        )
    if any(x in lower for x in ("/public/", "\\public\\", "downloads")):
        return SensitivityResult(
            sensitivity_class="Public",
            signals=[f"path:{path[:128]}"],
            score=5,
        )
    return None


def classify_sensitivity(
    *,
    text: str = "",
    label: str | None = None,
    markers: list[str] | None = None,
    signature_ids: list[str] | None = None,
    path: str | None = None,
    fingerprint_class: SensitivityClass | None = None,
    fingerprint_signal: str | None = None,
) -> SensitivityResult:
    """Combine signals; highest class wins."""
    results: list[SensitivityResult] = []
    labeled = classify_from_label(label)
    if labeled:
        results.append(labeled)
    if fingerprint_class:
        results.append(
            SensitivityResult(
                sensitivity_class=fingerprint_class,
                signals=[fingerprint_signal or "fingerprint:exact"],
                score=_CLASS_RANK[fingerprint_class] * 22,
            )
        )
    marked = classify_from_markers(text, markers or [])
    if marked:
        results.append(marked)
    patterned = classify_from_patterns(signature_ids or [])
    if patterned:
        results.append(patterned)
    pathed = classify_from_path(path)
    if pathed:
        results.append(pathed)

    if not results:
        return SensitivityResult(sensitivity_class="Internal", signals=["default:internal"], score=10)

    best = results[0]
    for r in results[1:]:
        if _CLASS_RANK[r.sensitivity_class] > _CLASS_RANK[best.sensitivity_class]:
            best = SensitivityResult(
                sensitivity_class=r.sensitivity_class,
                signals=list(dict.fromkeys(best.signals + r.signals)),
                score=max(best.score, r.score),
            )
        else:
            best.signals = list(dict.fromkeys(best.signals + r.signals))
            best.score = max(best.score, r.score)
    return best
