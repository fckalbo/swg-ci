import numpy as np

from train.calibrate import metrics_at, pick_threshold


def test_pick_threshold_respects_fpr_cap() -> None:
    # 100 benign scores ~N(0.2), 100 phish ~N(0.8)
    rng = np.random.default_rng(0)
    neg = rng.normal(0.20, 0.05, 200)
    pos = rng.normal(0.80, 0.05, 200)
    scores = np.clip(np.concatenate([neg, pos]), 0, 1)
    labels = np.array([0] * 200 + [1] * 200)
    picked = pick_threshold(scores, labels, target_fpr=0.02)
    assert picked["chosen"]["fpr"] <= 0.02 + 1e-9
    assert picked["chosen"]["recall"] > 0.8


def test_metrics_at_known_confusion() -> None:
    scores = np.array([0.1, 0.9, 0.6, 0.2])
    labels = np.array([0, 1, 0, 1])
    m = metrics_at(scores, labels, 0.5)
    assert m["fp"] == 1
    assert m["fn"] == 1
    assert m["tp"] == 1
    assert m["tn"] == 1
