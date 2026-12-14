"""Shared GPU training loop for sequence classifiers."""
from __future__ import annotations

import json
import time
from pathlib import Path

import torch
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup


class JsonlCls(Dataset):
    def __init__(self, rows: list[dict], tokenizer, max_length: int) -> None:
        self.rows = rows
        self.tok = tokenizer
        self.max_length = max_length

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, idx: int) -> dict:
        rec = self.rows[idx]
        enc = self.tok(
            rec["text"],
            truncation=True,
            max_length=self.max_length,
            padding="max_length",
            return_tensors="pt",
        )
        item = {k: v.squeeze(0) for k, v in enc.items()}
        item["labels"] = torch.tensor(int(rec["label"]), dtype=torch.long)
        return item


def _device() -> torch.device:
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU required for this slice (RTX 4070). torch.cuda.is_available() is False")
    return torch.device("cuda")


@torch.no_grad()
def _eval_loss(model, loader, device) -> float:
    model.eval()
    total = 0.0
    n = 0
    for batch in loader:
        batch = {k: v.to(device) for k, v in batch.items()}
        out = model(**batch)
        total += float(out.loss) * batch["labels"].size(0)
        n += batch["labels"].size(0)
    return total / max(n, 1)


def train_classifier(
    *,
    base_model: str | Path,
    train_rows: list[dict],
    val_rows: list[dict],
    out_dir: Path,
    max_length: int,
    epochs: int,
    batch_size: int,
    lr: float,
    use_fast_tokenizer: bool,
    tokenizer_name: str | Path | None = None,
) -> dict:
    device = _device()
    out_dir.mkdir(parents=True, exist_ok=True)
    tok_src = tokenizer_name or base_model
    try:
        tok = AutoTokenizer.from_pretrained(str(tok_src), use_fast=use_fast_tokenizer)
    except Exception:
        tok = AutoTokenizer.from_pretrained(str(tok_src), use_fast=not use_fast_tokenizer)
    model = AutoModelForSequenceClassification.from_pretrained(str(base_model), num_labels=2)
    model.to(device)
    model.train()

    train_ds = JsonlCls(train_rows, tok, max_length)
    val_ds = JsonlCls(val_rows, tok, max_length)
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, num_workers=0)
    val_loader = DataLoader(val_ds, batch_size=batch_size, shuffle=False, num_workers=0)

    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    steps = max(1, epochs * len(train_loader))
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * steps), steps)
    scaler = torch.amp.GradScaler("cuda")

    history = []
    t0 = time.time()
    for epoch in range(1, epochs + 1):
        model.train()
        running = 0.0
        seen = 0
        for batch in train_loader:
            batch = {k: v.to(device) for k, v in batch.items()}
            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.float16):
                out = model(**batch)
                loss = out.loss
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(opt)
            scaler.update()
            sched.step()
            running += float(loss.detach()) * batch["labels"].size(0)
            seen += batch["labels"].size(0)
        val_loss = _eval_loss(model, val_loader, device)
        row = {
            "epoch": epoch,
            "train_loss": running / max(seen, 1),
            "val_loss": val_loss,
            "sec": round(time.time() - t0, 1),
            "gpu": torch.cuda.get_device_name(0),
        }
        history.append(row)
        print(json.dumps(row), flush=True)

    model.save_pretrained(out_dir)
    tok.save_pretrained(out_dir)
    meta = {
        "base_model": str(base_model),
        "tokenizer": str(tok_src),
        "max_length": max_length,
        "epochs": epochs,
        "batch_size": batch_size,
        "lr": lr,
        "n_train": len(train_rows),
        "n_val": len(val_rows),
        "history": history,
        "device": torch.cuda.get_device_name(0),
        "elapsed_sec": round(time.time() - t0, 1),
    }
    (out_dir / "train_meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    return meta
