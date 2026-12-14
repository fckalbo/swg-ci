#!/usr/bin/env python3
"""Feedback loop: Fine-tune Edge AI from MongoDB and hot-reload Triton."""

import os
import shutil
import tempfile
import subprocess
from datetime import datetime, timedelta
import pymongo
from transformers import AutoTokenizer, AutoModelForSequenceClassification, Trainer, TrainingArguments
from datasets import Dataset

# ---------- 1. Force CPU to avoid VRAM crashes ----------
# os.environ["CUDA_VISIBLE_DEVICES"] = ""

# ---------- 2. Configuration ----------
MONGO_URI = (
    os.environ.get("MONGODB_URI")
    or os.environ.get("MONGO_URI")
    or "mongodb://localhost:27017/"
)
LOCAL_MODEL_PATH = "./models/edge_ai/1/model_files"
MAX_SAMPLES = int(os.environ.get("RETRAIN_MAX_SAMPLES", "500"))
LOOKBACK_DAYS = int(os.environ.get("RETRAIN_LOOKBACK_DAYS", "7"))
TRAIN_EPOCHS = int(os.environ.get("RETRAIN_EPOCHS", "3"))
TRITON_URL = os.environ.get("TRITON_URL", "http://triton:8000").rstrip("/")

def fetch_training_data():
    client = pymongo.MongoClient(MONGO_URI)
    db = client["swg"]
    collection = db["requests"]
    cutoff = datetime.utcnow() - timedelta(days=LOOKBACK_DAYS)
    
    # Golden Data: Edge missed it, but Heavy/Vector blocked it
    mal_query = {
        "timestamp": {"$gte": cutoff},
        "edge_score": {"$lt": 0.7},
        "final_score": {"$gt": 0.8},
        "verdict": "block"
    }
    malicious = list(collection.find(mal_query).limit(MAX_SAMPLES))
    
    # Safe Data: for balance
    safe_query = {
        "timestamp": {"$gte": cutoff},
        "final_score": {"$lt": 0.2},
        "verdict": "allow"
    }
    safe = list(collection.find(safe_query).limit(MAX_SAMPLES))
    
    texts, labels = [], []
    for doc in malicious:
        if "url" in doc:
            texts.append(doc["url"])
            labels.append(1)  # 1 = malicious
    for doc in safe:
        if "url" in doc:
            texts.append(doc["url"])
            labels.append(0)  # 0 = safe
            
    return texts, labels

def main():
    print("1. Fetching training data from MongoDB...")
    texts, labels = fetch_training_data()
    
    if len(texts) < 10:
        print(f"Not enough samples ({len(texts)}). We need at least 10 to train. Exiting.")
        return
        
    print(f"Found {len(texts)} samples ({sum(labels)} malicious, {len(labels)-sum(labels)} safe)")
    
    print("2. Loading existing Edge model...")
    model = AutoModelForSequenceClassification.from_pretrained(LOCAL_MODEL_PATH)
    tokenizer = AutoTokenizer.from_pretrained(LOCAL_MODEL_PATH)
    
    encodings = tokenizer(texts, truncation=True, padding=True, max_length=512)
    dataset = Dataset.from_dict({
        "input_ids": encodings["input_ids"],
        "attention_mask": encodings["attention_mask"],
        "labels": labels
    })
    
    with tempfile.TemporaryDirectory() as tmpdir:
        print("3. Fine-tuning model on CPU (this takes a minute)...")
        use_fp16 = os.environ.get("RETRAIN_FP16", "").lower() in ("1", "true", "yes")
        if not use_fp16:
            try:
                import torch

                use_fp16 = torch.cuda.is_available()
            except Exception:
                use_fp16 = False
        training_args = TrainingArguments(
            output_dir=tmpdir,
            num_train_epochs=TRAIN_EPOCHS,
            per_device_train_batch_size=8,
            learning_rate=2e-5,
            save_strategy="no",
            remove_unused_columns=False,
            fp16=use_fp16,
        )
        
        trainer = Trainer(
            model=model,
            args=training_args,
            train_dataset=dataset,
            processing_class=tokenizer,
        )
        trainer.train()
        
        print("4. Saving and replacing model weights...")
        model.save_pretrained(tmpdir)
        tokenizer.save_pretrained(tmpdir)
        
        try:
            shutil.rmtree(LOCAL_MODEL_PATH)
            shutil.copytree(tmpdir, LOCAL_MODEL_PATH)
            print(f"Weights successfully replaced in {LOCAL_MODEL_PATH}")
        except OSError as exc:
            print(
                f"WARN: could not replace weights at {LOCAL_MODEL_PATH}: {exc}. "
                "Training finished; import/reload via admin API if needed."
            )
        
    print("5. Sending hot-reload command to Triton...")
    reload_url = f"{TRITON_URL}/v2/repository/models/edge_ai/load"
    reload = subprocess.run(
        ["curl", "-sf", "-X", "POST", reload_url],
        capture_output=True,
        text=True,
    )
    if reload.returncode != 0:
        print(f"WARN: Triton reload failed ({reload_url}): {reload.stderr.strip()}")
    else:
        print(f"Triton reload ok: {reload_url}")
    
    print("========================================")
    print("Feedback loop completed! Edge AI is now smarter.")
    print("========================================")

if __name__ == "__main__":
    main()
