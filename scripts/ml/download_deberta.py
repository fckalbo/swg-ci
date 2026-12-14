"""Download DeBERTa model weights into models/heavy_ai/1/model_files for Triton."""

from transformers import AutoTokenizer, AutoModelForSequenceClassification
import os

save_path = './models/heavy_ai/1/model_files'
os.makedirs(save_path, exist_ok=True)

print('Downloading DeBERTa-v3-base (Forcing SLOW tokenizer files)...')
# use_fast=False saves spm.model; requires protobuf at download time.
try:
    import google.protobuf  # noqa: F401
except ImportError:
    import subprocess
    import sys
    subprocess.check_call([sys.executable, '-m', 'pip', 'install', '-q', 'protobuf', 'sentencepiece'])
tokenizer = AutoTokenizer.from_pretrained('microsoft/deberta-v3-base', use_fast=False)
model = AutoModelForSequenceClassification.from_pretrained('microsoft/deberta-v3-base', num_labels=2)

tokenizer.save_pretrained(save_path)
model.save_pretrained(save_path)
print('Success! DeBERTa saved securely with the correct vocabulary files.')
