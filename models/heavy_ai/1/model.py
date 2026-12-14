import numpy as np
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification
import triton_python_backend_utils as pb_utils
import os

class TritonPythonModel:
    def initialize(self, args):
        model_path = os.path.join(os.path.dirname(__file__), "model_files")
        print(f"[Heavy AI] Loading DeBERTa-v3 from {model_path}")
        
        # CRITICAL: use_fast=False prevents Rust crashes!
        self.tokenizer = AutoTokenizer.from_pretrained(model_path, use_fast=False)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_path, num_labels=2)
        
        if torch.cuda.is_available():
            self.model = self.model.cuda()
            print("[Heavy AI] DeBERTa-v3 loaded on GPU (RTX 4070)")
        else:
            print("[Heavy AI] DeBERTa-v3 loaded on CPU")
        
        self.model.eval()

    def execute(self, requests):
        responses = []
        for request in requests:
            try:
                text_tensor = pb_utils.get_input_tensor_by_name(request, "input")
                text_bytes = text_tensor.as_numpy()[0][0]
                text = text_bytes.decode('utf-8')
                
                inputs = self.tokenizer(text, return_tensors="pt", truncation=True, max_length=256, padding=True)
                
                if torch.cuda.is_available():
                    inputs = {k: v.cuda() for k, v in inputs.items()}
                
                with torch.no_grad():
                    outputs = self.model(**inputs)
                    probs = torch.softmax(outputs.logits, dim=1)
                    malicious_score = probs[0][1].item()
                
                output_tensor = pb_utils.Tensor("output", np.array([[malicious_score]], dtype=np.float32))
                responses.append(pb_utils.InferenceResponse(output_tensors=[output_tensor]))
                
            except Exception as e:
                print(f"[Heavy AI] Error: {e}")
                output_tensor = pb_utils.Tensor("output", np.array([[0.0]], dtype=np.float32))
                responses.append(pb_utils.InferenceResponse(output_tensors=[output_tensor]))
                
        return responses

    def finalize(self):
        print("[Heavy AI] Finalized")
