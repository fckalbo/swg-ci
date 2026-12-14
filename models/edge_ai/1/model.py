import numpy as np
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification
import triton_python_backend_utils as pb_utils
import os

class TritonPythonModel:
    def initialize(self, args):
        # Look for model files in a subdirectory "model_files"
        model_path = os.path.join(os.path.dirname(__file__), "model_files")
        self.tokenizer = AutoTokenizer.from_pretrained(model_path)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            model_path,
            num_labels=2
        )
        self.model.eval()
        print("Edge model initialized (DistilBERT URL classifier, max_length=128)")

    def execute(self, requests):
        responses = []
        for request in requests:
            input_tensor = pb_utils.get_input_tensor_by_name(request, "input")
            input_data = input_tensor.as_numpy()
            url_bytes = input_data[0][0]
            url = url_bytes.decode('utf-8')

            inputs = self.tokenizer(url, return_tensors="pt", truncation=True, max_length=128)
            with torch.no_grad():
                outputs = self.model(**inputs)
                logits = outputs.logits
                probs = torch.softmax(logits, dim=1)
                malicious_score = probs[0][1].item()

            output_tensor = pb_utils.Tensor("output", np.array([[malicious_score]], dtype=np.float32))
            responses.append(pb_utils.InferenceResponse(output_tensors=[output_tensor]))
        return responses

    def finalize(self):
        print("Edge model finalized")
