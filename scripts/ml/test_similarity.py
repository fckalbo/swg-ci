"""Manual Milvus similarity probe for local dev (requires Milvus + sentence-transformers)."""

from pymilvus import connections, Collection
from sentence_transformers import SentenceTransformer
import numpy as np

connections.connect("default", host="localhost", port="19530")
collection = Collection("page_embeddings")
collection.load()
model = SentenceTransformer('all-MiniLM-L6-v2')

# Example: We are pretending a user visited a NEW url, but the page looks like this:
test_text = "Please connect your MetaMask wallet to verify your identity and secure your funds."
embedding = model.encode(test_text, convert_to_numpy=True)
embedding = embedding / np.linalg.norm(embedding)

results = collection.search(
    data=[embedding.tolist()],
    anns_field="embedding",
    param={"metric_type": "IP", "params": {"nprobe": 10}},
    limit=3,
    output_fields=["label"]
)

for hits in results:
    for hit in hits:
        print(f"Similarity Score: {hit.distance:.4f} | Label: {hit.entity.get('label')}")
