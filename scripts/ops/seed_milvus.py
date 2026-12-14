#!/usr/bin/env python3
"""Seed Milvus with real phishing page embeddings from OpenPhish."""

import requests
import time
import sys
from bs4 import BeautifulSoup
from sentence_transformers import SentenceTransformer
from pymilvus import connections, Collection, utility
import numpy as np

# ---------- Configuration ----------
FEED_URL = "https://openphish.com/feed.txt"
MILVUS_HOST = "localhost"  # because script runs on host, not inside container
MILVUS_PORT = "19530"
COLLECTION_NAME = "page_embeddings"
BATCH_SIZE = 50          # process 50 URLs per run (increase later)
REQUEST_TIMEOUT = 8      # seconds per fetch
DELAY_BETWEEN_REQUESTS = 1.0

def extract_text(html: str) -> str:
    """Same extraction logic as sidecar/main.py"""
    soup = BeautifulSoup(html, 'html.parser')
    for script in soup(["script", "style"]):
        script.decompose()
    text = soup.get_text(separator=' ', strip=True)
    return text[:2000]   # limit to 2000 chars

def main():
    print("🔌 Connecting to Milvus...")
    connections.connect("default", host=MILVUS_HOST, port=MILVUS_PORT)
    
    if not utility.has_collection(COLLECTION_NAME):
        print(f"❌ Collection '{COLLECTION_NAME}' does not exist. Run docker-compose first.")
        sys.exit(1)
    
    collection = Collection(COLLECTION_NAME)
    collection.load()
    print(f"✅ Collection '{COLLECTION_NAME}' loaded, current entities: {collection.num_entities}")
    
    print("🧠 Loading embedding model (all-MiniLM-L6-v2)...")
    model = SentenceTransformer('all-MiniLM-L6-v2')
    
    print(f"🌐 Fetching live phishing URLs from OpenPhish...")
    try:
        resp = requests.get(FEED_URL, timeout=15)
        resp.raise_for_status()
        # OpenPhish is a plain text file, one URL per line
        all_urls = [line.strip() for line in resp.text.splitlines() if line.strip()]
        print(f"✅ Retrieved {len(all_urls)} reported phishing URLs.")
    except Exception as e:
        print(f"❌ Failed to fetch threat feed: {e}")
        sys.exit(1)
    
    # Limit to BATCH_SIZE for this run
    urls_to_process = all_urls[:BATCH_SIZE]
    success_count = 0
    failed_count = 0
    
    print(f"🚀 Processing up to {len(urls_to_process)} URLs...")
    
    for idx, url in enumerate(urls_to_process, 1):
        print(f"\n[{idx}/{len(urls_to_process)}] {url[:80]}...")
        try:
            # Fetch the page (same as sidecar's fetch_page_text but full HTML)
            page_resp = requests.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
            if page_resp.status_code != 200:
                print(f"  ⚠️ HTTP {page_resp.status_code} – skipping")
                failed_count += 1
                continue
            
            text = extract_text(page_resp.text)
            if len(text) < 50:
                print(f"  ⚠️ Extracted text too short ({len(text)} chars) – skipping")
                failed_count += 1
                continue
            
            # Generate embedding and normalise (L2 norm = 1)
            embedding = model.encode(text, convert_to_numpy=True)
            embedding = embedding / np.linalg.norm(embedding)
            
            # Insert into Milvus
            collection.insert([
                [embedding.tolist()],   # embedding
                ["phishing"],           # label
                [int(time.time())]      # timestamp
            ])
            print(f"  ✅ Embedded and stored (text length: {len(text)} chars)")
            success_count += 1
            
        except requests.Timeout:
            print(f"  ❌ Timeout – skipping")
            failed_count += 1
        except Exception as e:
            print(f"  ❌ Error: {e}")
            failed_count += 1
        
        # Polite delay
        time.sleep(DELAY_BETWEEN_REQUESTS)
    
    # Flush to ensure all inserts are persisted
    collection.flush()
    print("\n" + "="*50)
    print(f"🎉 Seeding complete!")
    print(f"   ✅ Successful inserts: {success_count}")
    print(f"   ❌ Failed/skipped: {failed_count}")
    print(f"   📊 Total entities now in Milvus: {collection.num_entities}")
    print("="*50)

if __name__ == "__main__":
    main()
