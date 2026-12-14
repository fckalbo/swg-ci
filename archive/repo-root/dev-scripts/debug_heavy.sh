#!/bin/bash
echo "=== Heavy AI Debug ==="
echo ""

echo "1. Testing Heavy AI direct call:"
HEAVY_SCORE=$(docker exec -it swg-sidecar curl -s -X POST http://swg-triton:8000/v2/models/heavy_ai/infer \
  -H "Content-Type: application/json" \
  -d '{"inputs": [{"name": "input", "shape": [1, 1], "datatype": "BYTES", "data": [["This is a phishing page"]]}]}' \
  | jq -r '.outputs[0].data[0]')
echo "Heavy AI returned: $HEAVY_SCORE"
echo ""

echo "2. Testing fetch_page_text from sidecar:"
docker exec swg-sidecar python3 -c "import asyncio
import httpx
async def test():
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get('http://example.com')
            print(f'Status: {resp.status_code}')
            print(f'Content length: {len(resp.text)}')
    except Exception as e:
        print(f'Error: {e}')
asyncio.run(test())"
echo ""

echo "3. Testing a request that should trigger heavy AI:"
docker exec -it swg-redis redis-cli FLUSHALL > /dev/null 2>&1
curl -s -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/login/verify-account"}' | jq .
sleep 2
echo ""

echo "4. Checking if heavy_score was recorded:"
docker exec -it swg-mongo mongosh --eval 'db = db.getSiblingDB("swg");doc = db.requests.find({url: /example.com/}).sort({timestamp: -1}).limit(1).pretty();if (doc && doc.heavy_score) { print("✅ heavy_score: " + doc.heavy_score); } else { print("❌ heavy_score is null or missing"); print("edge_score: " + (doc.edge_score || "unknown")); }'
