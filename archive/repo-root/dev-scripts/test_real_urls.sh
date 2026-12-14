#!/bin/bash
echo "=== Testing with Real URLs ==="
echo ""

# Clear Redis
docker exec -it swg-redis redis-cli FLUSHALL > /dev/null 2>&1

echo "1. Testing with example.com (safe):"
curl -s -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com"}' | jq .

sleep 2

echo ""
echo "2. Testing with suspicious path on safe domain:"
curl -s -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/login/verify-account"}' | jq .

sleep 2

echo ""
echo "3. Testing with your RBI demo page:"
curl -s -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"url": "http://localhost:8444/index.html"}' | jq .

echo ""
echo "4. Checking MongoDB for all recent requests:"
docker exec -it swg-mongo mongosh --eval '
db = db.getSiblingDB("swg");
print("\n=== Recent Requests with Heavy AI Scores ===\n");
db.requests.find(
  { heavy_score: { $exists: true, $ne: null } },
  { url: 1, edge_score: 1, heavy_score: 1, final_score: 1, verdict: 1 }
).sort({ timestamp: -1 }).limit(5).forEach(doc => {
  print(`URL: ${doc.url.substring(0, 60)}`);
  print(`  Edge: ${doc.edge_score?.toFixed(3)} | Heavy: ${doc.heavy_score?.toFixed(3)} | Final: ${doc.final_score?.toFixed(3)} | ${doc.verdict}`);
  print("");
});
'
