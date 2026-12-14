#!/bin/bash
echo "=== Verifying DeBERTa is Used ==="
echo ""

# Clear Redis
docker exec -it swg-redis redis-cli FLUSHALL > /dev/null 2>&1

# Test a URL that will trigger the grey zone (edge_score 0.3-0.7)
echo "Testing URL that should trigger Heavy AI (DeBERTa):"
curl -s -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/secure/login/verify"}' | jq .

sleep 2

echo ""
echo "Checking MongoDB for heavy_score presence:"
docker exec -it swg-mongo mongosh --eval '
db = db.getSiblingDB("swg");
docs = db.requests.find(
  { 
    url: /example.com/,
    heavy_score: { $exists: true, $ne: null }
  }
).sort({timestamp: -1}).limit(3);

count = docs.toArray().length;
if (count > 0) {
  print(`✅ DeBERTa is working! Found ${count} requests with heavy_score`);
  docs.forEach(doc => {
    print(`   Edge: ${doc.edge_score?.toFixed(3)} | Heavy: ${doc.heavy_score?.toFixed(3)} | Final: ${doc.final_score?.toFixed(3)}`);
  });
} else {
  print("❌ No heavy_score found - DeBERTa may not be triggered");
}
'
