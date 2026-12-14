#!/bin/bash
echo "=== Testing Edge AI Improvement ==="
echo ""

# Clear Redis to force fresh Edge AI evaluation
docker exec -it swg-redis redis-cli FLUSHALL > /dev/null 2>&1

# Test URLs that were in the training data
echo "Testing URL that was previously 0.5 (malicious in training):"
curl -s -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"url": "http://test-malicious-1.com"}' | jq .

echo ""
echo "Testing safe URL:"
curl -s -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"url": "http://test-safe-1.com"}' | jq .

echo ""
echo "Checking if Edge AI scores changed:"
docker exec -it swg-mongo mongosh --eval '
db = db.getSiblingDB("swg");
print("\nBefore training (older records):");
db.requests.find({url: "http://test-malicious-1.com"}).sort({timestamp: 1}).limit(1).forEach(doc => {
  print(`  Edge Score: ${doc.edge_score}`);
});

print("\nAfter training (newer records):");
db.requests.find({url: "http://test-malicious-1.com"}).sort({timestamp: -1}).limit(1).forEach(doc => {
  print(`  Edge Score: ${doc.edge_score}`);
});
'
