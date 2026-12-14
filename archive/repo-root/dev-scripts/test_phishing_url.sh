#!/bin/bash
echo "=== Testing with Phishing URL ==="
echo ""

# Clear Redis
docker exec -it swg-redis redis-cli FLUSHALL > /dev/null 2>&1

# Test with a URL that has phishing indicators
curl -s -X POST http://localhost:8000/classify \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypal.com.verify-account.xyz/login"}' | jq .

sleep 2

echo ""
echo "Checking MongoDB..."
docker exec -it swg-mongo mongosh --eval '
db = db.getSiblingDB("swg");
doc = db.requests.find({url: /paypal/}).sort({timestamp: -1}).limit(1).pretty();
if (doc) {
    print("\nEdge Score: " + doc.edge_score);
    print("Heavy Score: " + doc.heavy_score);
    print("Final Score: " + doc.final_score);
    print("Verdict: " + doc.verdict);
}
'
