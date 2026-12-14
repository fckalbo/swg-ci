#!/bin/bash
echo "=== Recent AI Scores ==="
echo ""

docker exec -it swg-mongo mongosh --quiet --eval '
db = db.getSiblingDB("swg");
print("Last 10 requests with heavy_score:\n");
db.requests.find(
  { heavy_score: { $exists: true, $ne: null } },
  { url: 1, edge_score: 1, heavy_score: 1, final_score: 1, verdict: 1, timestamp: 1 }
).sort({ timestamp: -1 }).limit(10).forEach(doc => {
  let edge = typeof doc.edge_score === "number" ? doc.edge_score.toFixed(4) : doc.edge_score;
  let heavy = typeof doc.heavy_score === "number" ? doc.heavy_score.toFixed(4) : doc.heavy_score;
  let final = typeof doc.final_score === "number" ? doc.final_score.toFixed(4) : doc.final_score;
  print(`${doc.verdict.toUpperCase()}: ${doc.url.substring(0, 50)}`);
  print(`  Edge: ${edge} | Heavy: ${heavy} | Final: ${final}\n`);
});
'
