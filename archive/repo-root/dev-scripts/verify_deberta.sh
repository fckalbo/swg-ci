#!/bin/bash
echo "=== DeBERTa Upgrade Verification ==="
echo ""
echo "1. Checking spm.model exists..."
if [ -f "./models/heavy_ai/1/model_files/spm.model" ]; then
    echo "✅ spm.model exists"
else
    echo "❌ spm.model MISSING - this will cause errors!"
fi
echo ""
echo "2. Checking model.py has use_fast=False..."
if grep -q "use_fast=False" ./models/heavy_ai/1/model.py; then
    echo "✅ use_fast=False found"
else
    echo "❌ use_fast=False missing - will cause Rust errors!"
fi
echo ""
echo "3. Checking Triton logs for DeBERTa..."
docker logs swg-triton --tail 20 | grep -i "deberta" || echo "⚠️ No DeBERTa logs found"
echo ""
echo "4. Testing inference..."
curl -s -X POST http://localhost:8000/classify \
     -H "Content-Type: application/json" \
     -d '{"url": "http://paypal.com.verify-account.com"}' | jq .
