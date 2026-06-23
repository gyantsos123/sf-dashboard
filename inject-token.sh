#!/bin/bash
# Injects the sf CLI token for the target org into the running sf-dashboard
# Usage: ./inject-token.sh [org-alias]
ORG=${1:-new-shield-test}
PORT=${PORT:-3333}

echo "Fetching token for $ORG..."
JSON=$(/usr/local/bin/sf org display --target-org "$ORG" --json 2>/dev/null)
TOKEN=$(echo "$JSON" | python3 -c "import sys,json; print(json.load(sys.stdin)['result']['accessToken'])")
IURL=$(echo "$JSON"  | python3 -c "import sys,json; print(json.load(sys.stdin)['result']['instanceUrl'])")
ORGID=$(echo "$JSON" | python3 -c "import sys,json; print(json.load(sys.stdin)['result']['id'])" 2>/dev/null || echo "")

if [ -z "$TOKEN" ] || [ -z "$IURL" ]; then
  echo "Error: could not get token. Is '$ORG' authenticated?"
  exit 1
fi

echo "Injecting token for $IURL..."
curl -s -X POST "http://localhost:$PORT/api/auth/inject" \
  -H "Content-Type: application/json" \
  -d "{\"accessToken\":\"$TOKEN\",\"instanceUrl\":\"$IURL\",\"organizationId\":\"$ORGID\"}" \
  && echo "" && echo "Done. Refresh the dashboard."
