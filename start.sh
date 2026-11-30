#!/bin/bash
# NAPT_START_CLEAN — nettoie les anciens processus + le verrou Qdrant avant de demarrer
# (evite le blocage "Recherche CVE" cause par un backend fantome qui garde la base)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"
source venv/bin/activate

echo "=== Nettoyage ==="
pkill -9 -f "uvicorn main:app" 2>/dev/null && echo "  ancien backend arrete"
pkill -9 -f "vite" 2>/dev/null && echo "  ancien frontend arrete"
sleep 1
rm -f "$SCRIPT_DIR/qdrant_db/.lock" 2>/dev/null && echo "  verrou Qdrant libere"

echo "=== N.A.P.T ==="
echo "Backend  : http://localhost:8000"
echo "Frontend : http://localhost:5173"

uvicorn main:app --host 0.0.0.0 --port 8000 > /tmp/napt_backend.log 2>&1 &
BACK_PID=$!
sleep 3

FRONT=""
for d in "../napt_frontend_test" "../napt-frontend" "../napt_frontend"; do
  if [ -d "$d" ]; then FRONT="$d"; break; fi
done

if [ -n "$FRONT" ]; then
  trap "kill $BACK_PID 2>/dev/null" EXIT
  ( cd "$FRONT" && npm run dev )
else
  echo "Frontend non trouve. Backend seul."
  wait $BACK_PID
fi
