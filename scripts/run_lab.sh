#!/usr/bin/env bash
# Lance le labo complet en local :
#   1. démarre la cible vulnérable en arrière-plan
#   2. attend qu'elle réponde
#   3. lance le fuzzer contre elle
#   4. arrête la cible à la fin
#
# Usage :  bash scripts/run_lab.sh

set -euo pipefail
cd "$(dirname "$0")/.."

echo "[lab] démarrage de la cible..."
python target/app.py &
TARGET_PID=$!

# On s'assure d'arrêter la cible même en cas d'erreur / Ctrl-C.
trap 'echo "[lab] arrêt de la cible (pid $TARGET_PID)"; kill $TARGET_PID 2>/dev/null || true' EXIT

# Attente active que NOTRE cible réponde (max ~10s).
# On vérifie le code HTTP ET un contenu attendu (pas juste "une réponse
# quelconque"), car un autre service local peut déjà occuper ce port
# (ex: sur macOS, AirPlay Receiver répond parfois sur le port 5000 — c'est
# pour ça que ce labo utilise le port 8000 par défaut).
READY=0
for i in $(seq 1 20); do
  BODY=$(curl -s -w "\n%{http_code}" http://127.0.0.1:8000/ 2>/dev/null || true)
  CODE=$(echo "$BODY" | tail -n1)
  if [ "$CODE" = "200" ] && echo "$BODY" | grep -q "MiniSocial"; then
    echo "[lab] cible prête."
    READY=1
    break
  fi
  sleep 0.5
done

if [ "$READY" -ne 1 ]; then
  echo "[lab] ERREUR : la cible ne répond pas comme attendu sur le port 8000."
  echo "       Un autre service occupe peut-être ce port. Vérifie avec :"
  echo "         lsof -i :8000"
  exit 1
fi

echo "[lab] lancement du fuzzer..."
python agent/fuzzer.py --url http://127.0.0.1:8000

echo "[lab] fini. Résultats dans data/findings_fuzzer.json"
