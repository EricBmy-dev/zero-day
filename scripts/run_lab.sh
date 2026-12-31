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

# Attente active que le serveur réponde (max ~10s).
for i in $(seq 1 20); do
  if curl -s -o /dev/null http://127.0.0.1:5000/; then
    echo "[lab] cible prête."
    break
  fi
  sleep 0.5
done

echo "[lab] lancement du fuzzer..."
python agent/fuzzer.py --url http://127.0.0.1:5000

echo "[lab] fini. Résultats dans data/findings_fuzzer.json"
