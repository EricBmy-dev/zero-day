"""
DASHBOARD — serveur de pilotage et de visualisation en temps réel.

Ce serveur fait deux choses :
  1. ORCHESTRE les 3 cerveaux : au clic sur "Démarrer", il lance la cible
     puis le fuzzer, le raisonneur et le validateur en sous-processus, DANS
     L'ORDRE (chaque étape a besoin des résultats de la précédente).
  2. DIFFUSE EN DIRECT, via Server-Sent Events (SSE), chaque ligne produite
     par ces sous-processus au navigateur — sans rafraîchissement de page,
     sans bibliothèque externe (SSE est un simple flux HTTP, supporté
     nativement par tous les navigateurs via `EventSource`).

Ce serveur tourne sur un port DIFFÉRENT (7000) de la cible (8000) : ce sont
deux programmes séparés, le dashboard ne fait qu'observer et piloter la
cible de l'extérieur, exactement comme le ferait un humain.

Usage :
    python dashboard/server.py
    -> http://127.0.0.1:7000
"""

import json
import os
import queue
import subprocess
import sys
import threading
import time

from flask import Flask, Response, render_template, request, jsonify

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from log_parser import classify_line

import re
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def _strip_ansi(text):
    """Les logs de Flask/werkzeug colorisent parfois leur sortie (codes
    ANSI) même quand elle est redirigée vers un pipe ; on les enlève avant
    affichage, sinon ça pollue le panneau terminal avec des \\x1b[32m."""
    return _ANSI_RE.sub("", text)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.join(BASE_DIR, "..")
TARGET_URL = "http://127.0.0.1:8000"
PYTHON = sys.executable   # le même interpréteur (et donc le même venv) que ce serveur

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Diffusion en direct : un bus d'événements avec historique, pour que
# chaque onglet connecté (même en rejoignant en cours de route) reçoive
# d'abord tout ce qui s'est déjà passé, puis la suite au fil de l'eau.
# ---------------------------------------------------------------------------
class EventBus:
    def __init__(self):
        self._subscribers = []
        self._history = []
        self._lock = threading.Lock()

    def publish(self, event):
        event.setdefault("ts", time.time())
        with self._lock:
            self._history.append(event)
            for q in self._subscribers:
                q.put(event)

    def subscribe(self):
        q = queue.Queue()
        with self._lock:
            for event in self._history:
                q.put(event)
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def reset(self):
        with self._lock:
            self._history = []


bus = EventBus()


# ---------------------------------------------------------------------------
# État global du run (un seul scan à la fois : projet pédagogique, on garde
# ça simple plutôt que de gérer une file de scans concurrents).
# ---------------------------------------------------------------------------
class RunState:
    def __init__(self):
        self.status = "inactif"      # inactif | en_cours | terminé | erreur | arrêté
        self.lock = threading.Lock()
        self.current_proc = None     # sous-processus en cours (pour /stop)
        self.target_proc = None      # la cible, si on l'a lancée nous-même
        self.we_started_target = False
        self.thread = None


state = RunState()


def _publish_system(text, level="info"):
    bus.publish({"level": level, "stage": "system", "text": text})


# ---------------------------------------------------------------------------
# Lancement et suivi d'un sous-processus, ligne par ligne, en direct
# ---------------------------------------------------------------------------
def stream_subprocess(cmd, stage, cwd=ROOT_DIR):
    """Lance une commande et publie chaque ligne de sa sortie au fil de
    l'eau. Bloquant : à appeler depuis le thread d'orchestration, jamais
    depuis une requête HTTP (qui doit répondre vite)."""
    proc = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1, env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    with state.lock:
        state.current_proc = proc

    for line in proc.stdout:
        event = classify_line(stage, _strip_ansi(line))
        bus.publish(event)

    proc.wait()
    with state.lock:
        state.current_proc = None
    return proc.returncode


def _target_is_ready():
    import requests
    try:
        r = requests.get(TARGET_URL + "/", timeout=2)
        return r.status_code == 200 and "MiniSocial" in r.text
    except requests.RequestException:
        return False


def _ensure_target_running():
    """Démarre la cible si besoin ; la réutilise si elle tourne déjà
    (ex: lancée manuellement par l'utilisateur dans un autre terminal)."""
    if _target_is_ready():
        _publish_system("La cible tourne déjà sur le port 8000 — réutilisée telle quelle.")
        state.we_started_target = False
        return True

    _publish_system("Démarrage de la cible (target/app.py)...")
    proc = subprocess.Popen(
        [PYTHON, "-u", os.path.join(ROOT_DIR, "target", "app.py")],
        cwd=ROOT_DIR, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        bufsize=1, env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    state.target_proc = proc
    state.we_started_target = True

    def _drain():
        for line in proc.stdout:
            bus.publish(classify_line("cible", _strip_ansi(line)))

    threading.Thread(target=_drain, daemon=True).start()

    for _ in range(20):
        if _target_is_ready():
            _publish_system("Cible prête.")
            return True
        time.sleep(0.5)

    _publish_system("La cible ne répond pas après 10s.", level="error")
    return False


def _ollama_available(model):
    import requests
    try:
        r = requests.get("http://localhost:11434/api/tags", timeout=3)
        r.raise_for_status()
        models = [m["name"] for m in r.json().get("models", [])]
        return any(m.split(":")[0] == model.split(":")[0] for m in models)
    except requests.RequestException:
        return False


def run_pipeline(include_reasoner, model):
    bus.reset()
    with state.lock:
        state.status = "en_cours"

    try:
        _publish_system("=== Démarrage du scan complet ===")

        if not _ensure_target_running():
            with state.lock:
                state.status = "erreur"
            return

        _publish_system("--- Cerveau A : fuzzer ---")
        stream_subprocess(
            [PYTHON, "-u", "agent/fuzzer.py", "--url", TARGET_URL],
            "fuzzer", cwd=ROOT_DIR,
        )

        if state.status == "arrêté":
            return

        if include_reasoner:
            if _ollama_available(model):
                _publish_system(f"--- Cerveau B : raisonneur LLM ({model}) ---")
                stream_subprocess(
                    [PYTHON, "-u", "agent/reasoner.py", "--model", model],
                    "reasoner", cwd=ROOT_DIR,
                )
            else:
                _publish_system(
                    f"Ollama indisponible ou modèle '{model}' absent : "
                    f"cerveau B sauté (fais 'ollama pull {model}' puis "
                    f"'ollama serve').", level="error",
                )
        else:
            _publish_system("Cerveau B (raisonneur) désactivé pour ce scan.")

        if state.status == "arrêté":
            return

        _publish_system("--- Cerveau C : validateur ---")
        stream_subprocess(
            [PYTHON, "-u", "agent/validator.py", "--url", TARGET_URL],
            "validator", cwd=ROOT_DIR,
        )

        _publish_system("=== Scan terminé ===", level="done")
        with state.lock:
            if state.status != "arrêté":
                state.status = "terminé"

    except Exception as e:
        _publish_system(f"Erreur inattendue dans l'orchestration : {e}", level="error")
        with state.lock:
            state.status = "erreur"
    finally:
        if state.we_started_target and state.target_proc:
            state.target_proc.terminate()
            state.we_started_target = False


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/events")
def events():
    def gen():
        q = bus.subscribe()
        try:
            while True:
                event = q.get()
                yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
        finally:
            bus.unsubscribe(q)

    return Response(gen(), mimetype="text/event-stream")


@app.route("/start", methods=["POST"])
def start():
    with state.lock:
        if state.status == "en_cours":
            return jsonify({"ok": False, "error": "Un scan est déjà en cours."}), 409
        state.status = "en_cours"

    payload = request.get_json(silent=True) or {}
    include_reasoner = bool(payload.get("include_reasoner", False))
    model = str(payload.get("model", "qwen2.5-coder"))[:64]

    state.thread = threading.Thread(
        target=run_pipeline, args=(include_reasoner, model), daemon=True,
    )
    state.thread.start()
    return jsonify({"ok": True})


@app.route("/stop", methods=["POST"])
def stop():
    with state.lock:
        state.status = "arrêté"
        proc = state.current_proc
        target_proc = state.target_proc if state.we_started_target else None
    if proc:
        proc.terminate()
    if target_proc:
        target_proc.terminate()
    _publish_system("Scan arrêté par l'utilisateur.", level="error")
    return jsonify({"ok": True})


@app.route("/status")
def status():
    with state.lock:
        return jsonify({"status": state.status})


if __name__ == "__main__":
    print(f"[dashboard] http://127.0.0.1:7000  (cible attendue sur {TARGET_URL})")
    app.run(host="127.0.0.1", port=7000, debug=False, threaded=True)
