"""
Client pour un LLM LOCAL servi par Ollama.

Ollama (https://ollama.com) est un petit serveur qui fait tourner des modèles
de langage sur ta machine, gratuitement, sans API payante. Il expose une API
HTTP sur http://localhost:11434.

Ce module isole TOUT le dialogue réseau avec le modèle. Le reste de l'agent
(reasoner.py) ne sait même pas qu'Ollama existe : il demande juste
"analyse ce texte" et reçoit du JSON. Ça te permettra plus tard de remplacer
Ollama par autre chose (llama.cpp, Transformers...) sans toucher au raisonneur.
"""

import json
import requests


class OllamaError(RuntimeError):
    """Erreur de communication avec Ollama (serveur éteint, modèle absent...)."""


class OllamaClient:
    def __init__(self, model="codellama", host="http://localhost:11434",
                 temperature=0.1, num_ctx=8192, timeout=600):
        # temperature basse = réponses plus déterministes (on veut de la rigueur,
        # pas de la créativité, pour un audit de sécurité).
        self.model = model
        self.host = host.rstrip("/")
        self.temperature = temperature
        self.num_ctx = num_ctx          # taille de la fenêtre de contexte (en tokens)
        self.timeout = timeout          # un petit modèle sur CPU peut être lent

    # --- vérification de disponibilité --------------------------------------
    def health(self):
        """Vérifie qu'Ollama répond et que le modèle demandé est installé.

        Retourne (ok: bool, message: str). Ne lève pas d'exception : on veut
        pouvoir afficher un message d'aide clair à l'utilisateur.
        """
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=5)
            resp.raise_for_status()
        except requests.RequestException as e:
            return False, (
                f"Ollama ne répond pas sur {self.host}. "
                f"Lance-le avec « ollama serve ». Détail : {e}"
            )

        models = [m["name"] for m in resp.json().get("models", [])]
        # Ollama nomme souvent les modèles « codellama:latest ».
        installed = any(m.split(":")[0] == self.model.split(":")[0] for m in models)
        if not installed:
            return False, (
                f"Le modèle « {self.model} » n'est pas installé. "
                f"Fais « ollama pull {self.model} ». "
                f"Modèles présents : {models or 'aucun'}"
            )
        return True, f"Ollama OK, modèle « {self.model} » disponible."

    # --- requête JSON --------------------------------------------------------
    def ask_json(self, system_prompt, user_prompt):
        """Envoie une conversation et EXIGE une réponse JSON valide.

        On utilise l'option format='json' d'Ollama : elle force le modèle à ne
        produire que du JSON bien formé. C'est crucial avec les petits modèles,
        qui sinon noient le JSON dans du bavardage.
        """
        payload = {
            "model": self.model,
            "format": "json",
            "stream": False,
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            resp = requests.post(f"{self.host}/api/chat", json=payload,
                                 timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as e:
            raise OllamaError(f"Échec de la requête à Ollama : {e}") from e

        raw = resp.json().get("message", {}).get("content", "")
        return parse_json_lenient(raw)


def parse_json_lenient(raw):
    """Analyse du JSON même si le modèle a ajouté du texte autour.

    Même avec format='json', mieux vaut être robuste : on tente d'abord un
    parse direct, puis on isole le premier objet {...} si besoin.
    """
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass
    # Repli : extraire du premier '{' au dernier '}'.
    start, end = raw.find("{"), raw.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            return json.loads(raw[start:end + 1])
        except json.JSONDecodeError:
            pass
    raise OllamaError(f"Réponse du modèle non analysable en JSON : {raw[:200]!r}")
