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
import time

import requests


class OllamaError(RuntimeError):
    """Erreur de communication avec Ollama (serveur éteint, modèle absent...)."""


class OllamaClient:
    def __init__(self, model="codellama", host="http://localhost:11434",
                 temperature=0.0, num_ctx=8192, num_predict=1024, timeout=600,
                 max_retries=1, seed=1337, repeat_penalty=1.3):
        # temperature 0 + seed fixe = réponses REPRODUCTIBLES : le même code
        # analysé deux fois donne le même verdict, au lieu de « trouvé au run
        # 1, raté au run 2 » (variance observée en pratique sur target3). On
        # veut de la rigueur d'audit, pas de la créativité.
        self.model = model
        self.host = host.rstrip("/")
        self.temperature = temperature
        self.seed = seed
        # repeat_penalty > 1 décourage le modèle de boucler sur les mêmes
        # tokens — c'est ce bouclage qui faisait planter Ollama avec
        # « prediction aborted, token repeat limit reached » (vu sur target3).
        self.repeat_penalty = repeat_penalty
        self.num_ctx = num_ctx          # taille de la fenêtre de contexte (en tokens)
        self.num_predict = num_predict  # longueur MAX de la réponse (en tokens)
        # Sans cette limite, un petit modèle qui "boucle" en essayant de
        # produire du JSON parfait peut générer une réponse interminable et
        # faire planter le serveur Ollama (vu en pratique : 500 Internal
        # Server Error sur certains blocs de code).
        self.timeout = timeout          # un petit modèle sur CPU peut être lent
        self.max_retries = max_retries  # un crash serveur est parfois ponctuel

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

        On retente une fois en cas d'erreur serveur (5xx) : un crash Ollama
        est parfois ponctuel (mémoire, modèle qui "boucle" sur un bloc
        particulier) et un deuxième essai suffit souvent.
        """
        payload = {
            "model": self.model,
            "format": "json",
            "stream": False,
            "options": {
                "temperature": self.temperature,
                "seed": self.seed,
                "repeat_penalty": self.repeat_penalty,
                "num_ctx": self.num_ctx,
                "num_predict": self.num_predict,
            },
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        last_error = None
        for attempt in range(self.max_retries + 1):
            try:
                resp = requests.post(f"{self.host}/api/chat", json=payload,
                                     timeout=self.timeout)
                resp.raise_for_status()
                raw = resp.json().get("message", {}).get("content", "")
                return parse_json_lenient(raw)
            except requests.exceptions.HTTPError as e:
                # On récupère le corps de la réponse : Ollama y met souvent le
                # vrai diagnostic (ex: "model requires more system memory").
                detail = ""
                try:
                    detail = e.response.text[:300]
                except Exception:
                    pass
                last_error = OllamaError(
                    f"Erreur serveur Ollama ({e.response.status_code}) : "
                    f"{detail or e}"
                )
            except requests.RequestException as e:
                last_error = OllamaError(f"Échec de la requête à Ollama : {e}")

            if attempt < self.max_retries:
                time.sleep(1.0)

        raise last_error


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
