"""
Traducteur de lignes de log -> événements structurés pour le dashboard.

Les trois cerveaux (fuzzer, reasoner, validator) impriment déjà des lignes
très lisibles en ligne de commande (voir leurs fichiers respectifs). Plutôt
que de les réécrire pour qu'ils "parlent JSON", on garde leur affichage texte
tel quel (il a fait ses preuves) et on le RECONNAÎT ici avec de petites
expressions régulières, pour en faire des événements que la page web peut
afficher sous forme de jolies cartes plutôt que de texte brut.

Une ligne qui ne correspond à aucun motif connu devient un événement
"info" générique : rien n'est perdu, tout reste visible dans le panneau
"terminal" du dashboard, seul le panneau "trouvailles" devient plus pauvre.
"""

import re

_PATTERNS = {
    "fuzzer": [
        (re.compile(r"^=== Point : (?P<name>.+?) \[(?P<method>GET|POST) (?P<path>\S+) :: (?P<param>\S+)\] ===$"),
         "section"),
        (re.compile(r"^\s*baseline -> HTTP (?P<code>\d+), (?P<size>\d+) octets$"),
         "info"),
        (re.compile(r"^\s*\[\+\] SUSPECT \((?P<type>[\w-]+), conf (?P<conf>\d+)%\) "
                    r"param='(?P<param>[^']*)' payload=(?P<payload>.+)$"),
         "suspect"),
        (re.compile(r"^\[fuzzer\] terminé : (?P<requests>\d+) requêtes, "
                    r"(?P<findings>\d+) faille"),
         "done"),
    ],
    "reasoner": [
        (re.compile(r"^--- Analyse de (?P<file>.+?) \((?P<lines>\d+) lignes\) ---$"),
         "section"),
        (re.compile(r"^\s*\[(?P<flag>[✓?≈])\] L(?P<line>\d+) (?P<type>[\w-]+) "
                    r"\(conf (?P<conf>\d+)%\) : (?P<reasoning>.+)$"),
         "reasoner_finding"),
        (re.compile(r"^\s*\[!\] erreur modèle.*$"),
         "error"),
        (re.compile(r"^\[reasoner\] terminé : (?P<count>\d+) faille"),
         "done"),
    ],
    "validator": [
        (re.compile(r"^=== (Validation|Contrôle systématique) ?: ?(?P<target>.*?)"
                    r"(?: \[origine: (?P<origin>.+?)\])? ===$"),
         "section"),
        (re.compile(r"^\s*(?P<icon>🔴|⚪|❓) (?P<verdict>FAILLE CONFIRMÉE|FAUX POSITIF|"
                    r"NON TESTABLE) : (?P<reasoning>.+)$"),
         "verdict"),
        (re.compile(r"^\[validator\] terminé : (?P<count>\d+) vérification"),
         "done"),
    ],
}


def classify_line(stage, line):
    """Transforme une ligne de log brute en événement structuré.

    stage : 'fuzzer' | 'reasoner' | 'validator' | 'cible' | 'system'
    Retourne un dict {level, stage, text, ...champs extraits...}.
    """
    stripped = line.rstrip("\n")
    if stage in _PATTERNS:
        for pattern, level in _PATTERNS[stage]:
            m = pattern.match(stripped)
            if m:
                event = {"level": level, "stage": stage, "text": stripped}
                event.update(m.groupdict())
                return event

    # La cible (serveur Flask) : on ne garde que les lignes utiles, le reste
    # (logs d'accès HTTP ligne par ligne) est juste bruyant.
    if stage == "cible":
        if "Running on http" in stripped:
            return {"level": "info", "stage": stage, "text": stripped}
        if "Traceback" in stripped or "Error" in stripped:
            return {"level": "error", "stage": stage, "text": stripped}
        return {"level": "debug", "stage": stage, "text": stripped}

    return {"level": "info", "stage": stage, "text": stripped}
