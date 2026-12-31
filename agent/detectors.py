"""
Détecteurs d'anomalies.

Le fuzzer envoie un payload et reçoit une réponse HTTP. Ce module décide :
"est-ce que cette réponse trahit une faille ?".

Principe fondamental du fuzzing : on compare TOUJOURS à une réponse de
référence (baseline) obtenue avec une entrée neutre. Une faille se manifeste
souvent par une DIFFÉRENCE : un code HTTP différent, une erreur SQL qui
apparaît, notre payload réfléchi tel quel, un temps de réponse anormal...

Chaque détecteur renvoie soit None (rien vu), soit un dict "signal" décrivant
ce qui a été observé + un indice de confiance.
"""

import re

# Signatures d'erreurs renvoyées par les moteurs SQL. Si l'une apparaît dans
# la réponse ALORS qu'elle est absente de la baseline, c'est un très fort
# indice d'injection SQL.
SQL_ERROR_SIGNATURES = [
    r"sqlite3\.\w+Error",
    r"unrecognized token",
    r"near \".*\": syntax error",
    r"no such column",
    r"SQL logic error",
    r"you have an error in your sql syntax",   # MySQL
    r"unterminated quoted string",             # PostgreSQL
    r"ORA-\d{5}",                              # Oracle
]


def detect_sql_error(baseline, response_text):
    """Cherche un message d'erreur SQL apparu à cause du payload."""
    for sig in SQL_ERROR_SIGNATURES:
        if re.search(sig, response_text, re.IGNORECASE):
            if not re.search(sig, baseline.text, re.IGNORECASE):
                return {
                    "type": "sqli",
                    "confidence": 0.9,
                    "evidence": f"Signature d'erreur SQL '{sig}' présente dans la "
                                f"réponse mais absente de la baseline.",
                }
    return None


def detect_reflected_xss(baseline, response_text, payload):
    """Vérifie si un payload XSS est renvoyé SANS être échappé.

    Si on envoie <script>...</script> et qu'on le retrouve tel quel dans le
    HTML (pas transformé en &lt;script&gt;), alors le navigateur l'exécuterait.
    """
    if payload in response_text:
        # Le payload brut est présent -> non échappé -> exécutable.
        escaped = payload.replace("<", "&lt;").replace(">", "&gt;")
        if escaped not in response_text:
            return {
                "type": "xss",
                "confidence": 0.85,
                "evidence": "Le payload est réfléchi dans la page sans échappement "
                            "HTML ; un navigateur l'exécuterait.",
            }
    return None


def detect_status_change(baseline, status_code):
    """Un changement de code HTTP (ex: 200 -> 500) signale souvent un plantage."""
    if status_code != baseline.status_code:
        conf = 0.7 if status_code >= 500 else 0.4
        return {
            "type": "crash" if status_code >= 500 else "status-change",
            "confidence": conf,
            "evidence": f"Code HTTP {status_code} au lieu de {baseline.status_code} "
                        f"(baseline).",
        }
    return None


def detect_template_injection(baseline, response_text):
    """Si {{7*7}} ressort en '49', le serveur a évalué notre expression."""
    if "49" in response_text and "49" not in baseline.text:
        return {
            "type": "ssti",
            "confidence": 0.6,
            "evidence": "L'expression {{7*7}} semble avoir été évaluée (49 présent).",
        }
    return None


def detect_size_anomaly(baseline, response_text, factor=3.0):
    """Une réponse beaucoup plus grosse/petite que la normale est suspecte."""
    base_len = max(len(baseline.text), 1)
    ratio = len(response_text) / base_len
    if ratio >= factor or ratio <= (1 / factor):
        return {
            "type": "size-anomaly",
            "confidence": 0.3,
            "evidence": f"Taille de réponse anormale (x{ratio:.1f} vs baseline).",
        }
    return None


def run_all(baseline, response, payload):
    """Passe la réponse dans tous les détecteurs. Retourne la liste des signaux."""
    signals = []
    text = response.text

    for fn, args in [
        (detect_sql_error, (baseline, text)),
        (detect_reflected_xss, (baseline, text, payload)),
        (detect_status_change, (baseline, response.status_code)),
        (detect_template_injection, (baseline, text)),
        (detect_size_anomaly, (baseline, text)),
    ]:
        signal = fn(*args)
        if signal:
            signals.append(signal)

    return signals
