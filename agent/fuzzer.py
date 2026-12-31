"""
MOTEUR DE FUZZING — Partie A de l'agent chercheur.

Rôle : envoyer des milliers d'entrées bizarres aux points d'injection de la
cible et repérer quand elle se comporte anormalement.

Boucle de travail, pour chaque point d'injection :
    1. Envoyer une entrée NEUTRE  -> mémoriser la réponse "normale" (baseline).
    2. Pour chaque payload :
         a. l'envoyer au même endroit,
         b. passer la réponse dans les détecteurs,
         c. si un signal remonte -> journaliser une "faille suspectée"
            avec le raisonnement (ce qu'on a envoyé, ce qu'on a observé).

Usage :
    python agent/fuzzer.py --url http://127.0.0.1:5000

Le fuzzer ne fait que PARLER HTTP à la cible : il ne lit pas le code source
(ça, c'est la Partie B). Il ne détruit rien : il observe des réactions.
"""

import argparse
import json
import os
import time
from dataclasses import dataclass, field, asdict

import requests

import payloads as PL
import detectors
from targets import INJECTION_POINTS


# ---------------------------------------------------------------------------
# Structures de données
# ---------------------------------------------------------------------------
@dataclass
class Baseline:
    """Photo de la réponse 'normale' d'un point d'injection."""
    status_code: int
    text: str


@dataclass
class Finding:
    """Une faille suspectée, avec tout le raisonnement pour la rejuger ensuite."""
    point: str
    method: str
    path: str
    param: str
    family: str
    payload: str
    signals: list
    reasoning: str
    status_code: int
    timestamp: float = field(default_factory=time.time)


# ---------------------------------------------------------------------------
# Le fuzzer
# ---------------------------------------------------------------------------
class Fuzzer:
    def __init__(self, base_url, delay=0.0, verbose=True):
        self.base_url = base_url.rstrip("/")
        self.delay = delay              # pause entre requêtes (politesse/lisibilité)
        self.verbose = verbose
        self.session = requests.Session()
        self.findings = []
        self.requests_sent = 0

    # --- envoi d'une requête -------------------------------------------------
    def _send(self, point, value):
        """Envoie 'value' dans le paramètre ciblé du point d'injection."""
        url = self.base_url + point["path"]
        params = dict(point["fixed"])
        params[point["param"]] = value

        if point["method"] == "GET":
            resp = self.session.get(url, params=params, timeout=10)
        else:
            resp = self.session.post(url, data=params, timeout=10)

        self.requests_sent += 1
        if self.delay:
            time.sleep(self.delay)
        return resp

    # --- baseline ------------------------------------------------------------
    def _baseline_for(self, point):
        resp = self._send(point, PL.BENIGN)
        return Baseline(status_code=resp.status_code, text=resp.text)

    # --- fuzzing d'un point --------------------------------------------------
    def fuzz_point(self, point):
        self._log(f"\n=== Point : {point['name']} "
                  f"[{point['method']} {point['path']} :: {point['param']}] ===")

        baseline = self._baseline_for(point)
        self._log(f"  baseline -> HTTP {baseline.status_code}, "
                  f"{len(baseline.text)} octets")

        for family, payload in PL.all_payloads():
            try:
                resp = self._send(point, payload)
            except requests.RequestException as e:
                # Pas de réponse du tout = parfois un signal (déni de service),
                # ici on le note simplement.
                self._log(f"  [!] {family:5} payload a cassé la connexion : {e}")
                continue

            signals = detectors.run_all(baseline, resp, payload)
            if signals:
                self._record(point, family, payload, signals, resp)

    # --- enregistrement d'une trouvaille ------------------------------------
    def _record(self, point, family, payload, signals, resp):
        reasoning = self._build_reasoning(family, payload, signals)
        finding = Finding(
            point=point["name"],
            method=point["method"],
            path=point["path"],
            param=point["param"],
            family=family,
            payload=payload,
            signals=signals,
            reasoning=reasoning,
            status_code=resp.status_code,
        )
        self.findings.append(finding)

        best = max(signals, key=lambda s: s["confidence"])
        self._log(f"  [+] SUSPECT ({best['type']}, conf {best['confidence']:.0%}) "
                  f"param={point['param']!r} payload={payload!r}")

    @staticmethod
    def _build_reasoning(family, payload, signals):
        """Construit une phrase 'je pense que...' lisible par un humain."""
        obs = " ; ".join(s["evidence"] for s in signals)
        best = max(signals, key=lambda s: s["confidence"])
        return (
            f"J'ai envoyé le payload {payload!r} (famille {family}). "
            f"Observations : {obs} "
            f"J'en déduis une faille probable de type « {best['type']} »."
        )

    # --- pilotage global -----------------------------------------------------
    def run(self):
        self._log(f"[fuzzer] cible = {self.base_url}")
        start = time.time()
        for point in INJECTION_POINTS:
            self.fuzz_point(point)
        elapsed = time.time() - start

        self._log(f"\n[fuzzer] terminé : {self.requests_sent} requêtes, "
                  f"{len(self.findings)} faille(s) suspectée(s) en {elapsed:.1f}s")
        return self.findings

    # --- sortie --------------------------------------------------------------
    def save(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = [asdict(f) for f in self.findings]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        self._log(f"[fuzzer] résultats écrits dans {path}")

    def _log(self, msg):
        if self.verbose:
            print(msg)


# ---------------------------------------------------------------------------
# Point d'entrée ligne de commande
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Fuzzer du labo zero-day (partie A)")
    parser.add_argument("--url", default="http://127.0.0.1:5000",
                        help="URL de la cible LOCALE")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="pause (s) entre requêtes")
    parser.add_argument("--out", default="data/findings_fuzzer.json",
                        help="fichier de sortie JSON")
    args = parser.parse_args()

    # Garde-fou : on refuse de fuzzer autre chose que du local.
    if not any(h in args.url for h in ("127.0.0.1", "localhost", "0.0.0.0")):
        raise SystemExit(
            "Refus : ce fuzzer est réservé à une cible LOCALE "
            "(127.0.0.1 / localhost). C'est volontaire."
        )

    fuzzer = Fuzzer(args.url, delay=args.delay)
    fuzzer.run()
    fuzzer.save(args.out)


if __name__ == "__main__":
    main()
