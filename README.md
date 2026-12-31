<img src="assets/logo.svg" alt="zeroday-lab" width="96">

# zeroday-lab

Laboratoire local de recherche en sécurité offensive **défensive**.
Objectif : une IA autonome qui lit du code, comprend sa logique, découvre des
failles et les prouve — **uniquement sur du code à moi, en local, hors ligne**.

> ⚠️ **Règle d'or.** Tout ici est 100 % local (`127.0.0.1`). On ne teste que
> notre propre cible volontairement vulnérable. Jamais un site réel, jamais le
> réseau de quelqu'un d'autre. But : trouver les failles pour les corriger.

## Architecture

```
zeroday-lab/
├── target/              # 🎯 LA CIBLE : appli web vulnérable (à hacker)
│   ├── app.py           #    serveur Flask (MiniSocial)
│   ├── db.py            #    couche SQLite
│   ├── schema.sql       #    données de départ
│   └── templates/       #    pages HTML
│
├── agent/               # 🤖 L'AGENT CHERCHEUR
│   ├── payloads.py      #    [A] bibliothèque d'entrées bizarres
│   ├── detectors.py     #    [A] détecteurs d'anomalies
│   ├── targets.py       #    [A] carte des points d'injection
│   ├── fuzzer.py        #    [A] moteur de fuzzing
│   ├── llm_client.py    #    [B] client du LLM local (Ollama)
│   ├── reasoner.py      #    [B] raisonnement LLM local
│   └── validator.py     #    [C] validateur de preuve  ← on est ici
│
├── dashboard/           # 📊 tableau de bord temps réel  ← on est ici
│   ├── server.py        #    serveur Flask + orchestration + SSE
│   ├── log_parser.py    #    traduit les logs en événements structurés
│   └── templates/       #    page du dashboard (vanilla JS, EventSource)
│
├── data/                # résultats (JSON) + base de la cible
└── scripts/run_lab.sh   # lance cible + fuzzer d'un coup
```

Les 3 "cerveaux" de l'agent (plan global) :
- **A — Fuzzing intelligent** : parle HTTP à la cible, repère les réactions anormales.
- **B — Raisonnement LLM local** : lit le code source et suspecte des failles.
- **C — Validateur** : forge une preuve et confirme FAILLE ou FAUX POSITIF.

## Installation

```bash
cd zeroday-lab
python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

## Lancer

Tout d'un coup :

```bash
bash scripts/run_lab.sh
```

Ou manuellement, dans deux terminaux :

```bash
# Terminal 1 : la cible
python target/app.py            # -> http://127.0.0.1:8000

# Terminal 2 : le fuzzer
python agent/fuzzer.py --url http://127.0.0.1:8000
```

Les failles suspectées sont écrites dans `data/findings_fuzzer.json`.

## Partie B — raisonnement LLM local (lecture de code)

Le cerveau B lit le code source et suspecte des failles que le fuzzer ne peut
pas voir (ex: logique d'authentification cassée). Il utilise un modèle **local
et gratuit** via [Ollama](https://ollama.com) — aucune API payante.

Préparer Ollama (une seule fois) :

```bash
# 1. installer Ollama depuis https://ollama.com
# 2. télécharger un modèle de code (~4 Go, tourne sur CPU)
ollama pull codellama            # ou : qwen2.5-coder, mistral
# 3. démarrer le serveur local
ollama serve
```

Lancer l'audit de code :

```bash
python agent/reasoner.py --model codellama
```

Tester le pipeline SANS Ollama (lecture, découpage, parsing, vérification) :

```bash
python agent/reasoner.py --self-test
```

Résultats dans `data/findings_reasoner.json`. Chaque trouvaille est **vérifiée**
(le numéro de ligne cité existe-t-il vraiment ?) pour limiter les hallucinations
du modèle.

> 💡 Sur CPU, un petit modèle est plus lent (quelques secondes à minutes par
> fichier). `qwen2.5-coder:7b` donne souvent de meilleurs résultats que
> `codellama` sur l'analyse de sécurité, pour une taille comparable.

## Partie C — le validateur (preuve de concept)

Un soupçon de A ou B n'est pas une preuve. Le cerveau C prend les soupçons du
fuzzer (qui donne un emplacement runtime précis : méthode/URL/paramètre) et,
pour chaque type de faille qu'il sait tester, forge **lui-même** un payload de
démonstration non destructif, l'envoie à la cible, et tranche :
**FAILLE CONFIRMÉE**, **FAUX POSITIF** ou **NON TESTABLE** — toujours avec la
preuve brute (requêtes/réponses) à l'appui.

Méthodes de preuve :
- **SQLi** : preuve *booléenne*, sans connaître le schéma de la base — un
  payload toujours-vrai (`' OR '1'='1' -- `) et un payload toujours-faux
  (`' AND '1'='2' -- `) doivent produire des réponses nettement différentes.
- **XSS** : le payload (avec un marqueur unique) doit ressortir **tel quel**,
  non échappé, dans le HTML renvoyé.
- **Authentification cassée** : contrôle **systématique**, indépendant des
  soupçons de A et B (comme le ferait un chercheur humain) — on force le
  cookie de session à un petit identifiant SANS s'être jamais connecté, pour
  voir si l'appli lui fait confiance sans le vérifier.

Lancer le labo complet (cible + fuzzer), puis le validateur :

```bash
bash scripts/run_lab.sh
python target/app.py &            # relancer la cible (le script l'a arrêtée)
python agent/validator.py --url http://127.0.0.1:8000
```

Tester les sondes seules, sur une mini-cible jetable (sans dépendre du labo) :

```bash
python agent/validator.py --self-test
```

Résultats dans `data/findings_validated.json`.

> ⚠️ Limite actuelle : seul le fuzzer (A) alimente le validateur en cibles de
> test, car lui seul connaît la route/le paramètre exact. Le raisonneur (B)
> ne sert aujourd'hui que de corroboration textuelle (même type de faille
> suspecté quelque part dans le code). Piste d'amélioration : apprendre au
> raisonneur à associer une ligne de code à la route Flask qui l'exécute.

## Dashboard temps réel

Le dashboard **pilote et affiche** les trois cerveaux depuis une page web,
en direct — pas besoin d'ouvrir trois terminaux. Il tourne sur un port séparé
(7000) de la cible (8000) : c'est un programme externe qui observe et
démarre la cible, exactement comme le ferait un humain.

```bash
python dashboard/server.py
# -> http://127.0.0.1:7000
```

Ouvrir cette adresse dans un navigateur, cocher éventuellement "inclure le
cerveau B (LLM)" (nécessite Ollama lancé), puis cliquer sur **Démarrer le
scan**. Le dashboard :

1. démarre la cible toute seule (ou réutilise celle déjà lancée sur :8000) ;
2. lance le fuzzer, puis — si coché — le raisonneur, puis le validateur,
   chacun en sous-processus ;
3. diffuse **chaque ligne** de leur sortie en direct au navigateur via
   Server-Sent Events (`EventSource`, aucune dépendance supplémentaire) ;
4. range les lignes reconnues (soupçons, verdicts) en cartes dans le panneau
   "trouvailles", et garde tout, brut, dans le panneau "terminal" à droite.

Le bouton **Arrêter** tue le scan en cours (sous-processus + cible, si c'est
le dashboard qui l'avait démarrée) à tout moment.

> Techniquement : `dashboard/server.py` ne modifie ni ne réécrit les trois
> cerveaux — il les lance tels quels en ligne de commande et lit leur sortie
> standard ligne par ligne. `log_parser.py` reconnaît par expressions
> régulières les formats de lignes déjà produits par `fuzzer.py`,
> `reasoner.py` et `validator.py` pour les transformer en événements
> structurés ; une ligne non reconnue reste visible telle quelle dans le
> terminal, rien n'est perdu.

## Statut

- [x] Phase 1 : architecture + cible + fuzzer (partie A)
- [x] Partie B : raisonnement LLM local (Ollama / CodeLlama, qwen2.5-coder)
- [x] Partie C : validateur de preuve
- [x] Dashboard temps réel
