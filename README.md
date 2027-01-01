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
├── target/              # 🎯 LA CIBLE #1 : appli web vulnérable (à hacker)
│   ├── app.py           #    serveur Flask (MiniSocial) — cookie, concaténation SQL, |safe
│   ├── db.py            #    couche SQLite
│   ├── schema.sql       #    données de départ
│   └── templates/       #    pages HTML
│
├── target2/             # 🎯 LA CIBLE #2 : mêmes familles de failles, écrites autrement
│   ├── app.py           #    serveur Flask (TicketDesk) — header, f-string SQL, Markup()
│   │                    #    sert à tester si l'agent généralise au-delà de target/
│   ├── db.py / schema.sql / templates/
│
├── agent/               # 🤖 L'AGENT CHERCHEUR
│   ├── payloads.py      #    [A] bibliothèque d'entrées bizarres
│   ├── detectors.py     #    [A] détecteurs d'anomalies
│   ├── targets.py       #    [A] carte des points d'injection (target/ uniquement)
│   ├── fuzzer.py        #    [A] moteur de fuzzing
│   ├── llm_client.py    #    [B] client du LLM local (Ollama)
│   ├── reasoner.py      #    [B] raisonnement LLM local
│   ├── route_linker.py  #    [B→C] relie une ligne de code à sa route Flask (AST)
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
python3 -m venv .venv            # Python >= 3.10 recommandé (voir ci-dessous)
source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

> **Version de Python.** Les cibles Python (`target/`, `target2/`) marchent
> dès **3.9** — l'adaptateur Flask utilise le module `ast` de la stdlib. Mais
> l'analyse d'un **autre langage** (ex: `target3/` en JS) a besoin de
> tree-sitter, qui exige **Python ≥ 3.10**. Sur 3.9, `pip install` ignore
> proprement tree-sitter : le raisonneur B fonctionne encore (il retombe sur
> un découpage par lignes), mais la détection de routes non-Python est
> désactivée et le moteur l'**annonce** au lieu d'échouer en silence. Pour le
> support multi-langage complet, crée le venv avec un Python ≥ 3.10
> (`python3.11 -m venv .venv`, par exemple).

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
- **Injection de commande** : preuve **sûre et non destructive** par
  arithmétique de shell. On injecte `$((a*b))` avec deux nombres aléatoires ;
  si le *résultat calculé* (ex: `zd334488`) apparaît dans la réponse alors que
  la requête ne contenait que l'expression, c'est que le shell a réellement
  exécuté notre entrée — seule une vraie exécution peut produire ce nombre.
  Aucune lecture de fichier ni action destructrice. Un `#` final neutralise ce
  que l'appli concatène après (même principe que le `-- ` du SQLi).
- **Authentification cassée** : contrôle **systématique et générique**,
  indépendant des soupçons de A et B (comme le ferait un chercheur humain) —
  `route_linker` repère statiquement TOUTE route qui lit une identité depuis
  un cookie/header non vérifié (y compris via une fonction d'aide comme
  `current_user()`), puis on force une valeur candidate SANS jamais s'être
  connecté : si la réponse diffère d'une requête sans aucune identité,
  l'appli lui fait confiance sans la vérifier. Aucun mot du domaine à
  connaître à l'avance (pas de "/account" ni de "Administrateur" câblés).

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

**Le raisonneur (B) alimente aussi le validateur**, en plus du fuzzer :
`route_linker.py` résout statiquement (par AST) une trouvaille de B
(fichier + numéro de ligne) en route Flask réelle + paramètre à attaquer —
y compris pour un `.html` (quelle route rend ce template ?). Fonctionne
même SANS fuzzer :

```bash
python target/app.py &
python agent/reasoner.py --model qwen2.5-coder
python agent/validator.py --url http://127.0.0.1:8000
```

### Tester la généralisation sur une 2e cible (`target2/`)

`target/` (MiniSocial) et `target2/` (TicketDesk) ont les **mêmes familles
de failles**, mais écrites différemment — pour vérifier que B ne fait pas
que reconnaître les motifs qu'on lui a appris, et que la résolution
ligne→route de `route_linker` marche sur un code jamais vu :

| | `target/` (MiniSocial) | `target2/` (TicketDesk) |
|---|---|---|
| Identité | cookie `uid` | header `X-Agent-Id` |
| SQLi | concaténation (`+`) | f-string |
| XSS | filtre Jinja `\| safe` | `Markup()` côté Python |

```bash
python target2/app.py &           # -> http://127.0.0.1:8001
python agent/reasoner.py --model qwen2.5-coder --source target2
python agent/validator.py --url http://127.0.0.1:8001 --source target2
```

**Résultat (qwen2.5-coder, sur machine réelle)** — les 3 familles de failles
sont retrouvées sur ce code jamais vu, malgré une syntaxe différente :

| Faille | Détectée par | Note |
|---|---|---|
| SQLi (f-string) | B puis confirmée par C | — |
| XSS (`Markup()` en Python) | B puis confirmée par C | a demandé 2 correctifs (voir ci-dessous) |
| Broken-auth (header) | **C seul**, indépendamment de B | B a bien repéré la ligne mais lui a parfois donné le mauvais type (`sqli` au lieu de `broken-auth`) |

Deux limites réelles ont été trouvées et corrigées *en cours de route*, sur
ce code jamais vu, pas en se fiant aux seuls auto-tests :
- une route paramétrée (`/tickets/<int:ticket_id>`) était envoyée littéralement
  à l'URL → `concrete_path()` dans `route_linker.py`.
- `Markup()` niché dans une compréhension Python, à 33 lignes d'un autre
  soupçon (SQLi), finissait dilué dans le même bloc de lignes et était
  systématiquement raté → `iter_py_chunks()` dans `reasoner.py` découpe
  maintenant un fichier `.py` **par fonction** (AST), jamais par fenêtre de
  lignes fixe.

Limite restante, non corrigée pour l'instant (sans impact sur le résultat
final grâce au contrôle systématique de C, qui ne dépend pas de B) : B peut
donner le mauvais `type` à une ligne pourtant correctement repérée, quand le
découpage par fonction l'isole d'un vrai appel de route.

### Vers n'importe quel langage : 3e cible Express/Node (`target3/`)

`target/` et `target2/` sont en Python/Flask. `target3/` (NotesBox) est en
**JavaScript/Express** — autre langage ET autre framework — avec les mêmes
familles de failles, pour vérifier que le moteur n'est pas figé sur
Python/Flask :

| | `target/`·`target2/` (Python/Flask) | `target3/` (Node/Express) |
|---|---|---|
| Découpage de B | tree-sitter (par fonction) | tree-sitter (par fonction) |
| Détection de routes | adaptateur Flask (`@app.route`) | adaptateur Express (`app.get(...)`) |
| SQLi | concaténation / f-string | concaténation JS |
| XSS | `\| safe` / `Markup()` | interpolation `` `...${x}...` `` |
| Identité crue | cookie / header | cookie `uid` (via `currentUser(req)`) |

Deux briques ont été rendues **agnostiques au langage/framework** pour ça :
- `agent/langsupport.py` : le découpage par fonction de B passe du module
  `ast` (Python seul) à **tree-sitter** (~165 langages, même API).
- `agent/route_linker.py` : architecture d'**adaptateurs**, un par framework
  (Flask, Express). Les sondes de preuve de C (SQLi, XSS, auth) n'ont PAS
  changé — elles parlent HTTP, donc elles étaient déjà agnostiques.

> **Python ≥ 3.10 requis pour les cibles non-Python** (tree-sitter). Voir la
> section Installation. Sur Python 3.9, seules `target/` et `target2/`
> fonctionnent.

```bash
cd target3 && npm install && cd ..
node --experimental-sqlite target3/app.js &   # -> http://127.0.0.1:8002
python agent/reasoner.py --model qwen2.5-coder --source target3
python agent/validator.py --url http://127.0.0.1:8002 --source target3
```

**Résultat (run RÉEL de bout en bout : B via Ollama/qwen2.5-coder + C contre
le serveur Express live, sur machine utilisateur)** — le moteur tourne
entièrement sur du JavaScript/Express, les deux cerveaux, avec `validator.py`
inchangé. C a confirmé **4 failles** :

| Faille | Détectée par | Note |
|---|---|---|
| SQLi (`/search`, concat JS) | B→route puis C | — |
| Command-injection (`/tools/wordcount`) | B→route puis C | preuve arithmétique de shell |
| Broken-auth (`/` et `/notes`, cookie `uid`) | **C seul** (contrôle systématique) | identité lue indirectement via `currentUser(req)` |

Ce run illustre aussi **le rôle exact de C** : B a flaggé une ligne
`WHERE id = ?` (requête **paramétrée, donc sûre**) comme SQLi **à 100 % de
confiance** — un faux positif présenté avec aplomb. **C l'a rejeté**
(`FAUX POSITIF`), car il exige une preuve runtime et non la parole de B.
À l'inverse, ce run-là B a *raté* le XSS qu'il avait trouvé à un run
précédent : c'est la **variance d'un petit modèle local**, run à run.

**Conclusion honnête** : l'architecture **généralise** (B détecte + C prouve
sur un langage/framework jamais câblés), mais **la fiabilité de B est le
maillon faible** — attendu pour un petit LLM local. C'est précisément
l'argument pour, à terme, pouvoir brancher un modèle plus fort (voir la
roadmap : BYO agent / API) tout en gardant le filet de sécurité de C.

### Fiabiliser B sans changer de modèle

On ne peut ni ré-entraîner ni remplacer le petit modèle local (zéro budget).
Mais ses trois défauts observés ci-dessus sont attaquables par des garde-fous
DÉTERMINISTES, autour du modèle :

| Défaut de B | Correctif | Où |
|---|---|---|
| Résultats variables d'un run à l'autre | `temperature 0.0` + **seed fixe** → runs reproductibles | `llm_client.py` |
| Plantages Ollama « token repeat limit » | `repeat_penalty` → fin des boucles de tokens | `llm_client.py` |
| Faux positif SQLi à 100 % sur requête paramétrée | garde-fou : placeholder sans concaténation → confiance ≤ 15 % | `verify_findings` |
| Mauvais numéro de ligne → faille intestable | **relocalisation par l'extrait de code** (si unique) | `verify_findings` |
| B confond « vient de l'utilisateur » et « concaténé » | section « motifs SÛRS » dans le prompt | `build_user_prompt` |

Résultat, même cible `target3`, après ces correctifs (run **déterministe**,
identique à chaque exécution) : la requête paramétrée tombe à 15 % et C la
rejette, le XSS est retrouvé et confirmé, la command-injection — que B situait
20 lignes trop bas — est **relocalisée** puis confirmée. **5 failles
confirmées** au lieu de 4, sans aucun run « au hasard ».

Ces garde-fous ne rendent pas B infaillible (il se trompe encore de ligne et
surévalue sa confiance) : ils transforment ses erreurs prévisibles en bruit
rattrapable, et C reste le juge final par la preuve.

### Vrai test externe : OWASP Juice Shop (appli non écrite par nous)

`target*` sont nos propres mises en scène. **OWASP Juice Shop** est une appli
délibérément vulnérable, connue, écrite par d'autres (Node/Express/TypeScript,
~115 fichiers serveur) — le vrai test de généralisation. La reconnaissance a
immédiatement révélé le motif des vraies applis, absent de nos jouets : **la
route et le code vulnérable vivent dans des fichiers différents**, reliés par
un import :

```
server.ts :          import { login } from './routes/login'
                     app.post('/rest/user/login', login())
routes/login.ts:34 : models.sequelize.query(`... email = '${req.body.email}' ...`)  // SQLi
```

Trois adaptations en ont découlé (toutes vérifiées sur le vrai code Juice Shop) :

| Trou révélé par Juice Shop | Correctif |
|---|---|
| Handler importé d'un autre fichier → mapping « même fichier » aveugle | résolution **cross-fichier** des imports (`route_linker`) : 255 routes serveur, 117 handlers cross-fichier résolus |
| Chemins en tableau `['/a','/b']`, template dynamiques, bruit frontend (`this.http.get`) | extraction de chemins robuste + filtre « objet = app/router » |
| API REST en corps **JSON**, pas en form | `validator` envoie du JSON aux routes Express (sinon faux négatif) |
| Tout `req.headers.X` pris pour une identité → faux positifs (`Range`, `Host`) | liste d'exclusion des en-têtes HTTP standard |

**Résultat (validateur C contre une instance Juice Shop live) :** la faille
`routes/login.ts:34` se résout en `POST /rest/user/login` (params `email`,
`password` lus dans le fichier handler), et C **confirme** le contournement
d'authentification par SQLi — payload toujours-vrai : 784 octets (un vrai
compte + JWT), payload toujours-faux : 26 octets (401) — tout en rejetant
`password` (haché avant concaténation : FAUX POSITIF correct). Un seul verdict
🔴, le bon. *(Le côté B — audit LLM des 63 fichiers `routes/` — se lance avec
Ollama ; voir plus bas.)*

#### Ce que le run complet (63 fichiers, B réel) a appris

Lancé sur les 63 fichiers `routes/`, **B généralise bien** : il remonte les
vraies failles cultes (SQLi `login` et `search`, traversées de répertoire
`keyServer`/`logfileServer`/`quarantineServer`, injection NoSQL `$where`,
SSTI `eval`, command-injection b2b), avec du bruit (NoSQL étiqueté `sqli`,
quelques flags ORM). Le run a surtout exposé les limites de **C**, corrigées
depuis :

| Trou révélé par le run complet | Correctif |
|---|---|
| Handler enveloppé `asyncHandler(searchProducts())` → route non mappée (la SQLi `search` n'était jamais testée) | `_handler_ref` récurse à travers l'appel wrapper |
| Paramètres de **chemin** (`/rest/track-order/:id`, `/ftp/:file`) non attaquables | `candidate_params` produit des candidats `param_in="path"` ; `_send` injecte dans le segment (slashs encodés) |
| File servers montés en `app.use('/…/:file', …)` non extraits | `use` ajouté à l'extraction Express (middleware sans chemin ignoré) |

**Sonde path-traversal (nouvelle, sûre).** Preuve différentielle non
destructive : ne lit QUE `/etc/passwd` (world-readable, aucun mot de passe —
jamais `/etc/shadow`), n'écrit/supprime/exfiltre rien, extrait limité à la
ligne signature. Prouvée **CONFIRMÉE** sur un endpoint vulnérable contrôlé
(self-test). Sur Juice Shop, elle teste désormais keyServer/logfile (avant
inatteignables) et conclut **correctement FAUX POSITIF** : ces endpoints
bloquent les `/` (`..%2f` → 403, `../` littéral → catch-all SPA), donc la
traversée naïve ne passe pas. B les flaggait à 100 % ; **C prouve que le
runtime est mitigé** — exactement le rôle « B propose, C dispose ».

**Limite honnête restante de la sonde SQLi :** sur `search`
(`WHERE ((name LIKE '%<q>%' …))`), le payload `-- ` casse les parenthèses →
`SQLITE_ERROR` identique vrai/faux → FAUX POSITIF (faux négatif honnête). La
technique booléenne simple ne couvre pas encore les points d'injection entre
parenthèses / dans un `LIKE`. Prochain chantier.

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
