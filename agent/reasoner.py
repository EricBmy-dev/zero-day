"""
CERVEAU B — raisonnement sur le CODE SOURCE par un LLM local.

Différence fondamentale avec le fuzzer (cerveau A) :
  - Le fuzzer parle à l'appli qui TOURNE et observe ses réactions (symptômes).
  - Le raisonneur LIT le code À L'ARRÊT et comprend sa logique (causes).

Le raisonneur trouve donc des choses invisibles au fuzzer : une vérification
d'authentification manquante, un secret en dur, une logique contournable...
car il n'y a aucun "crash" à observer, juste une intention de code erronée.

Pipeline, fichier par fichier :
  1. lire le fichier et numéroter ses lignes
  2. le découper en morceaux qui tiennent dans la fenêtre du modèle
  3. demander au LLM : "quelles failles, à quelle ligne, et pourquoi ?"
  4. VÉRIFIER chaque réponse (la ligne existe-t-elle ? le code cité colle-t-il ?)
  5. journaliser les failles suspectées dans data/findings_reasoner.json

Usage :
    python agent/reasoner.py --model codellama
    python agent/reasoner.py --self-test      # teste le pipeline SANS Ollama
"""

import argparse
import difflib
import json
import os
import re
from dataclasses import dataclass, asdict, field
import time

from llm_client import OllamaClient, OllamaError, parse_json_lenient
import langsupport


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SOURCE = os.path.join(BASE_DIR, "..", "target")   # on audite la cible
DEFAULT_OUT = os.path.join(BASE_DIR, "..", "data", "findings_reasoner.json")

# Extensions de fichiers qu'on sait auditer. Dérivées de langsupport (TOUTES
# les langues que le découpage sait gérer : .py .js .ts .tsx .php .go .java
# .rb .rs .c .cpp .cs…) + .html pour les templates. Historiquement figées à
# (.py,.html,.js), ce qui faisait IGNORER en entier une appli TypeScript
# (0 fichier audité sur Juice Shop, dont les routes sont en .ts).
SOURCE_EXTENSIONS = tuple(sorted(set(langsupport.EXT_TO_LANG) | {".html"}))

# Taxonomie donnée au modèle : des définitions COURTES l'aident à bien classer.
#
# IMPORTANT (retour d'expérience) : un petit LLM local repère bien les failles
# qui ont une syntaxe "visiblement louche" (concaténation de chaînes, +,
# guillemets qui se mélangent). Il rate presque systématiquement les failles
# de LOGIQUE qui n'ont AUCUNE syntaxe suspecte — ex: faire confiance à un
# cookie non signé, ou désactiver l'échappement HTML via un mot-clé du
# framework (`| safe`). On a donc explicitement décrit CES motifs-là, en
# plus de la définition générale, pour que le modèle les cherche activement
# au lieu de s'arrêter aux indices syntaxiques évidents.
VULN_TAXONOMY = """\
- sqli            : une entrée utilisateur est concaténée dans une requête SQL
- xss             : une entrée utilisateur est insérée dans du HTML sans
                    échappement. ATTENTION, pas seulement la concaténation :
                    en Jinja2 l'échappement automatique peut être désactivé
                    explicitement sans AUCUNE syntaxe suspecte dans la
                    variable elle-même — le filtre `| safe`, `Markup(...)`,
                    `{% autoescape false %}`, ou une chaîne HTML assemblée
                    par + / f-string puis passée à `render_template_string`
                    sont CHACUN, à eux seuls, un signe de XSS à signaler.
- broken-auth     : contrôle d'identité/session absent, faible ou
                    contournable. ATTENTION, motif fréquent et SANS syntaxe
                    suspecte : une valeur lue directement depuis un cookie ou
                    un header (ex: `request.cookies.get("...")`,
                    `request.headers.get("...")`) et utilisée TELLE QUELLE
                    comme identité (ex: dans une requête "WHERE id = ?")
                    SANS vérifier de signature ni de session côté serveur —
                    même si le code est propre, sans guillemets ni
                    concaténation, c'est une faille d'authentification.
                    Autres signes : mot de passe comparé sans hachage sûr,
                    accès à des données d'autrui sans contrôle de propriété.
- path-traversal  : un chemin de fichier est construit avec une entrée utilisateur
- ssti            : une entrée utilisateur finit dans un template évalué
- command-injection : une entrée utilisateur finit dans une commande système
- hardcoded-secret: mot de passe, clé ou jeton écrit en dur dans le code"""


SYSTEM_PROMPT = (
    "Tu es un auditeur de sécurité applicative senior. Tu analyses du CODE "
    "SOURCE et tu identifies les vulnérabilités réelles. Tu es rigoureux : tu "
    "ne signales que ce que le code montre vraiment, et tu cites la ligne "
    "exacte. Tu réponds UNIQUEMENT avec du JSON valide, sans aucun texte autour."
)


@dataclass
class CodeFinding:
    file: str
    line: int
    type: str
    snippet: str          # le code que le modèle dit avoir vu
    source_line: str      # la vraie ligne du fichier (vérification)
    reasoning: str
    confidence: float
    verified: bool         # True si la ligne existe réellement dans le fichier
    snippet_match: bool    # True si le snippet cité ressemble vraiment à cette ligne
    model: str
    timestamp: float = field(default_factory=time.time)


# ---------------------------------------------------------------------------
# Étape 1 & 2 : lecture et découpage
# ---------------------------------------------------------------------------
# Dossiers de dépendances tierces / artefacts de build : on n'audite PAS leur
# code (ce n'est pas celui de l'appli ; c'est lent et plein de faux positifs).
# On élague la descente de os.walk dessus.
SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "__pycache__",
    "dist", "build", "vendor", ".next", ".nuxt", "bower_components",
    "site-packages", "target",    # 'target' = dossier de build Rust/Java (pas nos cibles target/ target2/)
}


def discover_files(source_dir):
    """Liste récursivement les fichiers auditables sous source_dir, en
    sautant les dossiers de dépendances et de build (node_modules, .git…).

    Le dossier racine passé en --source n'est jamais élagué : os.walk ne liste
    dans `dirs` que les SOUS-dossiers, donc passer --source target/ (ou un
    dossier de build Rust nommé 'target') fonctionne sans cas particulier."""
    files = []
    for root, dirs, names in os.walk(source_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]   # os.walk ne descend pas dedans
        for name in names:
            if name.endswith(SOURCE_EXTENSIONS):
                files.append(os.path.join(root, name))
    return sorted(files)


def iter_chunks(lines, max_lines=120, overlap=15):
    """Découpe une liste de lignes en morceaux BRUTS qui se chevauchent.

    Le chevauchement évite de "couper" une faille en deux entre deux morceaux.
    Retourne (numéro de 1ère ligne, lignes brutes) — pas encore numéroté en
    texte — pour qu'on puisse re-découper un bloc plus finement si besoin
    (ex: si le modèle plante dessus).
    """
    i = 0
    n = len(lines)
    while i < n:
        block = lines[i:i + max_lines]
        start_line = i + 1                     # numérotation humaine (1-based)
        yield start_line, block
        if i + max_lines >= n:
            break
        i += max_lines - overlap


def iter_function_chunks(lines, source_text, lang, max_lines):
    """Découpe le code PAR FONCTION plutôt que par fenêtre de lignes fixe
    (iter_chunks) : deux failles dans deux fonctions distinctes ne finissent
    donc JAMAIS diluées dans le même bloc, même proches en numéro de ligne.

    Observé en pratique : un SQLi (dans une fonction) et un XSS (dans la
    suivante), à seulement 33 lignes d'écart, tombaient dans le MÊME bloc
    de 50 lignes avec le découpage par fenêtre — et le XSS était
    systématiquement raté, noyé par le SQLi. Réduire max_lines ne règle
    rien de façon fiable : ça ne fait que déplacer le seuil de distance en
    dessous duquel deux failles restent diluées ensemble. Grouper par
    fonction entière, elle, sépare TOUJOURS deux fonctions différentes,
    quelle que soit leur proximité en lignes.

    Les frontières de fonctions viennent de langsupport (tree-sitter), donc
    ça marche pour tout langage qu'il connaît, pas seulement Python. Si le
    langage est inconnu ou tree-sitter absent, on retombe sur le découpage
    par fenêtre de lignes — jamais de plantage.

    Les fonctions proches sont regroupées jusqu'à ~max_lines (pour garder
    du contexte et limiter le nombre d'appels au modèle) ; une fonction à
    elle seule plus longue que max_lines part quand même entière, jamais
    coupée en plein milieu."""
    ranges = langsupport.function_ranges(source_text, lang) if lang else None
    if not ranges:
        yield from iter_chunks(lines, max_lines=max_lines)
        return

    n = len(lines)
    chunk_start = 1
    last_func_end = 0
    for fstart, fend in ranges:
        if last_func_end and (fend - chunk_start + 1) > max_lines:
            yield chunk_start, lines[chunk_start - 1:last_func_end]
            chunk_start = last_func_end + 1
        last_func_end = max(last_func_end, fend)
    yield chunk_start, lines[chunk_start - 1:n]


def numbered_text(block, start_line):
    """Transforme des lignes brutes en texte numéroté 'N| code', comme vu
    par le modèle. Les VRAIS numéros de ligne sont indispensables pour que
    le modèle cite une ligne vérifiable."""
    return "\n".join(f"{start_line + k:4d}| {line}" for k, line in enumerate(block))


def chunk_numbered(lines, max_lines=120, overlap=15):
    """Comme iter_chunks, mais retourne directement le texte déjà numéroté."""
    return [(start, numbered_text(block, start))
            for start, block in iter_chunks(lines, max_lines, overlap)]


# ---------------------------------------------------------------------------
# Étape 3 : construction du prompt
# ---------------------------------------------------------------------------
def build_user_prompt(rel_path, numbered_code):
    return f"""\
Analyse le fichier `{rel_path}` ci-dessous. Les numéros de ligne sont ajoutés
en début de ligne (format « numéro| code »).

Types de failles à rechercher :
{VULN_TAXONOMY}

Avant de conclure qu'un bloc est sûr, vérifie explicitement, ligne par ligne,
CES DEUX POINTS qui n'ont aucune syntaxe suspecte (pas de guillemets, pas de
concaténation) et sont donc faciles à rater en lisant vite :
  1. Y a-t-il un `| safe`, un `Markup(...)`, un `autoescape false`, ou une
     chaîne HTML construite puis rendue avec `render_template_string` ?
     -> signale "xss", même si la variable affichée semble "propre".
     `Markup(...)` compte MÊME quand il est niché dans une compréhension de
     liste/dict ou une autre expression Python (pas seulement un appel isolé
     du genre `x = Markup(y)`) — c'est le même piège qu'un `| safe` caché
     dans un template, mais côté code Python au lieu du template.
  2. Y a-t-il une lecture de `request.cookies` ou `request.headers` dont la
     valeur sert ensuite à identifier un utilisateur (ex: requête par id),
     SANS vérification de signature ni de session serveur ?
     -> signale "broken-auth", même si le code est bien écrit.

Motifs SÛRS — ne les signale PAS (sinon tu produis de faux positifs) :
  - Requête SQL PARAMÉTRÉE : la requête contient un placeholder (`?`, `$1`,
    `:nom`, `%s` passé en argument séparé) et la valeur utilisateur est passée
    À PART, SANS être concaténée dans la chaîne. C'est la bonne pratique, c'est
    SÛR. Exemple sûr : `db.prepare("SELECT * FROM t WHERE id = ?").get(userId)`
    ou `cur.execute("... WHERE id = %s", (user_id,))`. Une SQLi n'existe QUE si
    la valeur est COLLÉE dans la chaîne (concaténation `+`, f-string `f"...{{x}}"`,
    template literal `` `...${{x}}...` ``, `.format(...)`, `% ...`).
    Ne confonds pas « la variable vient de l'utilisateur » (vrai mais sans
    danger si paramétrée) avec « la variable est concaténée dans le SQL » (le
    vrai danger). En cas de doute sur une requête paramétrée : ne signale pas.

Deux exemples de ce genre de faille SANS syntaxe suspecte, avec la réponse
attendue (dans un autre fichier que celui ci-dessous, juste pour montrer le
principe) :

Exemple 1 — template :
  12| <p>{{{{ comment['body'] | safe }}}}</p>
Réponse attendue :
  {{"findings": [{{"line": 12, "type": "xss", "snippet": "<p>{{{{ comment['body'] | safe }}}}</p>", "reasoning": "le filtre | safe désactive l'échappement automatique de Jinja2 : si comment['body'] vient d'un utilisateur, son HTML/JS s'exécute tel quel chez les autres visiteurs", "confidence": 0.85}}]}}

Exemple 2 — route Flask :
  40| def get_current_account():
  41|     account_id = request.cookies.get("account_id")
  42|     return db.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
Réponse attendue :
  {{"findings": [{{"line": 42, "type": "broken-auth", "snippet": "return db.execute(\\"SELECT * FROM accounts WHERE id = ?\\", (account_id,)).fetchone()", "reasoning": "account_id vient directement d'un cookie non signé : n'importe qui peut changer ce cookie pour se faire passer pour un autre compte, sans mot de passe ni session serveur", "confidence": 0.85}}]}}

Exemple 3 — `Markup()` niché dans du code Python, PAS dans un template :
  58|     items = [{{"user": c["user"], "text": Markup(c["text"])}} for c in rows]
Réponse attendue :
  {{"findings": [{{"line": 58, "type": "xss", "snippet": "items = [{{\\"user\\": c[\\"user\\"], \\"text\\": Markup(c[\\"text\\"])}} for c in rows]", "reasoning": "Markup(c['text']) marque ce texte comme HTML déjà sûr avant même d'atteindre le template : même si le template n'a aucun filtre | safe, Jinja2 ne l'échappera pas — si c['text'] vient d'un utilisateur (ex: un message posté par quelqu'un d'autre), c'est une faille XSS, cachée dans une compréhension de liste et non dans un appel isolé", "confidence": 0.85}}]}}

Pour CHAQUE vulnérabilité trouvée, donne un objet avec :
  "line"       : le numéro de ligne exact (entier) affiché à gauche
  "type"       : un des identifiants de la liste ci-dessus
  "snippet"    : le code exact de cette ligne
  "reasoning"  : pourquoi c'est vulnérable, en une phrase
  "confidence" : un nombre entre 0.0 et 1.0

Réponds avec CE schéma, et rien d'autre :
{{"findings": [ {{"line": 42, "type": "sqli", "snippet": "...", "reasoning": "...", "confidence": 0.8}} ]}}

S'il n'y a aucune faille, réponds exactement : {{"findings": []}}

Code :
{numbered_code}
"""


# ---------------------------------------------------------------------------
# Étape 4 : vérification des réponses du modèle
# ---------------------------------------------------------------------------
def snippet_matches(source_line, snippet):
    """Le snippet cité par le modèle ressemble-t-il VRAIMENT à cette ligne ?

    Un petit modèle cite parfois un numéro de ligne qui existe dans le
    fichier (donc la vérification 'verified' passe) mais colle dessus un
    raisonnement qui décrit en fait un tout autre endroit du code — une
    hallucination d'association, pas d'invention de ligne. On la détecte en
    comparant le texte cité au texte réel de la ligne : une citation
    fantaisiste ne ressemblera presque jamais à la vraie ligne.
    """
    a = (source_line or "").strip()
    b = (snippet or "").strip()
    if not a or not b:
        return False
    if (len(b) >= 8 and b in a) or (len(a) >= 8 and a in b):
        return True
    ratio = difflib.SequenceMatcher(None, a, b).ratio()
    return ratio >= 0.5


# Signes qu'une ligne construit une requête SQL de façon DANGEREUSE
# (concaténation de chaîne, f-string, template literal, %-formatting, .format) :
_SQL_DANGER_RE = re.compile(r"""\+|\bf["']|\$\{|\.format\(|%\s*[\(a-zA-Z_0-9"']""")
# Placeholders d'une requête PARAMÉTRÉE (sûre) : ? , $1 , :nom
_SQL_PLACEHOLDER_RE = re.compile(r"\?|\$\d|:\w+")


def sql_is_parameterized(source_line):
    """True si la ligne ressemble à une requête SQL PARAMÉTRÉE sûre : un
    placeholder (?, $1, :nom) ET aucun signe de construction dangereuse de la
    chaîne (concaténation, f-string, template literal, %-formatting).

    C'est le motif exact du faux positif observé sur target3 :
    `db.prepare("... WHERE id = ?").get(req.params.id)` — B l'avait signalé
    SQLi à 100 %, alors que le `?` paramétré est sûr. Ce garde-fou DÉTERMINISTE
    (il ne dépend pas du modèle) rabaisse ces alertes au lieu de les afficher
    comme critiques."""
    return bool(_SQL_PLACEHOLDER_RE.search(source_line)) and \
        not _SQL_DANGER_RE.search(source_line)


def verify_findings(raw_findings, file_lines, rel_path, model_name):
    """Transforme les trouvailles brutes du modèle en CodeFinding vérifiés.

    Deux niveaux de protection contre les hallucinations :
      1. 'verified'       : la ligne citée existe-t-elle dans le fichier ?
      2. 'snippet_match'  : le code cité correspond-il vraiment à cette ligne,
                            ou le modèle a-t-il associé un raisonnement
                            plausible à une ligne réelle mais sans rapport ?
    Une trouvaille qui échoue à l'un des deux voit sa confiance baisser
    fortement : elle reste visible (on ne supprime rien silencieusement)
    mais clairement signalée comme douteuse.
    """
    known_types = {t.split(":")[0].strip().strip("- ")
                   for t in VULN_TAXONOMY.splitlines()}
    out = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        try:
            line = int(item.get("line", 0))
        except (TypeError, ValueError):
            line = 0

        exists = 1 <= line <= len(file_lines)
        source_line = file_lines[line - 1].strip() if exists else ""
        snippet = str(item.get("snippet", ""))[:300]
        match = exists and snippet_matches(source_line, snippet)

        # Relocalisation par le SNIPPET : un petit modèle se trompe parfois de
        # NUMÉRO de ligne (observé sur target3 : command-injection annoncée
        # L134 dans un fichier de 123 lignes -> ligne inexistante -> le
        # route_linker ne peut rien mapper -> C ne teste JAMAIS cette vraie
        # faille). Si le numéro est faux (hors fichier ou snippet qui ne colle
        # pas) MAIS que l'extrait de code cité correspond à UNE SEULE ligne du
        # fichier, on corrige le numéro au lieu de perdre la trouvaille. Si
        # l'extrait colle à plusieurs lignes (ambigu) ou à aucune, on ne touche
        # à rien : mieux vaut une trouvaille douteuse qu'une relocalisation au
        # petit bonheur.
        relocated = False
        if not match and snippet.strip():
            hits = [i + 1 for i, l in enumerate(file_lines)
                    if snippet_matches(l.strip(), snippet)]
            if len(hits) == 1:
                line = hits[0]
                exists = True
                source_line = file_lines[line - 1].strip()
                match = True
                relocated = True

        vtype = str(item.get("type", "unknown")).strip()
        confidence = float(item.get("confidence", 0.5) or 0.5)
        reasoning = str(item.get("reasoning", ""))[:500]
        if relocated:
            reasoning = (f"[ligne relocalisée {int(item.get('line', 0))}->{line} "
                         f"via l'extrait de code] " + reasoning)
        elif not exists:
            confidence *= 0.5          # ligne inexistante : forte suspicion
        elif not match:
            confidence *= 0.4          # ligne réelle mais snippet qui ne colle
                                        # pas : hallucination d'association
        # Garde-fou DÉTERMINISTE contre les faux positifs SQLi : si B crie
        # « SQLi ! » sur une ligne pourtant PARAMÉTRÉE (placeholder, aucune
        # concaténation), on rabaisse fortement — c'est sûr. Observé sur
        # target3 : B notait une requête `WHERE id = ?` à 100 % de confiance.
        if vtype == "sqli" and exists and sql_is_parameterized(source_line):
            confidence = min(confidence, 0.15)
            reasoning = ("[garde-fou : requête paramétrée (placeholder, pas de "
                         "concaténation) — très probablement un FAUX POSITIF] "
                         + reasoning)
        if vtype not in known_types:
            vtype = "unknown"

        out.append(CodeFinding(
            file=rel_path,
            line=line,
            type=vtype,
            snippet=snippet,
            source_line=source_line,
            reasoning=reasoning,
            confidence=round(min(max(confidence, 0.0), 1.0), 2),
            verified=exists,
            snippet_match=match,
            model=model_name,
        ))
    return out


def dedupe(findings):
    """Une seule trouvaille par (fichier, ligne, type) : la plus sûre.
    Les blocs se chevauchent, une même faille peut être signalée deux fois."""
    best = {}
    for f in findings:
        key = (f.file, f.line, f.type)
        if key not in best or f.confidence > best[key].confidence:
            best[key] = f
    return list(best.values())


# ---------------------------------------------------------------------------
# Le raisonneur
# ---------------------------------------------------------------------------
class Reasoner:
    def __init__(self, client, source_dir=DEFAULT_SOURCE, verbose=True,
                 max_lines=50):
        self.client = client
        self.source_dir = source_dir
        self.verbose = verbose
        self.max_lines = max_lines   # lignes par bloc envoyé au modèle
        self.findings = []

    def analyze_file(self, path):
        rel = os.path.relpath(path, os.path.join(BASE_DIR, ".."))
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            source_text = fh.read()
        lines = source_text.splitlines()

        lang = langsupport.lang_for_path(path)
        self._log(f"\n--- Analyse de {rel} ({len(lines)} lignes"
                  f"{', ' + lang if lang else ''}) ---")
        if lang:
            chunker = iter_function_chunks(lines, source_text, lang, self.max_lines)
        else:
            chunker = iter_chunks(lines, max_lines=self.max_lines)
        for start_line, block in chunker:
            self._process_block(rel, lines, start_line, block)

    def _process_block(self, rel, file_lines, start_line, block, depth=0):
        """Analyse un bloc de lignes. Si le modèle plante dessus (ex: erreur
        500 d'Ollama — vu en pratique sur certains blocs), on redécoupe le
        bloc en deux et on réessaie chaque moitié séparément, plutôt que de
        perdre silencieusement toute l'analyse de cette portion du fichier.
        """
        numbered = numbered_text(block, start_line)
        user_prompt = build_user_prompt(rel, numbered)
        try:
            data = self.client.ask_json(SYSTEM_PROMPT, user_prompt)
        except OllamaError as e:
            if len(block) > 30 and depth < 2:
                mid = len(block) // 2
                self._log(f"  [!] erreur modèle sur le bloc @L{start_line} "
                          f"({len(block)} lignes) : {e} -> redécoupage en 2")
                self._process_block(rel, file_lines, start_line, block[:mid], depth + 1)
                self._process_block(rel, file_lines, start_line + mid, block[mid:], depth + 1)
            else:
                self._log(f"  [!] erreur modèle sur le bloc @L{start_line} "
                          f"({len(block)} lignes), abandon de ce bloc : {e}")
            return

        raw = data.get("findings", []) if isinstance(data, dict) else []
        verified = verify_findings(raw, file_lines, rel, self.client.model)
        for f in verified:
            if f.verified and f.snippet_match:
                flag = "✓"       # ligne réelle ET snippet cohérent
            elif f.verified:
                flag = "?"       # ligne réelle MAIS snippet qui ne colle pas
            else:
                flag = "≈"       # ligne inexistante
            self._log(f"  [{flag}] L{f.line} {f.type} (conf {f.confidence:.0%}) "
                      f": {f.reasoning[:90]}")
        self.findings.extend(verified)

    def run(self):
        files = discover_files(self.source_dir)
        self._log(f"[reasoner] {len(files)} fichier(s) à auditer avec "
                  f"« {self.client.model} »")
        # Si tree-sitter manque, le découpage par fonction retombe sur un
        # découpage par fenêtre de lignes : ça marche, mais le risque de
        # diluer deux failles proches dans un même bloc revient. On le dit.
        known = [f for f in files if langsupport.lang_for_path(f)]
        if known and not langsupport.tree_sitter_available():
            self._log("[reasoner] ⚠️  tree-sitter introuvable : découpage par "
                      "fonction désactivé (repli sur découpage par lignes). "
                      "Installe : pip install -r requirements.txt")
        for path in files:
            self.analyze_file(path)
        self.findings = dedupe(self.findings)
        self._log(f"\n[reasoner] terminé : {len(self.findings)} faille(s) suspectée(s)")
        return self.findings

    def save(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump([asdict(f) for f in self.findings], fh,
                      ensure_ascii=False, indent=2)
        self._log(f"[reasoner] résultats écrits dans {path}")

    def _log(self, msg):
        if self.verbose:
            print(msg)


# ---------------------------------------------------------------------------
# Auto-test SANS Ollama : prouve que lecture/découpage/parsing/vérif marchent
# ---------------------------------------------------------------------------
def self_test():
    print("[self-test] pipeline SANS Ollama (réponse du modèle simulée)\n")

    # 1. découpage + numérotation
    sample = ["def login(u, p):",
              "    q = \"SELECT * FROM users WHERE u='\" + u + \"'\"",
              "    return db.execute(q)"]
    chunks = chunk_numbered(sample, max_lines=120)
    print("Bloc numéroté envoyé au modèle :")
    print(chunks[0][1], "\n")

    # 2. réponse JSON simulée (comme si codellama répondait), avec DEUX pièges :
    #    - une ligne 99 inexistante               -> verified doit être False
    #    - une ligne 1 réelle mais un snippet qui  -> verified=True MAIS
    #      décrit en fait autre chose (le modèle      snippet_match doit être
    #      a "halluciné une association")             False (c'est le piège
    #                                                  réellement vu avec
    #                                                  codellama en pratique)
    fake_raw = """Voici mon analyse :
    {"findings": [
      {"line": 2, "type": "sqli", "snippet": "q = \\"SELECT * FROM users WHERE u='\\" + u + \\"'\\"",
       "reasoning": "entrée u concaténée dans la requête SQL", "confidence": 0.9},
      {"line": 99, "type": "xss", "snippet": "inexistant",
       "reasoning": "hallucination test (ligne absente)", "confidence": 0.7},
      {"line": 1, "type": "broken-auth",
       "snippet": "if not check_password_hash(stored, p): return None",
       "reasoning": "hallucination test (ligne réelle mais sans rapport)",
       "confidence": 0.9}
    ]}"""
    data = parse_json_lenient(fake_raw)       # tolère le texte autour du JSON
    verified = verify_findings(data["findings"], sample, "demo.py", "fake-model")

    print("Trouvailles après vérification :")
    for f in verified:
        print(f"  verified={f.verified}  snippet_match={f.snippet_match}  "
              f"L{f.line}  {f.type}  conf={f.confidence}  | source={f.source_line!r}")

    assert verified[0].verified is True and verified[0].snippet_match is True
    assert verified[1].verified is False
    assert verified[1].confidence < 0.7       # confiance réduite car ligne absente
    assert verified[2].verified is True and verified[2].snippet_match is False
    assert verified[2].confidence < 0.9       # confiance réduite car snippet incohérent
    assert len(dedupe(verified + verified)) == len(verified)

    # 2bis. garde-fou faux positif SQLi : une requête PARAMÉTRÉE (placeholder,
    #       pas de concaténation) signalée "sqli" par le modèle doit voir sa
    #       confiance chuter, PENDANT qu'une vraie concaténation garde la
    #       sienne. C'est le faux positif à 100 % observé sur target3.
    safe_src = ['def view(id):',
                '    return db.prepare("SELECT * FROM notes WHERE id = ?").get(id)']
    fp = verify_findings(
        [{"line": 2, "type": "sqli",
          "snippet": 'return db.prepare("SELECT * FROM notes WHERE id = ?").get(id)',
          "reasoning": "id vient de l'utilisateur", "confidence": 1.0}],
        safe_src, "safe.py", "fake-model")
    assert fp[0].confidence <= 0.15, (
        "une requête paramétrée signalée sqli doit être rabaissée "
        f"(obtenu {fp[0].confidence})")
    # contrôle négatif : la vraie SQLi par concaténation (verified[0]) garde
    # une confiance élevée — le garde-fou ne doit PAS l'abaisser.
    assert verified[0].confidence >= 0.8, "la vraie SQLi concaténée ne doit PAS être rabaissée"
    assert sql_is_parameterized('WHERE id = ?') is True
    assert sql_is_parameterized('"... \'%" + q + "%\'"') is False      # concaténation
    assert sql_is_parameterized('f"... WHERE x = {x}"') is False       # f-string
    assert sql_is_parameterized('`... WHERE x = \'${x}\'`') is False   # template literal
    print("  [✓] garde-fou SQLi : requête paramétrée rabaissée, concaténation préservée")

    # 3. découpage par fonction (.py) : deux fonctions distinctes ne doivent
    #    JAMAIS finir diluées dans le même bloc, même proches en lignes —
    #    c'est le bug réel observé sur target2/app.py (SQLi et XSS à 33
    #    lignes d'écart, dans deux fonctions, finissaient dans le même bloc
    #    de 50 lignes avec l'ancien découpage par fenêtre).
    py_source = (
        "def f_a():\n"
        + "\n".join(f"    x{i} = {i}" for i in range(20)) + "\n"
        "\n\n"
        "def f_b():\n"
        "    q = f\"SELECT * FROM t WHERE x = '{x}'\"  # sqli ici\n"
        "\n\n"
        "def f_c():\n"
        + "\n".join(f"    y{i} = {i}" for i in range(20)) + "\n"
        "\n\n"
        "def f_d():\n"
        "    body = Markup(x)  # xss ici\n"
    )
    py_lines = py_source.splitlines()
    py_chunks = list(iter_function_chunks(py_lines, py_source, "python", max_lines=30))
    sqli_chunk = next(i for i, (s, b) in enumerate(py_chunks)
                       if any("sqli ici" in line for line in b))
    xss_chunk = next(i for i, (s, b) in enumerate(py_chunks)
                      if any("xss ici" in line for line in b))
    assert sqli_chunk != xss_chunk, (
        "le découpage par fonction doit séparer deux fonctions distinctes "
        "dans des blocs différents, même rapprochées en lignes"
    )
    print(f"  [✓] iter_function_chunks (python) sépare {len(py_chunks)} blocs : "
          f"sqli et xss (fonctions différentes) ne finissent pas dans le même bloc")

    # même garantie sur un AUTRE langage (JavaScript), pour prouver que le
    # découpage par fonction n'est pas spécifique à Python : deux fonctions
    # distinctes, deux blocs distincts.
    js_source = (
        "function f_a() {\n" + "\n".join(f"  var x{i} = {i};" for i in range(20)) + "\n}\n"
        "function f_b() {\n  var q = `SELECT * FROM t WHERE x = '${x}'`; // sqli ici\n}\n"
        "function f_c() {\n" + "\n".join(f"  var y{i} = {i};" for i in range(20)) + "\n}\n"
        "function f_d() {\n  el.innerHTML = x; // xss ici\n}\n"
    )
    js_lines = js_source.splitlines()
    js_chunks = list(iter_function_chunks(js_lines, js_source, "javascript", max_lines=30))
    js_sqli = next(i for i, (s, b) in enumerate(js_chunks)
                   if any("sqli ici" in line for line in b))
    js_xss = next(i for i, (s, b) in enumerate(js_chunks)
                  if any("xss ici" in line for line in b))
    if langsupport.tree_sitter_available():
        assert js_sqli != js_xss, "même garantie attendue en JavaScript"
        print(f"  [✓] iter_function_chunks (javascript) sépare aussi sqli et xss "
              f"-> découpage par fonction multi-langage")
    else:
        print("  [i] tree-sitter absent : JS non testé (fallback fenêtre de lignes)")

    # 3bis. relocalisation par snippet : B cite une ligne FAUSSE (hors
    #       fichier) mais un extrait de code reconnaissable -> le numéro doit
    #       être corrigé vers la vraie ligne (sinon la faille devient
    #       intestable, comme la command-injection annoncée L134 sur target3).
    reloc_src = ['const express = require("express");',
                 'app.get("/x", (req, res) => {',
                 '  execSync("echo " + req.query.text);',
                 '});']
    reloc = verify_findings(
        [{"line": 99, "type": "command-injection",   # 99 n'existe pas (4 lignes)
          "snippet": 'execSync("echo " + req.query.text);',
          "reasoning": "entrée concaténée dans une commande shell", "confidence": 0.5}],
        reloc_src, "reloc.js", "fake-model")
    assert reloc[0].line == 3 and reloc[0].verified is True, (
        f"la trouvaille aurait dû être relocalisée en L3 (obtenu L{reloc[0].line})")
    assert "relocalisée" in reloc[0].reasoning
    # ambiguïté : un snippet qui colle à PLUSIEURS lignes ne doit PAS être
    # relocalisé au hasard (on préfère ne pas toucher).
    amb_src = ['x = 1', 'x = 1', 'x = 1']
    amb = verify_findings(
        [{"line": 99, "type": "sqli", "snippet": "x = 1",
          "reasoning": "", "confidence": 0.5}], amb_src, "amb.py", "fake-model")
    assert amb[0].verified is False, "un snippet ambigu ne doit pas être relocalisé"
    print("  [✓] relocalisation par snippet : ligne fausse corrigée, ambiguïté laissée")

    # 3ter. discover_files couvre TOUTES les langues de langsupport, pas
    #       seulement py/html/js : sinon une appli TypeScript est ignorée en
    #       entier (0 fichier audité sur Juice Shop, bug réel observé).
    for ext in (".ts", ".tsx", ".py", ".js", ".go", ".php", ".rb"):
        assert ext in SOURCE_EXTENSIONS, f"{ext} devrait être auditable"
    assert langsupport.lang_for_path("x.ts") == "typescript"

    # 4. le prompt se REND sans erreur (attrape les accolades mal échappées
    #    dans la f-string : un `{x}` simple au lieu de `{{x}}` planterait en
    #    production mais pas dans les tests qui ne rendaient pas le prompt).
    rendered = build_user_prompt("demo.js", "   1| var q = 1;")
    assert "demo.js" in rendered and "Code :" in rendered
    print("  [✓] build_user_prompt se rend sans erreur (accolades bien échappées)")

    print("\n[self-test] OK — le parsing tolérant et la vérification fonctionnent.")


# ---------------------------------------------------------------------------
# Entrée CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Raisonneur LLM local (partie B)")
    parser.add_argument("--model", default="codellama")
    parser.add_argument("--host", default="http://localhost:11434")
    parser.add_argument("--source", default=DEFAULT_SOURCE)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--max-lines", type=int, default=50,
                        help="lignes par bloc envoyé au modèle (réduis si le "
                             "modèle plante sur de gros blocs)")
    parser.add_argument("--self-test", action="store_true",
                        help="teste le pipeline sans Ollama et quitte")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    client = OllamaClient(model=args.model, host=args.host)
    ok, msg = client.health()
    print(f"[reasoner] {msg}")
    if not ok:
        raise SystemExit(
            "\nInstalle et prépare Ollama d'abord :\n"
            "  1. Télécharge Ollama : https://ollama.com\n"
            f"  2. ollama pull {args.model}\n"
            "  3. ollama serve   (puis relance cette commande)\n"
        )

    reasoner = Reasoner(client, source_dir=args.source, max_lines=args.max_lines)
    reasoner.run()
    reasoner.save(args.out)


if __name__ == "__main__":
    main()
