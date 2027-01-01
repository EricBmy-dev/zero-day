"""
Relie les trouvailles du raisonneur B (fichier + numéro de ligne dans le
CODE SOURCE) aux routes web RUNTIME (méthode HTTP + chemin + paramètre),
pour que le validateur C puisse les transformer en vraies cibles de test —
pas seulement en corroboration textuelle par type de faille.

Avant ce module, validator.py ne pouvait pas faire ce lien et le disait
explicitement dans son code (voir l'ancien commentaire de load_suspects) :
B ne connaît que des numéros de ligne, pas la route qui les exécute.

Architecture d'ADAPTATEURS, un par framework. La détection de routes est
intrinsèquement spécifique au framework (décorateur @app.route de Flask,
appel app.get(...) d'Express, annotation @GetMapping de Spring…) — PAS juste
au langage. On isole donc cette partie derrière une petite interface, et le
reste du pipeline (résolution ligne->route, candidats de paramètres, preuve
de C) reste commun. Ajouter un framework = ajouter un extracteur, sans
toucher à validator.py.

Adaptateurs actuels :
  - Flask (Python)  : AST du module `ast` de la stdlib (on LIT, on n'exécute
                      jamais le code).
  - Express (Node)  : AST via tree-sitter (langsupport.parse).

Chaque extracteur produit des RouteInfo homogènes (mêmes champs quel que
soit le framework), pour chacune : intervalle de lignes, méthodes HTTP,
chemin, templates rendus, paramètres lus, et sources d'identité (cookie /
header crus sur parole). Le reste du module ne sait plus de quel framework
vient une RouteInfo.

Une trouvaille de B se résout en route de deux façons :
  - fichier de code (.py, .js…) : la ligne tombe dans l'intervalle d'une route.
  - fichier .html               : le nom du fichier est un template rendu par
                                  une (ou plusieurs) route(s).

Usage :
    python agent/route_linker.py --self-test
"""

import argparse
import ast
import os
import re

import langsupport


CALL_RE = re.compile(r"\b([a-zA-Z_]\w*)\s*\(")


class RouteInfo:
    def __init__(self, path, methods, func_name, file, start_line, end_line,
                 framework="flask"):
        self.path = path
        self.methods = methods          # ex: {"GET", "POST"}
        self.func_name = func_name
        self.file = file                # chemin relatif, comme dans findings_reasoner.json
        self.start_line = start_line
        self.end_line = end_line
        self.framework = framework      # "flask", "express", … (d'où vient la route)
        self.templates = set()          # noms de templates rendus par cette route
        self.params = set()             # {(source, nom)} ex: {("form", "username")}
        self.identity_sources = set()   # {(source, nom)} ex: {("cookies", "uid")}
        # Handler défini dans un AUTRE fichier (pattern des vraies applis, ex:
        # Juice Shop : `import {login} from './routes/login'` puis
        # `app.post('/rest/user/login', login())`). handler_import est le
        # chemin brut importé ('./routes/login'), résolu en handler_file (chemin
        # relatif réel) par build_route_index. handler_member est le nom de la
        # fonction exportée utilisée comme handler, quand il est connu.
        self.handler_import = None
        self.handler_member = None
        self.handler_file = None

    def __repr__(self):
        return f"<Route {sorted(self.methods)} {self.path} @{self.file}:{self.start_line}>"


def _resolve_transitive(func_name, funcs, depth=4, seen=None):
    """Identités lues directement par cette fonction, PLUS celles de toute
    fonction locale qu'elle appelle (transitivement, profondeur bornée pour
    éviter une récursion pathologique). Commun à tous les adaptateurs : le
    motif « la route appelle une fonction d'aide qui lit le cookie » existe
    aussi bien en Flask (current_user()) qu'en Express (currentUser(req))."""
    seen = seen or set()
    if func_name in seen or func_name not in funcs or depth <= 0:
        return set()
    seen.add(func_name)
    info = funcs[func_name]
    out = set(info["identity_sources"])
    for called in info["calls"]:
        out |= _resolve_transitive(called, funcs, depth - 1, seen)
    return out


# ---------------------------------------------------------------------------
# Adaptateur Flask (Python) — via le module ast de la stdlib
# ---------------------------------------------------------------------------
FLASK_PARAM_RE = re.compile(r"request\.(args|form|values)\.get\(\s*[\"'](\w+)[\"']")
FLASK_TEMPLATE_RE = re.compile(r"render_template(?:_string)?\(\s*[\"']([\w./-]+\.html)[\"']")
FLASK_IDENTITY_RE = re.compile(r"request\.(cookies|headers)\.get\(\s*[\"']([\w-]+)[\"']")


def _flask_decorator_route_info(dec):
    """Extrait (chemin, méthodes) d'un décorateur @app.route(...), ou None."""
    if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
            and dec.func.attr == "route"):
        return None
    if not dec.args or not isinstance(dec.args[0], ast.Constant):
        return None
    path = dec.args[0].value
    methods = {"GET"}        # défaut Flask quand `methods=` est absent
    for kw in dec.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
            methods = {el.value for el in kw.value.elts if isinstance(el, ast.Constant)}
    return path, methods


def extract_flask(text, rel):
    """RouteInfo des routes Flask d'un fichier .py (ou [] si ça ne parse pas)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    lines = text.splitlines()

    # Passe 1 : TOUTES les fonctions (route ou non), pour suivre un appel
    # vers une fonction d'aide (ex: current_user() factorisée hors route).
    funcs = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = node.lineno
        end = getattr(node, "end_lineno", None) or len(lines)
        body_text = "\n".join(lines[start - 1:end])
        funcs[node.name] = {
            "body_text": body_text,
            "identity_sources": set(FLASK_IDENTITY_RE.findall(body_text)),
            "calls": set(CALL_RE.findall(body_text)) - {node.name},
        }

    routes = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            info = _flask_decorator_route_info(dec)
            if info is None:
                continue
            route_path, methods = info
            start = node.lineno
            end = getattr(node, "end_lineno", None) or len(lines)
            r = RouteInfo(route_path, methods, node.name, rel, start, end, "flask")
            body_text = funcs[node.name]["body_text"]
            r.templates = set(FLASK_TEMPLATE_RE.findall(body_text))
            r.params = {(src, nom) for src, nom in FLASK_PARAM_RE.findall(body_text)}
            r.identity_sources = _resolve_transitive(node.name, funcs)
            routes.append(r)
    return routes


# ---------------------------------------------------------------------------
# Adaptateur Express (Node/JS) — via tree-sitter (langsupport.parse)
# ---------------------------------------------------------------------------
# 'use' y figure pour capter les file servers montés en middleware
# (app.use('/ftp/:file', serveFiles())) : sans lui, des endpoints de
# traversée de répertoire n'étaient même pas extraits comme routes.
EXPRESS_METHODS = {"get", "post", "put", "delete", "patch", "all", "use"}
# req.query.x / req.body.x / req.query["x"] -> candidats à attaquer.
EXPRESS_PARAM_RE = re.compile(r"req\.(query|body)(?:\.(\w+)|\[['\"](\w+)['\"]\])")
# req.cookies.x / req.headers.x / req.headers["x-user"] / req.signedCookies.x
EXPRESS_IDENTITY_RE = re.compile(
    r"req\.(cookies|headers|signedCookies)(?:\.([\w-]+)|\[['\"]([\w-]+)['\"]\])")
# req.get("X-User") / req.header("X-User") -> toujours un header.
EXPRESS_GET_RE = re.compile(r"req\.(?:get|header)\(\s*['\"]([\w-]+)['\"]")


def _node_text(node, data):
    return data[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


# import { login, foo as bar } from './routes/x'  |  import passkey from './routes/p'
# import * as verify from './lib/insecurity'       |  const u = require('./routes/u')
_IMPORT_NAMED_RE = re.compile(
    r"import\s+(?:[\w*]+\s*,\s*)?\{([^}]*)\}\s*from\s*['\"]([^'\"]+)['\"]")
_IMPORT_DEFAULT_RE = re.compile(
    r"import\s+(?:\*\s+as\s+)?(\w+)\s+from\s*['\"]([^'\"]+)['\"]")
_REQUIRE_RE = re.compile(
    r"(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)")


def _parse_imports(text):
    """Associe chaque nom LOCAL importé au chemin de module brut importé.
    Ex: `import { login } from './routes/login'` -> {'login': './routes/login'}.
    Gère les imports nommés (avec alias `as`), par défaut, `* as ns`, et
    `require(...)`. Ne résout PAS encore vers un fichier réel (build_route_index
    le fait, car lui seul connaît l'arborescence)."""
    mapping = {}
    for names, mod in _IMPORT_NAMED_RE.findall(text):
        for part in names.split(","):
            part = part.strip()
            if not part:
                continue
            local = part.split(" as ")[-1].strip() if " as " in part else part
            mapping[local] = mod
    for local, mod in _IMPORT_DEFAULT_RE.findall(text):
        mapping.setdefault(local, mod)
    for local, mod in _REQUIRE_RE.findall(text):
        mapping.setdefault(local, mod)
    return mapping


def _express_paths(args_node, data):
    """Chemins (chaînes) du 1er argument d'un app.METHOD(...) : une chaîne
    littérale, ou un tableau de chaînes littérales. Ignore un template string
    DYNAMIQUE (`${...}`) : ce n'est pas un chemin requêtable en l'état."""
    paths = []
    for c in args_node.children:
        if c.type == "string":
            paths.append(_node_text(c, data).strip("`'\""))
            break
        if c.type == "template_string":
            raw = _node_text(c, data)
            if "${" not in raw:                       # template sans interpolation = littéral
                paths.append(raw.strip("`'\""))
            break                                     # template dynamique -> pas de chemin
        if c.type == "array":                         # app.get(['/a', '/b'], ...)
            for e in c.children:
                if e.type == "string":
                    paths.append(_node_text(e, data).strip("`'\""))
            break
    return [p for p in paths if p]


def _base_identifier(node, data):
    """Identifiant le plus à gauche d'une expression : `passkey.loginOptions`
    -> 'passkey', `login` -> 'login'. Sert à retrouver l'import correspondant."""
    while node is not None and node.type == "member_expression":
        node = node.child_by_field_name("object")
    if node is not None and node.type == "identifier":
        return _node_text(node, data)
    return None


def _handler_ref(args_node, data):
    """(base_ident, member_or_None) du handler d'une route quand il n'est pas
    une fonction inline mais une référence : `login` -> ('login', None),
    `passkey.passkeyEndpoints` -> ('passkey', 'passkeyEndpoints'),
    `login()` -> ('login', None), `utils.asyncHandler(passkey.loginOptions)` ->
    on déballe le wrapper pour viser ('passkey', 'loginOptions'). None si
    aucune référence exploitable."""
    # dernier argument "parlant" (hors chaîne/tableau de chemin)
    handler = None
    for c in args_node.children:
        if c.type in ("identifier", "member_expression", "call_expression"):
            handler = c
    if handler is None:
        return None

    def resolve(node, depth=0):
        if node is None or depth > 4:
            return None
        if node.type == "identifier":
            return (_node_text(node, data), None)
        if node.type == "member_expression":
            base = _base_identifier(node, data)
            prop = node.child_by_field_name("property")
            return (base, _node_text(prop, data) if prop else None) if base else None
        if node.type == "call_expression":
            # un wrapper type utils.asyncHandler(realHandler) : viser l'argument.
            # L'argument interne peut lui-même être un APPEL (ex:
            # asyncHandler(searchProducts())) -> on récurse aussi sur les
            # call_expression, sinon on retomberait à tort sur le wrapper
            # (utils) et la route ne pointerait pas vers le bon fichier handler.
            inner = node.child_by_field_name("arguments")
            if inner is not None:
                for a in inner.children:
                    if a.type in ("identifier", "member_expression", "call_expression"):
                        r = resolve(a, depth + 1)
                        if r:
                            return r
            return resolve(node.child_by_field_name("function"), depth + 1)
        return None

    return resolve(handler)


def _express_params(body_text):
    out = set()
    for src, dot, brk in EXPRESS_PARAM_RE.findall(body_text):
        name = dot or brk
        # query ~ args (GET), body ~ form (POST) : vocabulaire commun au validateur.
        out.add(("args" if src == "query" else "form", name))
    return out


# En-têtes HTTP STANDARD qui ne sont PAS une identité d'utilisateur : les
# lire et varier la réponse en fonction est un comportement NORMAL (Range ->
# 206, Host reflété, négociation de contenu…), pas une authentification cassée.
# Sans cette exclusion, le contrôle systématique de C criait « FAILLE » sur
# /video (Range) et /.well-known/passkey-endpoints (Host) — faux positifs
# observés sur le vrai Juice Shop. On ne garde comme « identité » que ce qui
# sert plausiblement à identifier un utilisateur (cookies, et en-têtes de type
# authorization / x-user / token…).
_NON_IDENTITY_HEADERS = {
    "host", "range", "referer", "referrer", "origin", "user-agent", "accept",
    "accept-encoding", "accept-language", "accept-charset", "content-type",
    "content-length", "connection", "cache-control", "pragma", "dnt",
    "upgrade-insecure-requests", "if-none-match", "if-modified-since",
    "if-range", "te", "trailer", "transfer-encoding", "via", "forwarded",
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "priority",
}


def _is_identity_header(name):
    """Un en-tête compte comme identité seulement s'il n'est pas un en-tête
    HTTP standard. Conservateur : tout en-tête inconnu/custom (ex: x-user,
    x-api-key, authorization) reste considéré comme une identité possible."""
    return name.lower() not in _NON_IDENTITY_HEADERS


def _express_identity(body_text):
    out = set()
    for src, dot, brk in EXPRESS_IDENTITY_RE.findall(body_text):
        name = dot or brk
        if src in ("cookies", "signedCookies"):
            out.add(("cookies", name))               # un cookie = toujours une identité
        elif _is_identity_header(name):
            out.add(("headers", name))
    for name in EXPRESS_GET_RE.findall(body_text):
        if _is_identity_header(name):
            out.add(("headers", name))
    return out


def _express_functions(root, data):
    """Toutes les fonctions nommées du fichier (déclaration, const X = () =>…,
    méthode), pour la résolution transitive d'identité — même rôle que la
    passe 1 de l'adaptateur Flask."""
    funcs = {}

    def record(name, node):
        body_text = _node_text(node, data)
        funcs[name] = {
            "identity_sources": _express_identity(body_text),
            "calls": set(CALL_RE.findall(body_text)) - {name},
        }

    def walk(node):
        if node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            if name_node:
                record(_node_text(name_node, data), node)
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if name_node and value and value.type in ("arrow_function", "function", "function_expression"):
                record(_node_text(name_node, data), value)
        elif node.type == "method_definition":
            name_node = node.child_by_field_name("name")
            if name_node:
                record(_node_text(name_node, data), node)
        for child in node.children:
            walk(child)

    walk(root)
    return funcs


def extract_express(text, rel):
    """RouteInfo des routes Express d'un fichier .js/.ts. Repère les appels
    app.get("/x", handler) / router.post(...) etc. via tree-sitter, puis lit
    paramètres et identités dans le corps du handler (regex, comme Flask)."""
    parsed = langsupport.parse(text, langsupport.lang_for_path(rel) or "javascript")
    if parsed is None:
        return []
    root, data = parsed
    funcs = _express_functions(root, data)
    imports = _parse_imports(text)

    routes = []

    def walk(node):
        if node.type == "call_expression":
            callee = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if (callee and callee.type == "member_expression" and args):
                prop = callee.child_by_field_name("property")
                method = _node_text(prop, data) if prop else ""
                # L'objet appelé doit être une app/un routeur Express — PAS un
                # client HTTP (`this.http.get`, `axios.get`, `fetch`…) qu'on
                # croiserait dans du code FRONTEND. Sans ce filtre, du
                # Angular/React produit des centaines de fausses « routes ».
                obj = callee.child_by_field_name("object")
                obj_base = (_base_identifier(obj, data) or "").lower() if obj else ""
                looks_express = obj_base in ("app", "router", "api") or obj_base.endswith("router")
                if method in EXPRESS_METHODS and looks_express:
                    paths = _express_paths(args, data)
                    handlers = [c for c in args.children
                                if c.type in ("arrow_function", "function",
                                              "function_expression")]
                    if paths:
                        if method == "all":
                            http = {"GET", "POST", "PUT", "DELETE", "PATCH"}
                        elif method == "use":
                            http = {"GET"}     # montage middleware : on cible GET
                        else:
                            http = {method.upper()}
                        start = node.start_point[0] + 1
                        end = node.end_point[0] + 1
                        # handler inline -> on lit son corps ici ; sinon c'est
                        # une référence (peut-être à un autre fichier) qu'on
                        # résoudra plus tard.
                        href = None if handlers else _handler_ref(args, data)
                        for route_path in paths:   # un tableau = plusieurs routes
                            r = RouteInfo(route_path, set(http), method, rel,
                                          start, end, "express")
                            if handlers:
                                body_text = _node_text(handlers[0], data)
                                r.params = _express_params(body_text)
                                direct = _express_identity(body_text)
                                called = set(CALL_RE.findall(body_text))
                                trans = set(direct)
                                for fn in called:
                                    trans |= _resolve_transitive(fn, funcs)
                                r.identity_sources = trans
                            elif href:
                                base, member = href
                                r.handler_member = member
                                # handler défini dans CE fichier -> on prend son corps
                                if base in funcs:
                                    r.identity_sources = _resolve_transitive(base, funcs)
                                # handler importé d'un AUTRE fichier -> à résoudre
                                if base in imports:
                                    r.handler_import = imports[base]
                            routes.append(r)
        for child in node.children:
            walk(child)

    walk(root)
    return routes


# ---------------------------------------------------------------------------
# Registre des adaptateurs + orchestration
# ---------------------------------------------------------------------------
# (extensions gérées, fonction d'extraction). Ajouter un framework = ajouter
# une ligne ici + son extracteur ci-dessus.
ADAPTERS = [
    ((".py",), extract_flask),
    ((".js", ".jsx", ".mjs", ".cjs", ".ts"), extract_express),
]


def _adapter_for(name):
    ext = os.path.splitext(name)[1].lower()
    for exts, fn in ADAPTERS:
        if ext in exts:
            return fn
    return None


EXPRESS_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts"}


def build_route_index(source_dir):
    """Liste des routes trouvées sous source_dir, tous frameworks confondus :
    chaque fichier est confié à l'adaptateur qui gère son extension.

    Si des fichiers JS/TS sont présents mais que tree-sitter manque (il porte
    l'extracteur Express), on AVERTIT au lieu d'échouer en silence : sinon
    l'absence d'une dépendance ressemble à « le moteur n'a rien trouvé »."""
    routes = []
    saw_express_file = False
    texts = {}                 # rel -> contenu, pour la résolution cross-fichier
    base = os.path.join(source_dir, "..")
    for root, _dirs, names in os.walk(source_dir):
        if "node_modules" in root.split(os.sep):
            continue
        for name in names:
            extractor = _adapter_for(name)
            if extractor is None:
                continue
            if os.path.splitext(name)[1].lower() in EXPRESS_EXTS:
                saw_express_file = True
            path = os.path.join(root, name)
            rel = os.path.relpath(path, base)
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            texts[rel] = text
            routes.extend(extractor(text, rel))

    _resolve_cross_file_handlers(routes, texts)

    if saw_express_file and not langsupport.tree_sitter_available():
        print("[route_linker] ⚠️  des fichiers JS/TS sont présents mais "
              "tree-sitter est introuvable : l'extracteur Express est "
              "DÉSACTIVÉ, aucune route JS ne sera détectée. "
              "Installe les dépendances : pip install -r requirements.txt")
    return routes


def _resolve_module_path(importer_rel, module, known_files):
    """Résout un import ('./routes/login' depuis 'juice-shop/server.ts') vers
    un chemin relatif réel présent dans known_files, en essayant les
    extensions usuelles et le repli /index. None si rien ne correspond ou si
    l'import n'est pas relatif (paquet npm)."""
    if not module.startswith("."):
        return None                              # paquet npm, pas un fichier du projet
    base_dir = os.path.dirname(importer_rel)
    target = os.path.normpath(os.path.join(base_dir, module))
    cands = [target + ext for ext in (".ts", ".js", ".tsx", ".jsx", ".mjs", ".cjs")]
    cands += [os.path.join(target, "index" + ext)
              for ext in (".ts", ".js", ".tsx", ".jsx")]
    for c in cands:
        if c in known_files:
            return c
    return None


def _resolve_cross_file_handlers(routes, texts):
    """Pour chaque route dont le handler est importé d'un autre fichier :
    résout handler_import -> handler_file (fichier réel), puis remplit
    params/identité en scannant ce fichier handler (le code vulnérable y vit,
    pas à la ligne du app.post(...)). Sans ça, C n'aurait aucun paramètre à
    attaquer pour une route dont la logique est dans un autre fichier (motif
    de toutes les vraies applis, ex: Juice Shop)."""
    known = set(texts)
    for r in routes:
        if not r.handler_import:
            continue
        hf = _resolve_module_path(r.file, r.handler_import, known)
        if hf is None:
            continue
        r.handler_file = hf
        htext = texts[hf]
        # params/identité depuis le fichier handler (faute de mieux : tout le
        # fichier ; affiné plus tard si un fichier exporte plusieurs handlers).
        r.params |= _express_params(htext)
        r.identity_sources |= _express_identity(htext)


def find_routes_for_finding(file_rel, line, routes):
    """Résout une trouvaille (fichier, ligne) du raisonneur en route(s)
    RUNTIME réellement exécutées — par intervalle de lignes pour un fichier
    de code, par nom de template pour un .html."""
    base = os.path.basename(file_rel)
    if file_rel.endswith(".html"):
        return [r for r in routes if base in r.templates]
    # 1) handler inline : la trouvaille est dans l'intervalle du app.get(...).
    inline = [r for r in routes
              if r.file == file_rel and r.start_line <= line <= r.end_line]
    # 2) handler cross-fichier : la trouvaille est dans le FICHIER importé
    #    comme handler (ex: faille dans routes/login.ts, route déclarée dans
    #    server.ts). Mapping au niveau fichier : si plusieurs routes importent
    #    ce fichier, C testera chacune (les non-vulnérables -> FAUX POSITIF).
    cross = [r for r in routes if r.handler_file == file_rel]
    return inline + cross


def identity_routes(routes):
    """Routes GET qui lisent une identité depuis un cookie/header NON
    vérifié — cibles candidates pour la preuve générique d'authentification
    cassée (voir probe_broken_auth_route dans validator.py). GET seulement :
    la preuve compare une réponse normale à une réponse avec identité
    forcée, ce qui suppose une requête sans effet de bord."""
    return [r for r in routes if r.identity_sources and "GET" in r.methods]


# Convertisseurs Flask <int:id>/<name> ET paramètres Express :id -> valeur
# requêtable. Les deux syntaxes sont gérées pour que concrete_path reste
# agnostique au framework (validator.py l'appelle sans savoir d'où vient la route).
CONVERTER_RE = re.compile(r"<(?:\w+:)?\w+>|:(\w+)")


def concrete_path(route_path, default="1"):
    """Remplace les paramètres de chemin (Flask <int:id>, Express :id, …) par
    une valeur générique, pour qu'on puisse RÉELLEMENT requêter la route —
    "/tickets/<int:ticket_id>" ou "/notes/:id" envoyé tel quel échoue (404) ;
    "1" est une estimation raisonnable (le 1er enregistrement existe presque
    toujours dans un labo)."""
    return CONVERTER_RE.sub(default, route_path)


# Noms des paramètres de CHEMIN d'une route (Express :file, Flask <int:id>).
_PATH_PARAM_RE = re.compile(r":(\w+)|<(?:\w+:)?(\w+)>")


def path_param_names(route_path):
    """Liste ordonnée des paramètres de chemin d'une route (ex: '/ftp/:file'
    -> ['file'] ; '/tickets/<int:id>' -> ['id'])."""
    return [a or b for a, b in _PATH_PARAM_RE.findall(route_path)]


def path_with_param(route_path, target, value, default="1"):
    """Chemin concret où le paramètre de chemin `target` reçoit `value` (non
    ré-encodé : l'appelant choisit l'encodage), les AUTRES params recevant une
    valeur générique. Sert à injecter dans un segment de chemin (ex: une
    traversée de répertoire sur '/ftp/:file')."""
    def repl(m):
        name = m.group(1) or m.group(2)
        return value if name == target else default
    return _PATH_PARAM_RE.sub(repl, route_path)


def candidate_params(route):
    """Paramètres candidats à attaquer pour une route, chacun en triplet
    (méthode, nom, param_in) où param_in dit COMMENT transporter la valeur :
    'query' (?x=), 'form' / 'json' (corps), 'path' (segment de chemin). Un
    request.form n'a de sens qu'en POST, request.args qu'en GET ; un corps
    Express se lit en JSON, un corps Flask en form."""
    body_kind = "json" if route.framework == "express" else "form"
    out = []
    for src, name in route.params:
        if src == "form" and "POST" in route.methods:
            out.append(("POST", name, body_kind))
        elif src in ("args", "values") and "GET" in route.methods:
            out.append(("GET", name, "query"))
    # paramètres de CHEMIN : attaquables quelle que soit la méthode (on prend
    # GET si dispo, sinon la 1re méthode) — indispensable pour les file servers
    # du type '/ftp/:file' (traversée de répertoire).
    method = "GET" if "GET" in route.methods else sorted(route.methods)[0]
    for name in path_param_names(route.path):
        out.append((method, name, "path"))
    return out


# ---------------------------------------------------------------------------
# Auto-test SANS Flask ni Ollama : une mini-arborescence jetable sur disque
# ---------------------------------------------------------------------------
def self_test():
    import tempfile

    print("[self-test] route_linker, sur une mini-cible écrite sur disque\n")

    with tempfile.TemporaryDirectory() as tmp:
        source_dir = os.path.join(tmp, "target")
        os.makedirs(os.path.join(source_dir, "templates"))

        with open(os.path.join(source_dir, "app.py"), "w", encoding="utf-8") as fh:
            fh.write(
                'from flask import Flask, request, render_template\n'
                'app = Flask(__name__)\n'
                '\n'
                '@app.route("/login", methods=["GET", "POST"])\n'
                'def login():\n'
                '    username = request.form.get("username", "")\n'
                '    query = "SELECT * FROM users WHERE u=\'" + username + "\'"\n'
                '    return query\n'
                '\n'
                '@app.route("/search")\n'
                'def search():\n'
                '    q = request.args.get("q", "")\n'
                '    return render_template("results.html", q=q)\n'
                '\n'
                '@app.route("/whoami")\n'
                'def whoami():\n'
                '    role = request.cookies.get("role", "guest")\n'
                '    return role\n'
                '\n'
                'def current_user():\n'
                '    uid = request.cookies.get("uid")\n'
                '    return db.get(uid)\n'
                '\n'
                '@app.route("/account")\n'
                'def account():\n'
                '    user = current_user()\n'
                '    return str(user)\n'
            )
        with open(os.path.join(source_dir, "templates", "results.html"), "w", encoding="utf-8") as fh:
            fh.write("<p>{{ q | safe }}</p>\n")

        routes = build_route_index(source_dir)
        print(f"routes trouvées : {routes}")
        assert len(routes) == 4

        # 1. trouvaille dans un .py : la ligne de concaténation SQL tombe
        #    bien dans l'intervalle de la route /login, avec le bon param.
        login_py = os.path.relpath(os.path.join(source_dir, "app.py"), tmp)
        matches = find_routes_for_finding(login_py, 7, routes)   # ligne du "query = ..."
        assert len(matches) == 1 and matches[0].path == "/login"
        params = candidate_params(matches[0])
        assert ("POST", "username", "form") in params
        print(f"  [✓] L7 de app.py -> {matches[0].path} ({matches[0].methods}), params={params}")

        # 2. trouvaille dans un .html : results.html est rendu par /search.
        results_html = os.path.relpath(os.path.join(source_dir, "templates", "results.html"), tmp)
        matches = find_routes_for_finding(results_html, 1, routes)
        assert len(matches) == 1 and matches[0].path == "/search"
        params = candidate_params(matches[0])
        assert ("GET", "q", "query") in params
        print(f"  [✓] L1 de results.html -> {matches[0].path} ({matches[0].methods}), params={params}")

        # 3. une ligne hors de toute route ne résout rien (pas de faux lien).
        assert find_routes_for_finding(login_py, 2, routes) == []
        print("  [✓] une ligne hors route ne résout aucune cible")

        # 4. /whoami lit une identité depuis un cookie NON vérifié : une
        #    cible candidate pour la preuve générique d'authentification.
        id_routes = identity_routes(routes)
        by_path = {r.path: r for r in id_routes}
        assert set(by_path) == {"/whoami", "/account"}
        assert ("cookies", "role") in by_path["/whoami"].identity_sources
        print(f"  [✓] /whoami repéré comme route à identité non vérifiée "
              f"({by_path['/whoami'].identity_sources})")

        # 5. /account ne lit AUCUN cookie dans son propre corps : l'identité
        #    est lue par current_user(), une fonction d'aide qu'elle appelle.
        #    Motif très courant (c'est exactement celui du labo zero-day).
        assert ("cookies", "uid") in by_path["/account"].identity_sources
        print(f"  [✓] /account repéré via l'appel indirect à current_user() "
              f"({by_path['/account'].identity_sources})")

    # 6. une route paramétrée doit devenir une URL réellement requêtable,
    #    quelle que soit la syntaxe (Flask <int:id> OU Express :id).
    assert concrete_path("/tickets/<int:ticket_id>") == "/tickets/1"
    assert concrete_path("/users/<username>/edit") == "/users/1/edit"
    assert concrete_path("/notes/:id") == "/notes/1"
    assert concrete_path("/search") == "/search"
    print("  [✓] concrete_path gère les params de chemin Flask ET Express")

    # 7. ADAPTATEUR EXPRESS (Node/JS) : même pipeline, autre framework.
    #    Prouve que la détection de routes n'est pas figée à Flask. Testé sur
    #    une mini-appli Express en mémoire (pas besoin de Node ni de serveur).
    if langsupport.tree_sitter_available():
        js = (
            'const express = require("express");\n'
            'const app = express();\n'
            '\n'
            'function currentUser(req) {\n'
            '  const uid = req.cookies.uid;\n'               # identité indirecte
            '  return db.get(uid);\n'
            '}\n'
            '\n'
            'app.get("/", (req, res) => {\n'
            '  const u = currentUser(req);\n'                # appelle le helper
            '  res.send(render(u));\n'
            '});\n'
            '\n'
            'app.get("/search", (req, res) => {\n'
            '  const q = req.query.q;\n'                     # param GET
            '  res.send(find(q));\n'
            '});\n'
            '\n'
            'app.post("/login", (req, res) => {\n'
            '  const name = req.body.username;\n'            # param POST
            '  res.send(name);\n'
            '});\n'
        )
        jr = {r.path: r for r in extract_express(js, "app.js")}
        assert set(jr) == {"/", "/search", "/login"}, jr
        assert jr["/search"].methods == {"GET"}
        assert ("args", "q") in jr["/search"].params
        assert jr["/login"].methods == {"POST"}
        assert ("form", "username") in jr["/login"].params
        assert ("GET", "q", "query") in candidate_params(jr["/search"])
        # corps Express -> JSON (pas form)
        assert ("POST", "username", "json") in candidate_params(jr["/login"])
        print(f"  [✓] Express : 3 routes, params GET/POST corrects "
              f"({sorted(jr)})")
        # identité résolue INDIRECTEMENT via currentUser(req) (comme Flask).
        assert ("cookies", "uid") in jr["/"].identity_sources
        assert "/" in {r.path for r in identity_routes(list(jr.values()))}
        print("  [✓] Express : cookie 'uid' repéré via l'appel indirect à "
              "currentUser(req)")

        # handler CROSS-FICHIER : le motif des vraies applis (Juice Shop) —
        # route déclarée dans server.ts, code vulnérable dans routes/login.ts,
        # reliés par un import. On vérifie que la trouvaille dans le fichier
        # handler se mappe à la bonne route AVEC les bons paramètres (lus dans
        # le fichier handler, pas à la ligne du app.post).
        server_js = (
            'import { login } from "./routes/login";\n'
            'import * as verify from "./lib/verify";\n'
            'app.post("/rest/user/login", login());\n'
            'app.get(["/a", "/b"], verify.check());\n'          # chemins en tableau
        )
        login_js = (
            'export function login() {\n'
            '  return (req, res) => {\n'
            '    const email = req.body.email;\n'               # param dans un AUTRE fichier
            '    db.query("SELECT * WHERE email = \'" + email + "\'");\n'
            '  };\n'
            '}\n'
        )
        texts = {"server.ts": server_js, "routes/login.ts": login_js}
        allr = extract_express(server_js, "server.ts") + extract_express(login_js, "routes/login.ts")
        _resolve_cross_file_handlers(allr, texts)
        login_route = next(r for r in allr if r.path == "/rest/user/login")
        assert login_route.handler_file == "routes/login.ts", login_route.handler_file
        assert ("form", "email") in login_route.params, login_route.params
        # une trouvaille à la ligne SQLi du fichier handler -> cette route
        hits = find_routes_for_finding("routes/login.ts", 4, allr)
        assert any(r.path == "/rest/user/login" for r in hits), [r.path for r in hits]
        # chemins en tableau -> deux routes distinctes
        assert {"/a", "/b"} <= {r.path for r in allr}
        print("  [✓] Express cross-fichier : routes/login.ts -> POST /rest/user/login "
              "(params résolus dans le fichier handler) ; chemins en tableau gérés")

        # en-têtes HTTP standard != identité (faux positifs vus sur Juice Shop :
        # /video via Range, passkey-endpoints via Host).
        ident = _express_identity(
            'req.headers.range; req.headers.host; req.get("Referer"); '
            'req.headers["x-user"]; req.cookies.token;')
        assert ("headers", "range") not in ident and ("headers", "host") not in ident
        assert ("headers", "Referer") not in ident
        assert ("headers", "x-user") in ident and ("cookies", "token") in ident
        print("  [✓] identité : en-têtes standard (Range/Host/Referer) exclus, "
              "x-user et cookie token gardés")

        # file server monté via app.use avec param de CHEMIN (motif Juice Shop
        # keyServer/logfileServer/ftp) : doit être extrait ET produire un
        # candidat de type 'path' pour la sonde de traversée.
        mount_js = (
            'app.use("/ftp/:file", serveFiles());\n'
            'app.use(cors());\n'                        # middleware sans chemin -> ignoré
        )
        mr = extract_express(mount_js, "server.ts")
        paths = {r.path for r in mr}
        assert "/ftp/:file" in paths, paths
        assert "cors" not in " ".join(paths)            # pas de fausse route
        ftp = next(r for r in mr if r.path == "/ftp/:file")
        assert path_param_names("/ftp/:file") == ["file"]
        assert ("GET", "file", "path") in candidate_params(ftp), candidate_params(ftp)
        # injection réelle dans le segment, slashs encodés pour viser le handler
        assert path_with_param("/ftp/:file", "file", "..%2fetc%2fpasswd") == "/ftp/..%2fetc%2fpasswd"
        print("  [✓] app.use('/ftp/:file') extrait -> candidat param de CHEMIN "
              "(traversée) ; middleware sans chemin ignoré")
    else:
        print("  [i] tree-sitter absent : adaptateur Express non testé")

    print("\n[self-test] OK — résolution ligne -> route (Flask ET Express).")


def main():
    parser = argparse.ArgumentParser(
        description="Relie les trouvailles du raisonneur B aux routes Flask (partie B -> C)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
