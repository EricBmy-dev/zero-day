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
EXPRESS_METHODS = {"get", "post", "put", "delete", "patch", "all"}
# req.query.x / req.body.x / req.query["x"] -> candidats à attaquer.
EXPRESS_PARAM_RE = re.compile(r"req\.(query|body)(?:\.(\w+)|\[['\"](\w+)['\"]\])")
# req.cookies.x / req.headers.x / req.headers["x-user"] / req.signedCookies.x
EXPRESS_IDENTITY_RE = re.compile(
    r"req\.(cookies|headers|signedCookies)(?:\.([\w-]+)|\[['\"]([\w-]+)['\"]\])")
# req.get("X-User") / req.header("X-User") -> toujours un header.
EXPRESS_GET_RE = re.compile(r"req\.(?:get|header)\(\s*['\"]([\w-]+)['\"]")


def _node_text(node, data):
    return data[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _express_params(body_text):
    out = set()
    for src, dot, brk in EXPRESS_PARAM_RE.findall(body_text):
        name = dot or brk
        # query ~ args (GET), body ~ form (POST) : vocabulaire commun au validateur.
        out.add(("args" if src == "query" else "form", name))
    return out


def _express_identity(body_text):
    out = set()
    for src, dot, brk in EXPRESS_IDENTITY_RE.findall(body_text):
        name = dot or brk
        kind = "cookies" if src in ("cookies", "signedCookies") else "headers"
        out.add((kind, name))
    for name in EXPRESS_GET_RE.findall(body_text):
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

    routes = []

    def walk(node):
        if node.type == "call_expression":
            callee = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if (callee and callee.type == "member_expression" and args):
                prop = callee.child_by_field_name("property")
                method = _node_text(prop, data) if prop else ""
                if method in EXPRESS_METHODS:
                    # 1er argument chaîne = chemin ; handler = 1ère fonction.
                    str_args = [c for c in args.children
                                if c.type in ("string", "template_string")]
                    handlers = [c for c in args.children
                                if c.type in ("arrow_function", "function",
                                              "function_expression")]
                    if str_args:
                        raw = _node_text(str_args[0], data)
                        route_path = raw.strip("`'\"")
                        http = {"GET", "POST", "PUT", "DELETE", "PATCH"} \
                            if method == "all" else {method.upper()}
                        start = node.start_point[0] + 1
                        end = node.end_point[0] + 1
                        r = RouteInfo(route_path, http, method, rel, start, end, "express")
                        body_text = _node_text(handlers[0], data) if handlers else _node_text(node, data)
                        r.params = _express_params(body_text)
                        direct = _express_identity(body_text)
                        # résolution transitive : la route appelle peut-être
                        # currentUser(req) qui lit le cookie.
                        called = set(CALL_RE.findall(body_text))
                        trans = set(direct)
                        for fn in called:
                            trans |= _resolve_transitive(fn, funcs)
                        r.identity_sources = trans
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
            routes.extend(extractor(text, rel))

    if saw_express_file and not langsupport.tree_sitter_available():
        print("[route_linker] ⚠️  des fichiers JS/TS sont présents mais "
              "tree-sitter est introuvable : l'extracteur Express est "
              "DÉSACTIVÉ, aucune route JS ne sera détectée. "
              "Installe les dépendances : pip install -r requirements.txt")
    return routes


def find_routes_for_finding(file_rel, line, routes):
    """Résout une trouvaille (fichier, ligne) du raisonneur en route(s)
    RUNTIME réellement exécutées — par intervalle de lignes pour un fichier
    de code, par nom de template pour un .html."""
    base = os.path.basename(file_rel)
    if file_rel.endswith(".html"):
        return [r for r in routes if base in r.templates]
    return [r for r in routes
            if r.file == file_rel and r.start_line <= line <= r.end_line]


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


def candidate_params(route):
    """Noms de paramètres candidats à attaquer pour une route donnée,
    chacun associé à la méthode HTTP qui le transporte RÉELLEMENT (un
    request.form n'a de sens qu'avec POST, request.args qu'avec GET)."""
    out = []
    for src, name in route.params:
        if src == "form" and "POST" in route.methods:
            out.append(("POST", name))
        elif src in ("args", "values") and "GET" in route.methods:
            out.append(("GET", name))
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
        assert ("POST", "username") in params
        print(f"  [✓] L7 de app.py -> {matches[0].path} ({matches[0].methods}), params={params}")

        # 2. trouvaille dans un .html : results.html est rendu par /search.
        results_html = os.path.relpath(os.path.join(source_dir, "templates", "results.html"), tmp)
        matches = find_routes_for_finding(results_html, 1, routes)
        assert len(matches) == 1 and matches[0].path == "/search"
        params = candidate_params(matches[0])
        assert ("GET", "q") in params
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
        assert ("GET", "q") in candidate_params(jr["/search"])
        assert ("POST", "username") in candidate_params(jr["/login"])
        print(f"  [✓] Express : 3 routes, params GET/POST corrects "
              f"({sorted(jr)})")
        # identité résolue INDIRECTEMENT via currentUser(req) (comme Flask).
        assert ("cookies", "uid") in jr["/"].identity_sources
        assert "/" in {r.path for r in identity_routes(list(jr.values()))}
        print("  [✓] Express : cookie 'uid' repéré via l'appel indirect à "
              "currentUser(req)")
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
