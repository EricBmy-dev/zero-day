"""
Relie les trouvailles du raisonneur B (fichier + numéro de ligne dans le
CODE SOURCE) aux routes Flask RUNTIME (méthode HTTP + chemin + paramètre),
pour que le validateur C puisse les transformer en vraies cibles de test —
pas seulement en corroboration textuelle par type de faille.

Avant ce module, validator.py ne pouvait pas faire ce lien et le disait
explicitement dans son code (voir l'ancien commentaire de load_suspects) :
B ne connaît que des numéros de ligne, pas la route Flask qui les exécute.

Méthode : une analyse STATIQUE légère par AST Python (le module `ast` de la
bibliothèque standard — on ne fait que LIRE le code, jamais l'importer ni
l'exécuter) :

  1. repérer chaque fonction décorée par @app.route(...), avec son
     intervalle de lignes [start, end], ses méthodes HTTP et son chemin ;
  2. repérer, dans le corps de chaque route, les noms de templates qu'elle
     rend (render_template / render_template_string) -> ça relie un
     TEMPLATE .html à la ou les route(s) qui l'exécutent ;
  3. repérer, dans ce même corps, les paramètres lus via request.args /
     request.form / request.values.get("...") -> ce sont les candidats à
     attaquer pour la preuve de C.

Une trouvaille de B se résout en route de deux façons :
  - fichier .py   : la ligne tombe dans l'intervalle d'une route.
  - fichier .html : le nom du fichier est un template rendu par une (ou
                    plusieurs) route(s) — une route peut en rendre
                    plusieurs selon les cas (succès / erreur), d'où la
                    liste en retour plutôt qu'une seule route.

Usage :
    python agent/route_linker.py --self-test
"""

import argparse
import ast
import os
import re


PARAM_RE = re.compile(r"request\.(args|form|values)\.get\(\s*[\"'](\w+)[\"']")
TEMPLATE_RE = re.compile(r"render_template(?:_string)?\(\s*[\"']([\w./-]+\.html)[\"']")
IDENTITY_RE = re.compile(r"request\.(cookies|headers)\.get\(\s*[\"']([\w-]+)[\"']")
CALL_RE = re.compile(r"\b([a-zA-Z_]\w*)\s*\(")


class RouteInfo:
    def __init__(self, path, methods, func_name, file, start_line, end_line):
        self.path = path
        self.methods = methods          # ex: {"GET", "POST"}
        self.func_name = func_name
        self.file = file                # chemin relatif, comme dans findings_reasoner.json
        self.start_line = start_line
        self.end_line = end_line
        self.templates = set()          # noms de templates rendus par cette route
        self.params = set()             # {(source, nom)} ex: {("form", "username")}
        self.identity_sources = set()   # {(source, nom)} ex: {("cookies", "uid")}

    def __repr__(self):
        return f"<Route {sorted(self.methods)} {self.path} @{self.file}:{self.start_line}>"


def _decorator_route_info(dec):
    """Extrait (chemin, méthodes) d'un décorateur @app.route(...), ou None
    si ce décorateur n'est pas un @xxx.route(...)."""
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


def build_route_index(source_dir):
    """Construit la liste des routes Flask trouvées sous source_dir : pour
    chacune, son intervalle de lignes, les templates qu'elle rend, et les
    paramètres qu'elle lit."""
    routes = []
    base = os.path.join(source_dir, "..")
    for root, _dirs, names in os.walk(source_dir):
        for name in names:
            if not name.endswith(".py"):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, base)
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            lines = text.splitlines()

            # Passe 1 : TOUTES les fonctions du fichier (route ou non), pour
            # pouvoir suivre un appel vers une fonction d'aide — un motif
            # Flask très courant (ex: current_user() factorisée hors de la
            # route) que les motifs direct_* seuls raterait.
            funcs = {}   # nom -> {body_text, identity_sources, calls}
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                start = node.lineno
                end = getattr(node, "end_lineno", None) or len(lines)
                body_text = "\n".join(lines[start - 1:end])
                funcs[node.name] = {
                    "body_text": body_text,
                    "identity_sources": set(IDENTITY_RE.findall(body_text)),
                    "calls": set(CALL_RE.findall(body_text)) - {node.name},
                }

            def resolve_identity_sources(func_name, depth=4, seen=None):
                """Identités lues directement par cette fonction, PLUS celles
                de toute fonction locale qu'elle appelle (transitivement,
                profondeur bornée pour éviter une récursion pathologique)."""
                seen = seen or set()
                if func_name in seen or func_name not in funcs or depth <= 0:
                    return set()
                seen.add(func_name)
                info = funcs[func_name]
                out = set(info["identity_sources"])
                for called in info["calls"]:
                    out |= resolve_identity_sources(called, depth - 1, seen)
                return out

            # Passe 2 : les routes, avec leur résolution transitive d'identité.
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for dec in node.decorator_list:
                    info = _decorator_route_info(dec)
                    if info is None:
                        continue
                    route_path, methods = info
                    start = node.lineno
                    end = getattr(node, "end_lineno", None) or len(lines)
                    r = RouteInfo(route_path, methods, node.name, rel, start, end)
                    body_text = funcs[node.name]["body_text"]
                    r.templates = set(TEMPLATE_RE.findall(body_text))
                    r.params = {(src, nom) for src, nom in PARAM_RE.findall(body_text)}
                    r.identity_sources = resolve_identity_sources(node.name)
                    routes.append(r)
    return routes


def find_routes_for_finding(file_rel, line, routes):
    """Résout une trouvaille (fichier, ligne) du raisonneur en route(s)
    Flask RUNTIME réellement exécutées."""
    base = os.path.basename(file_rel)
    if file_rel.endswith(".py"):
        return [r for r in routes if r.file == file_rel and r.start_line <= line <= r.end_line]
    if file_rel.endswith(".html"):
        return [r for r in routes if base in r.templates]
    return []


def identity_routes(routes):
    """Routes GET qui lisent une identité depuis un cookie/header NON
    vérifié — cibles candidates pour la preuve générique d'authentification
    cassée (voir probe_broken_auth_route dans validator.py). GET seulement :
    la preuve compare une réponse normale à une réponse avec identité
    forcée, ce qui suppose une requête sans effet de bord."""
    return [r for r in routes if r.identity_sources and "GET" in r.methods]


CONVERTER_RE = re.compile(r"<(?:\w+:)?(\w+)>")


def concrete_path(route_path, default="1"):
    """Remplace les convertisseurs de route Flask (<int:id>, <name>, ...)
    par une valeur générique, pour qu'on puisse RÉELLEMENT requêter la
    route — un chemin comme "/tickets/<int:ticket_id>" envoyé tel quel à
    une URL échoue toujours (404) ; "1" est une estimation raisonnable
    (le premier enregistrement existe presque toujours dans un labo)."""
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

    # 6. une route paramétrée doit devenir une URL réellement requêtable.
    assert concrete_path("/tickets/<int:ticket_id>") == "/tickets/1"
    assert concrete_path("/users/<username>/edit") == "/users/1/edit"
    assert concrete_path("/search") == "/search"
    print("  [✓] concrete_path substitue les convertisseurs Flask par une valeur requêtable")

    print("\n[self-test] OK — la résolution ligne -> route Flask fonctionne.")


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
