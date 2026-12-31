"""
Support MULTI-LANGAGE pour le découpage du code (cerveau B).

Le découpage par fonction évite de diluer deux failles proches dans un même
bloc (voir reasoner.iter_py_chunks). La version d'origine utilisait le module
`ast` de Python : elle ne marchait donc QUE sur du Python.

Ici on s'appuie sur tree-sitter, qui fournit un arbre syntaxique pour ~165
langages avec la MÊME API. Le découpage par fonction se généralise alors
presque trivialement : il suffit, par langage, de connaître les types de
nœuds qui représentent une fonction/méthode (« callable »). Tout le reste
(regrouper les fonctions proches, ne jamais couper une fonction en deux) est
identique quel que soit le langage.

Ce module NE détecte PAS les routes web : ça, c'est spécifique au framework
(Flask, Express, Spring…), pas au langage, et vit dans route_linker.py.

Si tree-sitter n'est pas installé, ou si le langage n'est pas reconnu, les
fonctions ci-dessous renvoient None : l'appelant retombe alors proprement sur
le découpage par fenêtre de lignes, sans planter.
"""

import os

try:
    from tree_sitter import Parser
    from tree_sitter_language_pack import get_language
    _TS_AVAILABLE = True
except Exception:   # pragma: no cover - dépend de l'environnement
    _TS_AVAILABLE = False


# Extension de fichier -> nom de langage tree-sitter.
EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".php": "php",
    ".go": "go",
    ".java": "java",
    ".rb": "ruby",
    ".rs": "rust",
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".cs": "csharp",
}

# Types de nœuds tree-sitter qui représentent un « callable » (fonction,
# méthode, closure nommée), PAR langage. On exclut volontairement les classes :
# une classe est un conteneur, pas une unité à analyser — on veut que CHAQUE
# méthode d'une classe devienne son propre bloc, pas toute la classe d'un coup.
FUNCTION_NODES = {
    "python": {"function_definition"},
    "javascript": {"function_declaration", "generator_function_declaration",
                   "method_definition", "arrow_function", "function"},
    "typescript": {"function_declaration", "generator_function_declaration",
                   "method_definition", "arrow_function", "function"},
    "tsx": {"function_declaration", "generator_function_declaration",
            "method_definition", "arrow_function", "function"},
    "php": {"function_definition", "method_declaration"},
    "go": {"function_declaration", "method_declaration"},
    "java": {"method_declaration", "constructor_declaration"},
    "ruby": {"method", "singleton_method"},
    "rust": {"function_item"},
    "c": {"function_definition"},
    "cpp": {"function_definition"},
    "csharp": {"method_declaration", "constructor_declaration",
               "local_function_statement"},
}


def lang_for_path(path):
    """Nom de langage tree-sitter pour ce fichier, ou None si inconnu."""
    return EXT_TO_LANG.get(os.path.splitext(path)[1].lower())


def parse(source_text, lang):
    """(nœud racine, octets source) de l'arbre tree-sitter, ou None si
    tree-sitter est absent, le langage inconnu, ou le code ne parse pas.
    Les octets source permettent de récupérer le texte exact d'un nœud via
    node.start_byte:node.end_byte. Partagé par le découpage (reasoner) et la
    détection de routes (route_linker)."""
    if not _TS_AVAILABLE:
        return None
    try:
        data = source_text.encode("utf-8", errors="replace")
        tree = Parser(get_language(lang)).parse(data)
        return tree.root_node, data
    except Exception:
        return None


def tree_sitter_available():
    return _TS_AVAILABLE


def function_ranges(source_text, lang):
    """Lignes (début, fin), 1-based inclusives, de chaque fonction/méthode
    « callable » la plus externe du code, dans l'ordre.

    « La plus externe » : une méthode dans une classe est gardée (la classe
    n'est pas un callable), mais une closure imbriquée dans une fonction est
    absorbée par sa fonction parente — exactement comme on veut pour le
    découpage (un bloc = une unité de code autonome).

    Renvoie None si tree-sitter est absent, le langage inconnu, le code ne
    parse pas, ou aucune fonction n'est trouvée — l'appelant retombe alors sur
    le découpage par fenêtre de lignes.
    """
    if not _TS_AVAILABLE or lang not in FUNCTION_NODES:
        return None
    wanted = FUNCTION_NODES[lang]
    try:
        parser = Parser(get_language(lang))
        tree = parser.parse(source_text.encode("utf-8", errors="replace"))
    except Exception:
        return None

    ranges = []

    def walk(node, inside_callable):
        is_callable = node.type in wanted
        # On ne garde que le callable le PLUS EXTERNE : dès qu'on est entré
        # dans un callable, on ne ré-enregistre pas ceux qui sont dedans.
        if is_callable and not inside_callable:
            ranges.append((node.start_point[0] + 1, node.end_point[0] + 1))
        child_inside = inside_callable or is_callable
        for child in node.children:
            walk(child, child_inside)

    walk(tree.root_node, False)
    return sorted(ranges) or None


# ---------------------------------------------------------------------------
# Auto-test SANS Ollama ni réseau : vérifie le découpage sur plusieurs langages
# ---------------------------------------------------------------------------
def self_test():
    if not _TS_AVAILABLE:
        print("[langsupport] tree-sitter absent : découpage multi-langage "
              "désactivé (fallback fenêtre de lignes). Rien à tester.")
        return

    cases = {
        "demo.py": ("python",
                    "def a():\n    x = 1\n    return x\n\n"
                    "class K:\n    def m(self):\n        return 2\n"),
        "demo.js": ("javascript",
                    "function a() {\n  return 1;\n}\n\n"
                    "const b = (x) => {\n  return x;\n};\n"),
        "demo.go": ("go",
                    "package main\n\nfunc a() int {\n  return 1\n}\n\n"
                    "func b() int {\n  return 2\n}\n"),
        "demo.php": ("php",
                     "<?php\nfunction a() {\n  return 1;\n}\n\n"
                     "function b() {\n  return 2;\n}\n"),
    }
    for fname, (lang, code) in cases.items():
        assert lang_for_path(fname) == lang, fname
        ranges = function_ranges(code, lang)
        assert ranges and len(ranges) >= 2, (fname, ranges)
        # les plages ne doivent pas se chevaucher (fonctions distinctes)
        for (s1, e1), (s2, e2) in zip(ranges, ranges[1:]):
            assert e1 < s2, (fname, ranges)
        print(f"  [✓] {fname:10} ({lang}) -> {len(ranges)} fonctions {ranges}")

    # langage inconnu / fichier non-code -> None (fallback propre)
    assert function_ranges("whatever", "cobol") is None
    assert lang_for_path("page.html") is None
    print("  [✓] langage inconnu et .html -> None (fallback fenêtre de lignes)")

    print("\n[langsupport] OK — découpage par fonction multi-langage fonctionnel.")


if __name__ == "__main__":
    self_test()
