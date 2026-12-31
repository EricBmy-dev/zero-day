"""
Carte des "points d'injection" de la cible.

Un point d'injection = un endroit où l'on peut glisser une entrée utilisateur
(paramètre d'URL, champ de formulaire). Pour l'instant on les décrit à la main
dans une petite "carte". Plus tard, un vrai crawler les découvrira tout seul
en explorant les liens et les formulaires de l'application.

Chaque entrée décrit : où taper (method/path), quel paramètre fuzzer, et les
autres paramètres à laisser fixes.
"""

INJECTION_POINTS = [
    {
        "name": "recherche de membres (paramètre q)",
        "method": "GET",
        "path": "/search",
        "param": "q",
        "fixed": {},
    },
    {
        "name": "connexion (champ username)",
        "method": "POST",
        "path": "/login",
        "param": "username",
        "fixed": {"password": "x"},
    },
    {
        "name": "connexion (champ password)",
        "method": "POST",
        "path": "/login",
        "param": "password",
        "fixed": {"username": "x"},
    },
    {
        "name": "livre d'or (champ content)",
        "method": "POST",
        "path": "/guestbook",
        "param": "content",
        "fixed": {},
    },
]
