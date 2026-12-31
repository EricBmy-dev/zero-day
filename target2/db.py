"""
Petite couche d'accès à la base SQLite.

But pédagogique : garder la logique "base de données" séparée de la logique
"web" (app.py). Ici rien de vulnérable en soi — c'est juste la tuyauterie.
"""

import os
import sqlite3

# La base vit dans ../data/ticketdesk.db (un seul fichier, zéro serveur à installer).
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "..", "data", "ticketdesk.db")
SCHEMA_PATH = os.path.join(BASE_DIR, "schema.sql")


def get_connection():
    """Ouvre une connexion SQLite. row_factory=Row -> on accède aux colonnes par nom."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """(Ré)initialise la base à partir de schema.sql. Appelé au démarrage de l'app."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        schema = f.read()
    conn = get_connection()
    conn.executescript(schema)
    conn.commit()
    conn.close()
    print(f"[db] Base initialisée : {os.path.abspath(DB_PATH)}")
