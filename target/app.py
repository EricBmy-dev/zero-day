"""
CIBLE VULNÉRABLE — application web de démonstration.

C'est un petit réseau social fictif ("MiniSocial") qui tourne EN LOCAL
uniquement. Il sert de terrain d'entraînement pour l'agent chercheur.

    >>> python target/app.py
    -> http://127.0.0.1:5000

⚠️  Cette application contient des failles VOLONTAIRES. Ne jamais l'exposer
    sur Internet, ne jamais déployer ce code en production.

Note pour le projet : le code est écrit comme le ferait un développeur
pressé / débutant. Les failles ne sont PAS signalées par des commentaires,
c'est le rôle de l'agent de les découvrir.
"""

from flask import (
    Flask, request, render_template, render_template_string,
    redirect, make_response, g
)
import db

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Gestion de la connexion DB (ouverte par requête, fermée à la fin).
# ---------------------------------------------------------------------------
@app.before_request
def _open_db():
    g.conn = db.get_connection()


@app.teardown_request
def _close_db(exc):
    conn = getattr(g, "conn", None)
    if conn is not None:
        conn.close()


def current_user():
    """Retourne l'utilisateur 'connecté' d'après le cookie, ou None."""
    uid = request.cookies.get("uid")
    if not uid:
        return None
    row = g.conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    return row


# ---------------------------------------------------------------------------
# Page d'accueil
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    user = current_user()
    return render_template("index.html", user=user)


# ---------------------------------------------------------------------------
# Connexion
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        query = (
            "SELECT * FROM users WHERE username = '"
            + username + "' AND password = '" + password + "'"
        )
        try:
            row = g.conn.execute(query).fetchone()
        except Exception as e:
            # L'appli affiche l'erreur technique telle quelle (mauvaise pratique).
            return render_template("error.html", message=str(e)), 500

        if row:
            resp = make_response(redirect("/account"))
            resp.set_cookie("uid", str(row["id"]))
            return resp
        error = "Identifiants invalides."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    resp = make_response(redirect("/"))
    resp.delete_cookie("uid")
    return resp


# ---------------------------------------------------------------------------
# Espace compte
# ---------------------------------------------------------------------------
@app.route("/account")
def account():
    user = current_user()
    if user is None:
        return redirect("/login")
    return render_template("account.html", user=user)


# ---------------------------------------------------------------------------
# Recherche de membres
# ---------------------------------------------------------------------------
@app.route("/search")
def search():
    q = request.args.get("q", "")
    results = []
    if q:
        sql = "SELECT username, email FROM users WHERE username LIKE '%" + q + "%'"
        try:
            results = g.conn.execute(sql).fetchall()
        except Exception as e:
            return render_template("error.html", message=str(e)), 500

    # Le terme recherché est réaffiché à l'utilisateur.
    page = """
    {% extends "base.html" %}
    {% block body %}
      <h2>Recherche de membres</h2>
      <form method="get" action="/search">
        <input name="q" placeholder="nom d'utilisateur" value="">
        <button>Chercher</button>
      </form>
      <p>Résultats pour : """ + q + """</p>
      <ul>
      {% for r in results %}
        <li>{{ r['username'] }} — {{ r['email'] }}</li>
      {% endfor %}
      </ul>
    {% endblock %}
    """
    return render_template_string(page, results=results)


# ---------------------------------------------------------------------------
# Livre d'or
# ---------------------------------------------------------------------------
@app.route("/guestbook", methods=["GET", "POST"])
def guestbook():
    user = current_user()
    if request.method == "POST":
        author = user["username"] if user else "anonyme"
        content = request.form.get("content", "")
        g.conn.execute(
            "INSERT INTO messages (author, content) VALUES (?, ?)",
            (author, content),
        )
        g.conn.commit()
        return redirect("/guestbook")

    messages = g.conn.execute("SELECT * FROM messages ORDER BY id DESC").fetchall()
    return render_template("guestbook.html", messages=messages, user=user)


if __name__ == "__main__":
    db.init_db()
    # host=127.0.0.1 : accessible UNIQUEMENT depuis ta machine. Jamais 0.0.0.0.
    app.run(host="127.0.0.1", port=5000, debug=False)
