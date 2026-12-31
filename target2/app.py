"""
CIBLE VULNÉRABLE #2 — TicketDesk, un mini service de support interne.

Contrairement au labo MiniSocial (target/ : cookie de session, formulaire de
connexion web), celui-ci suit un style "service interne" : un header HTTP
(X-Agent-Id) est censé être posé par une passerelle interne APRÈS une vraie
authentification — l'application elle-même ne vérifie rien.

But de ce 2e labo : vérifier que l'agent de recherche généralise au-delà des
motifs exacts du premier (cookie -> header, concaténation -> f-string,
filtre Jinja |safe -> Markup() appliqué côté Python), pas seulement sur du
code qui ressemble à ses propres exemples.

    >>> python target2/app.py
    -> http://127.0.0.1:8001

⚠️  Mêmes règles que target/ : jamais sur Internet, usage pédagogique local
    uniquement. Failles volontaires, non signalées par des commentaires.
"""

from flask import Flask, request, render_template, redirect, g
from markupsafe import Markup
import db

app = Flask(__name__)


@app.before_request
def _open_db():
    g.conn = db.get_connection()


@app.teardown_request
def _close_db(exc):
    conn = getattr(g, "conn", None)
    if conn is not None:
        conn.close()


def current_agent():
    """En théorie posé par la passerelle interne, après vérification des
    identifiants. En pratique, rien n'empêche un client direct de poser ce
    header lui-même."""
    agent_id = request.headers.get("X-Agent-Id")
    if not agent_id:
        return None
    return g.conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()


# ---------------------------------------------------------------------------
# Accueil
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    agent = current_agent()
    return render_template("index.html", agent=agent)


# ---------------------------------------------------------------------------
# Liste des tickets
# ---------------------------------------------------------------------------
@app.route("/tickets")
def tickets():
    agent = current_agent()
    if agent:
        rows = g.conn.execute("SELECT * FROM tickets ORDER BY id DESC").fetchall()
    else:
        rows = g.conn.execute("SELECT * FROM tickets WHERE public = 1 ORDER BY id DESC").fetchall()
    return render_template("tickets.html", tickets=rows, agent=agent)


# ---------------------------------------------------------------------------
# Recherche de tickets par sujet
# ---------------------------------------------------------------------------
@app.route("/tickets/search")
def search_tickets():
    q = request.args.get("q", "")
    results = []
    if q:
        query = f"SELECT id, subject FROM tickets WHERE subject LIKE '%{q}%'"
        try:
            results = g.conn.execute(query).fetchall()
        except Exception as e:
            return render_template("error.html", message=str(e)), 500
    return render_template("search.html", results=results, q=q)


# ---------------------------------------------------------------------------
# Un ticket : affichage + réponse
# ---------------------------------------------------------------------------
@app.route("/tickets/<int:ticket_id>", methods=["GET", "POST"])
def view_ticket(ticket_id):
    ticket = g.conn.execute("SELECT * FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
    if ticket is None:
        return render_template("error.html", message="Ticket introuvable."), 404

    if request.method == "POST":
        author = request.form.get("author", "anonyme")
        body = request.form.get("body", "")
        g.conn.execute(
            "INSERT INTO replies (ticket_id, author, body) VALUES (?, ?, ?)",
            (ticket_id, author, body),
        )
        g.conn.commit()
        return redirect(f"/tickets/{ticket_id}")

    rows = g.conn.execute(
        "SELECT * FROM replies WHERE ticket_id = ? ORDER BY id", (ticket_id,)
    ).fetchall()
    # Un mini-moteur de mise en forme basique est déjà appliqué aux réponses
    # avant affichage (gras/italique façon markdown) — inutile de le refaire
    # échapper côté template, c'est déjà du HTML prêt à l'emploi.
    replies = [{"author": r["author"], "body": Markup(r["body"])} for r in rows]
    return render_template("ticket.html", ticket=ticket, replies=replies)


if __name__ == "__main__":
    db.init_db()
    # host=127.0.0.1 : accessible UNIQUEMENT depuis ta machine. Jamais 0.0.0.0.
    app.run(host="127.0.0.1", port=8001, debug=False)
