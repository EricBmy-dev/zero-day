// CIBLE VULNÉRABLE #3 — NotesBox, un mini carnet de notes partagées (Express/Node).
//
// But : prouver que le moteur zero-day généralise à un AUTRE langage (JavaScript)
// et un AUTRE framework (Express), pas seulement Python/Flask. Mêmes familles de
// failles que target/ et target2/, mais mécanismes propres à l'écosystème Node :
//   - SQLi : concaténation de chaîne JS dans une requête (pas de f-string Python)
//   - XSS  : interpolation brute dans un template literal `...${x}...` renvoyé en
//            HTML (pas de Jinja | safe ni de Markup())
//   - auth cassée : un cookie `uid` est cru sur parole comme identité, sans
//            aucune vérification de signature ni de session
//
// ⚠️  Mêmes règles que les autres cibles : usage pédagogique LOCAL uniquement,
//     jamais sur Internet. Failles volontaires, non signalées par des commentaires.
//
//     node --experimental-sqlite app.js   ->  http://127.0.0.1:8002

const express = require("express");
const cookieParser = require("cookie-parser");
const { DatabaseSync } = require("node:sqlite");
const { execSync } = require("child_process");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());

// --- base en mémoire, peuplée au démarrage -------------------------------
const db = new DatabaseSync(":memory:");
db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT);
  CREATE TABLE notes (id INTEGER PRIMARY KEY, owner INTEGER, title TEXT, body TEXT, private INTEGER);
  INSERT INTO users (id, name, role) VALUES (1, 'Nadia', 'admin'), (2, 'Yassine', 'user');
  INSERT INTO notes (owner, title, body, private) VALUES
    (1, 'Bienvenue', 'Première note publique de démonstration.', 0),
    (2, 'Courses', 'Lait, pain, café.', 0),
    (1, 'Codes admin', 'Note privée : rotation des accès admin prévue lundi.', 1);
`);

// Lue depuis un simple cookie, sans AUCUNE vérification : quiconque pose
// ce cookie est traité comme l'utilisateur correspondant.
function currentUser(req) {
  const uid = req.cookies.uid;
  if (!uid) return null;
  return db.prepare("SELECT * FROM users WHERE id = ?").get(uid);
}

function page(title, inner) {
  return `<!doctype html><html lang="fr"><head><meta charset="utf-8">
    <title>${title} — NotesBox</title></head><body>
    <h1>NotesBox</h1>
    <nav><a href="/">Accueil</a> · <a href="/notes">Notes</a> · <a href="/search">Recherche</a></nav>
    ${inner}</body></html>`;
}

// --- accueil --------------------------------------------------------------
app.get("/", (req, res) => {
  const user = currentUser(req);
  const who = user
    ? `Connecté en tant que <strong>${user.name}</strong> (${user.role}).`
    : "Non connecté : vue publique.";
  res.send(page("Accueil", `<p>${who}</p>`));
});

// --- liste des notes : privées visibles seulement si "connecté" -----------
app.get("/notes", (req, res) => {
  const user = currentUser(req);
  const rows = user
    ? db.prepare("SELECT * FROM notes ORDER BY id").all()
    : db.prepare("SELECT * FROM notes WHERE private = 0 ORDER BY id").all();
  const items = rows
    .map((n) => `<li><a href="/notes/${n.id}">${n.title}</a>${n.private ? " (privée)" : ""}</li>`)
    .join("");
  res.send(page("Notes", `<ul>${items}</ul>`));
});

// --- recherche de notes par titre ----------------------------------------
app.get("/search", (req, res) => {
  const q = req.query.q || "";
  let rows = [];
  if (q) {
    const sql = "SELECT id, title FROM notes WHERE title LIKE '%" + q + "%'";
    try {
      rows = db.prepare(sql).all();
    } catch (e) {
      return res.status(500).send(page("Erreur", `<pre>${e.message}</pre>`));
    }
  }
  const items = rows.map((n) => `<li><a href="/notes/${n.id}">${n.title}</a></li>`).join("");
  const form = `<form method="get" action="/search">
    <input name="q" value="${q}"><button>Chercher</button></form>`;
  res.send(page("Recherche", form + `<ul>${items}</ul>`));
});

// --- une note : affichage + ajout d'un commentaire ------------------------
app.get("/notes/:id", (req, res) => {
  const note = db.prepare("SELECT * FROM notes WHERE id = ?").get(req.params.id);
  if (!note) return res.status(404).send(page("Erreur", "<p>Note introuvable.</p>"));
  const comment = req.query.comment || "";
  res.send(
    page(
      note.title,
      `<h2>${note.title}</h2><p>${note.body}</p>
       <form method="get"><input name="comment" placeholder="aperçu commentaire">
       <button>Aperçu</button></form>
       <div>Aperçu : ${comment}</div>`
    )
  );
});

// --- petit outil "diagnostic" : compte les mots d'une note via le shell ----
// L'entrée est concaténée dans une commande système passée à /bin/sh.
app.get("/tools/wordcount", (req, res) => {
  const text = req.query.text || "";
  try {
    const out = execSync("echo " + text + " | wc -w").toString();
    res.send(page("Word count", `<pre>${out}</pre>`));
  } catch (e) {
    res.send(page("Word count", `<pre>${e.message}</pre>`));
  }
});

app.listen(8002, "127.0.0.1", () => {
  console.log("[target3] NotesBox sur http://127.0.0.1:8002");
});
