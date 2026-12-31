-- Schéma de la base de données de la cible.
-- Une mini-application "communautaire" : des comptes utilisateurs,
-- une recherche de membres, et un livre d'or (guestbook).

DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS messages;

CREATE TABLE users (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    email    TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE messages (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    author  TEXT NOT NULL,
    content TEXT NOT NULL
);

-- Quelques comptes de départ.
INSERT INTO users (username, password, email, is_admin) VALUES
    ('admin',  'S3cr3t_Adm1n_2024', 'admin@lab.local',  1),
    ('alice',  'password123',        'alice@lab.local',  0),
    ('bob',    'qwerty',             'bob@lab.local',    0),
    ('charlie','letmein',            'charlie@lab.local',0);

INSERT INTO messages (author, content) VALUES
    ('alice', 'Salut tout le monde, super communauté !'),
    ('bob',   'Quelqu''un connait un bon tuto Python ?');
