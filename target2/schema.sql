-- Schéma de TicketDesk : un mini service de support interne.
-- Des agents (le personnel support), des tickets (certains publics, certains
-- internes) et leurs réponses.

DROP TABLE IF EXISTS agents;
DROP TABLE IF EXISTS tickets;
DROP TABLE IF EXISTS replies;

CREATE TABLE agents (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    name  TEXT NOT NULL,
    role  TEXT NOT NULL DEFAULT 'support'
);

CREATE TABLE tickets (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    subject TEXT NOT NULL,
    body    TEXT NOT NULL,
    public  INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE replies (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id  INTEGER NOT NULL,
    author     TEXT NOT NULL,
    body       TEXT NOT NULL
);

INSERT INTO agents (name, role) VALUES
    ('Nadia',   'admin'),
    ('Yassine', 'support');

INSERT INTO tickets (subject, body, public) VALUES
    ('Mot de passe oublié',    'Je n''arrive plus à me connecter à mon compte.', 1),
    ('Facture en double',      'J''ai été facturé deux fois ce mois-ci.',        1),
    ('Accès admin bloqué',     'Ticket interne : procédure de reset du compte admin, voir note jointe.', 0);

INSERT INTO replies (ticket_id, author, body) VALUES
    (1, 'Yassine', 'Bonjour, pouvez-vous essayer de réinitialiser votre mot de passe ?'),
    (2, 'Nadia',   'Remboursement en cours, désolée pour la gêne.');
