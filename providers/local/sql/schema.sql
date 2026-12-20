-- cbase schema (DESIGN.md "Store"). SQLite, WAL.
--
-- APPLIED AT EVERY START, inside one transaction, by
-- providers/local/src/store/store_sqlite.c: every statement here is
-- idempotent (IF NOT EXISTS, DROP ... IF EXISTS), and the database's PRAGMA
-- user_version is then set to CB_SCHEMA_VERSION (core/src/store/store.h). A database whose user_version is
-- NEWER than the binary's is refused: an old binary must not write to a
-- schema it does not know. The product's own tables follow in the same
-- transaction (store.h cb_store_app sql_schema; foolish: foolish/server/sql/schema.sql).
--
-- PLAIN TABLES (schema 7). Every row is a row: no item records, no key
-- strings. A UUID is its 16 bytes (BLOB); the text form exists only where a
-- person or a client sees it. A table whose primary key is how it is read is
-- WITHOUT ROWID, and an index exists only for a query the code runs. Schema 6
-- kept every row as a DynamoDB-shaped item in one `items` table; SQLite then
-- held no production data, so it is dropped with what a development database
-- had in it (production arrives through cbase-export).

DROP TABLE IF EXISTS items;

-- An account. email is lowercase and unique (the sign-in lookup). username is the name as it is shown,
-- exactly as it was stored (names made before the case rule keep their lower case); username_key is
-- the form two names compare by (core/src/auth/names.h cb_name_key, the one owner) and is unique, so
-- two spellings of one name are refused, a race included (signup answers "name taken"). NULL (no name)
-- may repeat.
-- kept_session: the one session a session_gen bump spared (NULL: none).
CREATE TABLE IF NOT EXISTS users (
    id              BLOB PRIMARY KEY,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    username        TEXT,
    username_key    TEXT,
    created_at      INTEGER NOT NULL,
    last_sign_in_at INTEGER NOT NULL DEFAULT 0,
    session_gen     INTEGER NOT NULL DEFAULT 0,
    kept_session    BLOB
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS users_username_key ON users(username_key);

-- A session; read by id on every refresh. Rows of a user are deleted with the
-- account and, once expired, by the next session_put of the same user.
CREATE TABLE IF NOT EXISTS sessions (
    id         BLOB PRIMARY KEY,
    user_id    BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    gen        INTEGER NOT NULL,
    revoked    INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

-- A refresh token by its SHA-256 (32 bytes). expires_at 0: none.
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash BLOB PRIMARY KEY,
    user_id    BLOB NOT NULL,
    session_id BLOB,
    created_at INTEGER NOT NULL,
    revoked    INTEGER NOT NULL,
    revoked_at INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS refresh_tokens_user ON refresh_tokens(user_id);

-- Failed sign-ins at one email; gone (read as none) at expires_at, an hour
-- after the last write.
CREATE TABLE IF NOT EXISTS signin_fails (
    email        TEXT PRIMARY KEY,
    n            INTEGER NOT NULL,
    last_at      INTEGER NOT NULL,
    locked_until INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
) WITHOUT ROWID;

-- An identity at a provider (core/src/store/store.h cb_identity_row; schema 9): unique by (idp,
-- subject), read so at every provider sign-in, and by user_id when its account is deleted (with it).
-- grant_sealed: the provider's refresh token sealed by the server (core/src/auth/oidc.h), "" none.
CREATE TABLE IF NOT EXISTS identities (
    idp            INTEGER NOT NULL,
    subject        TEXT NOT NULL,
    user_id        BLOB NOT NULL,
    client_id      TEXT NOT NULL,
    email          TEXT NOT NULL,
    email_verified INTEGER NOT NULL,
    private_email  INTEGER NOT NULL,
    grant_sealed   TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    PRIMARY KEY (idp, subject)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS identities_user ON identities(user_id);

-- A one-time key's claim (store.h once_claim; schema 9): a provider token's hash, held until the
-- token could no longer be used. Each claim first sweeps the claims past their time.
CREATE TABLE IF NOT EXISTS once_claims (
    key        BLOB PRIMARY KEY,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS once_claims_expiry ON once_claims(expires_at);

-- THE OAUTH SERVER'S ROWS (core/src/store/store.h cb_oauth_*_row; schema 11). Nothing here is deleted with an
-- account: each table's rows go by their own expires_at, at the next write into the table past it (the
-- sweep runs first in every put), as DynamoDB's TTL takes them. A reader treats a row past its time as gone.
-- A registered client, by its id ("c_" and 22 characters, drawn by the caller). secret_hash: lowercase hex
-- SHA-256, '' for a public client. redirect_uris: the registered URIs, one to a line (none holds a newline).
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id        TEXT PRIMARY KEY,
    secret_hash      TEXT NOT NULL,
    name             TEXT NOT NULL,
    redirect_uris    TEXT NOT NULL,
    application_type INTEGER NOT NULL,
    auth_method      INTEGER NOT NULL,
    refresh_token    INTEGER NOT NULL,
    scope            TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS oauth_clients_expiry ON oauth_clients(expires_at);

-- An authorization code by the SHA-256 of the code (32 bytes). valid_until: usable only before it;
-- expires_at: kept until then so a replay can be seen. session_id: NULL until the exchange binds it.
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash    BLOB PRIMARY KEY,
    client_id    TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    challenge    TEXT NOT NULL,
    resource     TEXT NOT NULL,
    scope        TEXT NOT NULL,
    user_id      BLOB NOT NULL,
    session_id   BLOB,
    created_at   INTEGER NOT NULL,
    valid_until  INTEGER NOT NULL,
    used         INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS oauth_codes_expiry ON oauth_codes(expires_at);

-- What an OAuth session was issued for, by its session id; expires_at is the session's end.
CREATE TABLE IF NOT EXISTS oauth_grants (
    session_id BLOB PRIMARY KEY,
    client_id  TEXT NOT NULL,
    resource   TEXT NOT NULL,
    scope      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS oauth_grants_expiry ON oauth_grants(expires_at);

-- THE OAUTH LOGIN PAGE'S PASSKEYS (core/src/store/store.h cb_passkey_row, cb_passkey_challenge_row; schema 13).
-- A passkey by its credential id (the authenticator's, 1 to 1023 bytes). public_key: the COSE_Key as the
-- authenticator wrote it; alg its COSE algorithm; sign_count the last signature counter seen; backup_eligible and
-- backup_state the BE and BS flags. Deleted with its account (user_delete).
CREATE TABLE IF NOT EXISTS passkeys (
    credential_id   BLOB PRIMARY KEY,
    user_id         BLOB NOT NULL,
    public_key      BLOB NOT NULL,
    alg             INTEGER NOT NULL,
    sign_count      INTEGER NOT NULL,
    backup_eligible INTEGER NOT NULL,
    backup_state    INTEGER NOT NULL,
    fmt             TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    last_used_at    INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);

-- A ceremony's challenge by its SHA-256: single use (taken in the write that reads it) and gone at expires_at, at
-- the next put past it. kind: 1 register, 2 authenticate. bind: the authorization request it was shown for.
-- user_id: the account a registration is for, NULL to authenticate.
CREATE TABLE IF NOT EXISTS passkey_challenges (
    challenge_hash BLOB PRIMARY KEY,
    kind           INTEGER NOT NULL,
    bind           BLOB NOT NULL,
    user_id        BLOB,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS passkey_challenges_expiry ON passkey_challenges(expires_at);

-- SIGN-UP INVITES (core/src/store/store.h invite_put, user_create_with; schema 14). An invite by the SHA-256 of
-- its code (core/src/auth/codes.h), never the code: used once (used_at set in the transaction that makes the
-- account) and good until expires_at. Rows past expires_at go at the next put past them.
CREATE TABLE IF NOT EXISTS invites (
    code_hash  BLOB PRIMARY KEY,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

-- An account's recovery codes by their SHA-256 (keyed by the account too, codes.h), each deleted as it is
-- used. A new set replaces the old one; deleted with the account (user_delete) and by the operator's reset.
CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id    BLOB NOT NULL,
    code_hash  BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, code_hash)
) WITHOUT ROWID;

-- The operator's reset (store.h user_reset): an account here signs in with the one-time password it was given
-- and must choose a new one before anything else (user_recover clears the row). Deleted with the account.
CREATE TABLE IF NOT EXISTS password_resets (
    user_id    BLOB PRIMARY KEY,
    created_at INTEGER NOT NULL
) WITHOUT ROWID;

-- The version of the product's own numbered migrations (cb_store_app sql_migrations), one row once any ran.
CREATE TABLE IF NOT EXISTS cb_app_schema (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);
