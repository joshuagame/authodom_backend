CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE user_status AS ENUM (
    'provisioning',
    'active',
    'disabled',
    'provisioning_failed'
);

CREATE TABLE roles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name citext NOT NULL UNIQUE,
    description text,
    is_system boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT roles_name_not_blank CHECK (btrim(name::text) <> '')
);

CREATE TABLE permissions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    code citext NOT NULL UNIQUE,
    description text,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT permissions_code_format CHECK (
        code::text ~ '^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$'
    )
);

CREATE TABLE role_permissions (
    role_id uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id uuid NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer text NOT NULL,
    subject text NOT NULL,
    email citext,
    display_name text,
    status user_status NOT NULL DEFAULT 'provisioning',
    role_id uuid NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz,
    CONSTRAINT users_external_identity_unique UNIQUE (issuer, subject),
    CONSTRAINT users_issuer_not_blank CHECK (btrim(issuer) <> ''),
    CONSTRAINT users_subject_not_blank CHECK (btrim(subject) <> ''),
    CONSTRAINT users_version_positive CHECK (version > 0)
);

CREATE INDEX users_role_id_idx ON users(role_id);
CREATE INDEX users_status_idx ON users(status);
CREATE INDEX users_email_idx ON users(email);

CREATE TABLE oidc_login_transactions (
    state_hash char(64) PRIMARY KEY,
    nonce_ciphertext bytea NOT NULL,
    pkce_verifier_ciphertext bytea NOT NULL,
    redirect_path text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CONSTRAINT oidc_login_transactions_state_hash_format CHECK (
        state_hash ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT oidc_login_transactions_redirect_relative CHECK (
        redirect_path LIKE '/%' AND redirect_path NOT LIKE '//%'
    ),
    CONSTRAINT oidc_login_transactions_expiry_order CHECK (expires_at > created_at)
);

CREATE INDEX oidc_login_transactions_expiry_idx
    ON oidc_login_transactions(expires_at);

CREATE TABLE auth_sessions (
    session_id_hash char(64) PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer text NOT NULL,
    subject text NOT NULL,
    access_token_ciphertext bytea,
    refresh_token_ciphertext bytea,
    id_token_ciphertext bytea,
    access_token_expires_at timestamptz,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    version bigint NOT NULL DEFAULT 1,
    CONSTRAINT auth_sessions_id_hash_format CHECK (
        session_id_hash ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT auth_sessions_expiry_order CHECK (
        idle_expires_at <= absolute_expires_at
    ),
    CONSTRAINT auth_sessions_version_positive CHECK (version > 0)
);

CREATE INDEX auth_sessions_user_id_idx ON auth_sessions(user_id);
CREATE INDEX auth_sessions_expiry_idx
    ON auth_sessions(absolute_expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id text,
    outcome text NOT NULL,
    request_id uuid,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_events_action_not_blank CHECK (btrim(action) <> ''),
    CONSTRAINT audit_events_resource_type_not_blank CHECK (btrim(resource_type) <> ''),
    CONSTRAINT audit_events_outcome CHECK (outcome IN ('success', 'failure', 'denied'))
);

CREATE INDEX audit_events_actor_idx ON audit_events(actor_user_id, created_at DESC);
CREATE INDEX audit_events_resource_idx
    ON audit_events(resource_type, resource_id, created_at DESC);

CREATE TABLE idempotency_keys (
    scope text NOT NULL,
    key text NOT NULL,
    request_hash char(64) NOT NULL,
    state text NOT NULL,
    response_status smallint,
    response_body jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (scope, key),
    CONSTRAINT idempotency_keys_request_hash_format CHECK (
        request_hash ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT idempotency_keys_state CHECK (
        state IN ('processing', 'completed', 'failed')
    ),
    CONSTRAINT idempotency_keys_expiry_order CHECK (expires_at > created_at)
);

CREATE INDEX idempotency_keys_expiry_idx ON idempotency_keys(expires_at);

CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER roles_set_updated_at
BEFORE UPDATE ON roles
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER users_set_updated_at
BEFORE UPDATE ON users
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();
