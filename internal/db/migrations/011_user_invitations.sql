CREATE TABLE user_invitations (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
    email text NOT NULL CHECK (email<>''),
    expires_at timestamptz NOT NULL
);
CREATE INDEX user_invitations_expiry_idx ON user_invitations(expires_at);
