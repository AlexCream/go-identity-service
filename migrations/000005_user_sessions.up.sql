CREATE TABLE user_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,

    refresh_token_hash TEXT NOT NULL,
    user_agent VARCHAR(512) NULL,

    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,

    CONSTRAINT fk_user_sessions_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE,

    CONSTRAINT uq_user_sessions_refresh_token_hash
        UNIQUE (refresh_token_hash)
);

CREATE INDEX idx_user_sessions_user_id
ON user_sessions (user_id);
