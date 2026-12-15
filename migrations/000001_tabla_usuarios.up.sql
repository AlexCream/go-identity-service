CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(100) NOT NULL,

    name VARCHAR(150) NOT NULL,
    country_code CHAR(2) NOT NULL,
    preferred_language VARCHAR(10) NULL,
    birth_year SMALLINT NULL,

    email VARCHAR(254) NOT NULL,
    password_hash TEXT NOT NULL,

    status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',

    email_verified_at TIMESTAMPTZ NULL,
    last_login_at TIMESTAMPTZ NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ NULL,

    CONSTRAINT chk_user_status
        CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DISABLED'))
);

CREATE UNIQUE INDEX uq_users_username_lower
ON users (LOWER(username));

CREATE UNIQUE INDEX uq_users_email_lower
ON users (LOWER(email));
