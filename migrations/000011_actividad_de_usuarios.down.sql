DROP INDEX IF EXISTS idx_users_created_at;
DROP TRIGGER IF EXISTS trg_user_sessions_activity ON user_sessions;
DROP FUNCTION IF EXISTS record_user_activity();
DROP TABLE IF EXISTS user_activity_days;
