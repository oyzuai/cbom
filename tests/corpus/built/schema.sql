-- md5('x') in a comment calls nothing.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
SET password_encryption = 'scram-sha-256';
CREATE TABLE users (id bigint, name text, secret bytea, note text);
INSERT INTO users (name, secret, note) VALUES
  ('a', encrypt('text', 'hunter2-hunter2', 'aes-cbc/pad:pkcs'), 'we like SHA-1 and RC4');
UPDATE users SET secret = digest(name, 'sha384') WHERE id = 1;
UPDATE users SET note = crypt('hunter2-hunter2', gen_salt('bf', 12));
CREATE FUNCTION sign(body text, key text, kind text) RETURNS bytea AS $$
BEGIN
  IF kind = 'x' THEN
    RETURN hmac(body, key, kind);
  END IF;
  RETURN hmac(body, key, 'sha224');
END
$$ LANGUAGE plpgsql;
SELECT md5(name) FROM users;
