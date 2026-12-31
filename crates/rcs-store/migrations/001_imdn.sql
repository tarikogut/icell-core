CREATE SCHEMA IF NOT EXISTS icell_rcs;
CREATE TABLE IF NOT EXISTS icell_rcs.messages (
 session_id text NOT NULL CHECK(octet_length(session_id) BETWEEN 1 AND 128),
 message_id text NOT NULL CHECK(octet_length(message_id) BETWEEN 4 AND 64),
 sender text NOT NULL CHECK(octet_length(sender) BETWEEN 1 AND 255),
 recipient text NOT NULL CHECK(octet_length(recipient) BETWEEN 1 AND 255),
 sent_datetime text NOT NULL CHECK(octet_length(sent_datetime)=20),
 text_body text NOT NULL CHECK(octet_length(text_body) BETWEEN 1 AND 1024),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','delivered','failed')),
 receipt_id text,
 receipt_datetime text,
 PRIMARY KEY(session_id,message_id),
 UNIQUE(session_id,receipt_id),
 CHECK((status='pending')=(receipt_id IS NULL)),
 CHECK((receipt_id IS NULL)=(receipt_datetime IS NULL))
);
