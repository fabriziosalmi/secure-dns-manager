-- New managed zones are drafts until apex NS records have been configured.
ALTER TABLE zones ALTER COLUMN active SET DEFAULT FALSE;
