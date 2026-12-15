-- Principal binding and bounded retention index for import_previews (F-01, F-04).

ALTER TABLE import_previews
    ADD COLUMN IF NOT EXISTS actor TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS import_previews_actor_created_idx
    ON import_previews (actor, created_at);
