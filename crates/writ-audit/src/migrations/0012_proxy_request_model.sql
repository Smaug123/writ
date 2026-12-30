-- Record which model each proxied request asked for.
--
-- The broker takes the name from the request body. A session can use more than one
-- model. For example, Claude Code uses a smaller model for some of its own requests.
--
-- This is NULL if the request didn't name a model or was denied, and in rows that were
-- written before this migration.
--
-- The CHECK accepts the same names as `ModelId::try_new`. It compares the length in
-- bytes with `length(model)` to reject NUL characters, because `length` and GLOB both
-- stop at the first one.
ALTER TABLE claude_proxy_request ADD COLUMN model TEXT
CHECK (model IS NULL OR (
    typeof(model) = 'text'
    AND length(cast(model AS BLOB)) = length(model)
    AND length(model) BETWEEN 1 AND 128
    AND model NOT GLOB '*[^-A-Za-z0-9._:/@]*'
));
ALTER TABLE openai_proxy_request ADD COLUMN model TEXT
CHECK (model IS NULL OR (
    typeof(model) = 'text'
    AND length(cast(model AS BLOB)) = length(model)
    AND length(model) BETWEEN 1 AND 128
    AND model NOT GLOB '*[^-A-Za-z0-9._:/@]*'
));
