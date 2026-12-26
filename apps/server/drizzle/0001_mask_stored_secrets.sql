-- Written by hand: only data changes. The scanner now masks secrets before it reports anything, but findings stored
-- earlier hold what it saw: the start of a public .env, for one. Open ones are replaced by the next check, fixed ones
-- never are. What was seen goes, from the evidence and from the texts it was put into; the longest first, since one
-- can start like another.
UPDATE `findings` SET `details` = (
  WITH RECURSIVE
    seen AS (
      SELECT row_number() OVER (ORDER BY length(atom) DESC) AS n, fullkey AS path, atom AS value
      FROM json_tree(`findings`.`details`, '$.evidence')
      WHERE key IN ('BodyPreview', 'Context', 'Raw') AND type = 'text' AND atom <> ''
    ),
    cleaned(n, details) AS (
      SELECT 0, `findings`.`details`
      UNION ALL
      SELECT s.n, json_replace(
        json_set(c.details, s.path, '[removed: it may have held secrets]'),
        '$.message', CASE WHEN length(s.value) < 4 THEN json_extract(c.details, '$.message') ELSE replace(json_extract(c.details, '$.message'), s.value, '[removed: it may have held secrets]') END,
        '$.why', CASE WHEN length(s.value) < 4 THEN json_extract(c.details, '$.why') ELSE replace(json_extract(c.details, '$.why'), s.value, '[removed: it may have held secrets]') END,
        '$.fix', CASE WHEN length(s.value) < 4 THEN json_extract(c.details, '$.fix') ELSE replace(json_extract(c.details, '$.fix'), s.value, '[removed: it may have held secrets]') END,
        '$.aiPrompt', CASE WHEN length(s.value) < 4 THEN json_extract(c.details, '$.aiPrompt') ELSE replace(json_extract(c.details, '$.aiPrompt'), s.value, '[removed: it may have held secrets]') END
      )
      FROM cleaned c JOIN seen s ON s.n = c.n + 1
    )
  SELECT details FROM cleaned ORDER BY n DESC LIMIT 1
)
WHERE `tool` LIKE 'spar-scan:%' AND json_valid(`details`) AND EXISTS (
  SELECT 1 FROM json_tree(`findings`.`details`, '$.evidence')
  WHERE key IN ('BodyPreview', 'Context', 'Raw') AND type = 'text' AND atom <> ''
);
--> statement-breakpoint
-- Pentests kept what templates extracted, which for some is a password. Which ones is no longer known, so only the
-- harmless kind stays: names and versions, on results that are for information.
UPDATE `pentests` SET `results` = (
  SELECT json_group_array(json_replace(r.value,
    '$.found', json(CASE WHEN json_extract(r.value, '$.severity') IN ('critical', 'high', 'medium') THEN '[]'
      ELSE (SELECT json_group_array(f.value) FROM json_each(r.value, '$.found') f WHERE f.value NOT LIKE '%=%' AND f.value NOT LIKE '%:%') END),
    '$.request', CASE WHEN (json_extract(r.value, '$.request') LIKE '%token=%' OR json_extract(r.value, '$.request') LIKE '%key=%' OR json_extract(r.value, '$.request') LIKE '%pass=%' OR json_extract(r.value, '$.request') LIKE '%passwd=%' OR json_extract(r.value, '$.request') LIKE '%password=%' OR json_extract(r.value, '$.request') LIKE '%pwd=%' OR json_extract(r.value, '$.request') LIKE '%secret=%' OR json_extract(r.value, '$.request') LIKE '%session=%' OR json_extract(r.value, '$.request') LIKE '%auth=%' OR json_extract(r.value, '$.request') LIKE '%signature=%' OR json_extract(r.value, '$.request') LIKE '%authorization:%' OR json_extract(r.value, '$.request') LIKE '%cookie:%') THEN NULL
      ELSE json_extract(r.value, '$.request') END,
    '$.at', CASE WHEN (json_extract(r.value, '$.at') LIKE '%token=%' OR json_extract(r.value, '$.at') LIKE '%key=%' OR json_extract(r.value, '$.at') LIKE '%pass=%' OR json_extract(r.value, '$.at') LIKE '%passwd=%' OR json_extract(r.value, '$.at') LIKE '%password=%' OR json_extract(r.value, '$.at') LIKE '%pwd=%' OR json_extract(r.value, '$.at') LIKE '%secret=%' OR json_extract(r.value, '$.at') LIKE '%session=%' OR json_extract(r.value, '$.at') LIKE '%auth=%' OR json_extract(r.value, '$.at') LIKE '%signature=%') THEN substr(json_extract(r.value, '$.at'), 1, instr(json_extract(r.value, '$.at') || '?', '?') - 1)
      ELSE json_extract(r.value, '$.at') END
  )) FROM json_each(`pentests`.`results`) r
)
WHERE json_valid(`results`) AND json_type(`results`) = 'array';
--> statement-breakpoint
UPDATE `findings` SET `details` = json_replace(`details`, '$.foundAt', substr(json_extract(`details`, '$.foundAt'), 1, instr(json_extract(`details`, '$.foundAt') || '?', '?') - 1))
WHERE `tool` = 'nuclei' AND json_valid(`details`) AND (json_extract(`details`, '$.foundAt') LIKE '%token=%' OR json_extract(`details`, '$.foundAt') LIKE '%key=%' OR json_extract(`details`, '$.foundAt') LIKE '%pass=%' OR json_extract(`details`, '$.foundAt') LIKE '%passwd=%' OR json_extract(`details`, '$.foundAt') LIKE '%password=%' OR json_extract(`details`, '$.foundAt') LIKE '%pwd=%' OR json_extract(`details`, '$.foundAt') LIKE '%secret=%' OR json_extract(`details`, '$.foundAt') LIKE '%session=%' OR json_extract(`details`, '$.foundAt') LIKE '%auth=%' OR json_extract(`details`, '$.foundAt') LIKE '%signature=%');
