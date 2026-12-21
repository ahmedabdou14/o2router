-- One fixed pool and one token unit. start_s/end_s and sample times are
-- seconds from the start of the fixture window. Inventory is not inferred
-- from the samples. A NULL delta means that side cannot be compared.
WITH sequence AS (
    SELECT *, lag(n) OVER (PARTITION BY side, run ORDER BY t) AS prev
    FROM samples WHERE unit = :unit
), lifetimes AS (
    SELECT i.side, i.run,
        CASE WHEN min(s.t) = i.start_s AND max(s.t) = i.end_s
                  AND count(s.t) >= 2 AND min(s.n) >= 0
                  AND count(*) FILTER (WHERE s.n < s.prev) = 0
             THEN max(s.n) - min(s.n) END AS delta
    FROM inventory i LEFT JOIN sequence s USING (side, run)
    GROUP BY i.side, i.run, i.start_s, i.end_s
), totals AS (
    SELECT side, CASE WHEN count(delta) = count(*)
         AND NOT EXISTS (SELECT 1 FROM sequence s
             WHERE s.side = l.side AND NOT EXISTS
                 (SELECT 1 FROM inventory i WHERE i.side = s.side AND i.run = s.run))
         THEN sum(delta) END AS n
    FROM lifetimes l GROUP BY side
), uncertainty AS (
    -- One independently observed affected attempt per row. An unknown
    -- contribution invalidates the interval even if all other work is known.
    SELECT CASE WHEN count(low) = count(*) THEN coalesce(sum(low), 0) END AS low,
           CASE WHEN count(high) = count(*) THEN coalesce(sum(high), 0) END AS high
    FROM attempt_bounds WHERE unit = :unit AND start_s < 86400 AND end_s >= 0
)
SELECT (SELECT n FROM totals WHERE side = 'engine'),
       (SELECT n FROM totals WHERE side = 'observed'),
       (SELECT n FROM totals WHERE side = 'billable'),
       (SELECT coalesce(sum(CASE :unit
            WHEN 'prompt' THEN (event ->> '$.data.input_tokens') + (event ->> '$.data.cached_input_tokens')
            WHEN 'generated' THEN event ->> '$.data.output_tokens' END), 0)
        FROM receipts WHERE (event ->> '$.time') >= :start AND (event ->> '$.time') < :end),
       low, high FROM uncertainty;
