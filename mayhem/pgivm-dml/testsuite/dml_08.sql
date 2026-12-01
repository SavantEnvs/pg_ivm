INSERT INTO t1 SELECT g + 100, g % 5, NULL FROM generate_series(1, 50) g;
DELETE FROM t1 WHERE i > 120;
UPDATE t2 SET j = j + 1, v = v - 1;
SELECT * FROM m_agg2;
