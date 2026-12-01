TRUNCATE t3;
SELECT * FROM m_distinct;
SELECT * FROM m_count;
INSERT INTO t3 SELECT g, g, NULL FROM generate_series(1,5) g;
