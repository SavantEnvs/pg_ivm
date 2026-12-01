UPDATE t1 SET i = i + 1000;
UPDATE t1 SET j = (j + 1) % 5;
DELETE FROM t3 WHERE b = 1;
SELECT * FROM m_cte;
SELECT * FROM m_self;
SELECT * FROM m_sub;
