SELECT pgivm.create_immv($$mv(x, n)$$, $$SELECT j, count(*) FROM t1 GROUP BY j$$);
INSERT INTO t1 VALUES (99, 1, NULL);
SELECT * FROM mv;
