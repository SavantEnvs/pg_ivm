CREATE TABLE b (x int, y int);
SELECT pgivm.create_immv($$mb$$, $$SELECT x, sum(y) FROM b GROUP BY x$$);
INSERT INTO b VALUES (1,1),(1,2),(2,3);
UPDATE b SET y = y * 2;
DROP TABLE b CASCADE;
