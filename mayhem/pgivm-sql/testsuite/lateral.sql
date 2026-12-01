SELECT pgivm.create_immv($$ml$$, $$SELECT t1.i, s.b FROM t1, LATERAL (SELECT b FROM t3 WHERE t3.a = t1.j) s$$);
CREATE UNIQUE INDEX ON ml (i);
DELETE FROM t3;
