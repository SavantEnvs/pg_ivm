SELECT pgivm.refresh_immv($$m_agg$$, false);
INSERT INTO t1 VALUES (600, 0, $$k0$$);
SELECT pgivm.refresh_immv($$m_agg$$, true);
SELECT * FROM m_agg;
