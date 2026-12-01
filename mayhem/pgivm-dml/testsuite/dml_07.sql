SELECT pgivm.get_immv_def($$m_cte$$::regclass);
SELECT * FROM pgivm.pg_ivm_immv;
DROP TABLE m_join;
INSERT INTO t2 VALUES (900, 1, 1);
