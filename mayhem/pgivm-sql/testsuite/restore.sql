SELECT pgivm.create_immv($$mr$$, $$SELECT i, j FROM t1$$);
SELECT pgivm.get_restore_immv_commands();
SELECT pgivm.restore_immv($$mr$$, $$SELECT i, j FROM t1 WHERE j > 0$$, true, true);
UPDATE t1 SET j = 0;
SELECT pgivm.refresh_immv($$mr$$, true);
