#!/bin/bash
set -euo pipefail
umask 077
mkdir -m 700 /tmp/f63sock
initdb -D /tmp/f63data -A trust --no-locale --encoding=UTF8 > /tmp/f63-init.log
pg_ctl -D /tmp/f63data -l /tmp/f63-pg.log -o "-c listen_addresses='' -c unix_socket_directories=/tmp/f63sock -c unix_socket_permissions=0700 -c fsync=on -c full_page_writes=on -c synchronous_commit=on" -w start
trap 'pg_ctl -D /tmp/f63data -m immediate -w stop >/dev/null' EXIT
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres -f docs/postgresql_contract.sql
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres <<'SQL'
CREATE ROLE f63_adapter LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
CREATE ROLE f63_outsider LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
GRANT USAGE ON SCHEMA f63_candidate TO f63_adapter;
GRANT SELECT ON f63_candidate.head,f63_candidate.event TO f63_adapter;
GRANT INSERT ON f63_candidate.event TO f63_adapter;
GRANT UPDATE(revision,digest) ON f63_candidate.head TO f63_adapter;
SQL
python3 -c 'import socket; assert all(n=="lo" for _,n in socket.if_nameindex())'
python3 -m tools.postgres_tests
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres -f docs/postgresql_checkpoint_fixture.sql
python3 -m tools.postgres_checkpoint_tests
python3 -m tools.owned_checkpoint_tests
python3 -m tools.independent_pin_witness_tests
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres -f docs/postgresql_receipt_fixture.sql
python3 -m tools.strict_receipt_tests
python3 -m tools.termination_review_tests
python3 -m tools.retirement_tests
python3 -m tools.admission_tests
python3 -m tools.alert_dispatch_tests
python3 -m tools.settlement_tests
python3 -m tools.independent_delivery_tests
python3 -m tools.manual_integration_tests
python3 -m tools.receiver_integration_tests
python3 -m tools.optional_settlement_tests
python3 -m tools.attempt_postgres_tests
python3 -m tools.attempt_dispatch_tests
python3 -m tools.cooldown_attempt_tests
python3 -m tools.fifo_attempt_tests
python3 -m tools.sequential_fifo_tests
python3 -m tools.zone_fifo_tests
python3 -m tools.dynamic_fifo_tests
python3 -m tools.quarantine_fifo_tests
python3 -m tools.reviewed_quarantine_tests
python3 -m tools.timing_edit_tests
python3 -m tools.manual_admission_tests
python3 -m tools.manual_copy_tests
python3 -m tools.manual_confirmation_tests
python3 -m tools.original_manual_tests
python3 -m tools.parallel_manual_tests
python3 -m tools.overlap_stress_tests
python3 -m tools.cold_archive_tests
python3 -m tools.cold_archive_store_tests
python3 -m tools.replay_checkpoint_tests
python3 -m tools.checkpoint_write_tests
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres -f docs/postgresql_reclaim_fixture.sql
python3 -m tools.hot_reclaim_tests
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres -f docs/postgresql_segment_fixture.sql
python3 -m tools.segmented_fixture_tests
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres -f docs/postgresql_rotation_fixture.sql
python3 -m tools.rotation_fixture_tests
python3 -m tools.segment_history_tests
python3 -m tools.completion_capacity_tests
python3 -m tools.lifecycle_rotation_tests
python3 -m tools.segment_lease_tests
python3 -m tools.lease_boundary_tests
python3 -m tools.segment_owner_tests
python3 -m tools.segment_interruption_tests
python3 -m tools.retained_rotation_tests
python3 -m tools.uncertainty_review_tests
python3 -m tools.uncertainty_disposition_tests
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres -f docs/postgresql_global_witness_fixture.sql
python3 -m tools.global_pin_witness_tests
python3 -m tools.mandatory_witness_tests
psql -X -v ON_ERROR_STOP=1 -h /tmp/f63sock -U postgres -d postgres -f docs/postgresql_segment_backup_fixture.sql
python3 -m tools.segmented_backup_tests
python3 -m tools.segmented_restore_tests
python3 -m tools.database_fence_tests
python3 -m tools.database_activation_tests
python3 -m tools.automatic_backup_tests
python3 -m tools.incremental_backup_tests
python3 -m tools.database_loss_tests
python3 -m tools.recovery_performance_tests
