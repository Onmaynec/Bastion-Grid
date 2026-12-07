# Матрица реализации 0.12.2

`partial_lab` — проверен отдельный локальный механизм, но требование целиком не принято. `not_implemented` — реализации нет. Ни один AT или OMEGA E2E не объявлен пройденным.

| Требование | Состояние | Локальные тесты |
|---|---|---|
| IAM-001 | partial_lab | test_oidc_real_code_exchange_and_policy, test_oidc_state_cookie_pkce_replay_and_expiry, test_oidc_invalid_claims_and_signatures, test_oidc_discovery_and_tls |
| IAM-002 | partial_lab | test_revocation_invalidates_cookie, test_logout_invalidates_session, test_oidc_idle_absolute_and_no_lab_fallback |
| IAM-003 | partial_lab | test_oidc_privileged_freshness_and_reauth, test_oidc_invalid_claims_and_signatures |
| IAM-004 | partial_lab | test_asset_group_and_sensitivity_filter, test_assigned_only_cases_and_related_objects, test_oidc_real_code_exchange_and_policy, test_nested_scope_windows_match_single_object_checks, test_visibility_uses_one_snapshot_but_not_cross_request_cache |
| IAM-005 | partial_lab | test_signed_policy_activation_rollback_and_revocation |
| IAM-006 | partial_lab | test_approval_quorum_and_no_execution, test_self_approval_even_if_role_elevated |
| IAM-007 | not_implemented |  |
| IAM-008 | not_implemented |  |
| IAM-009 | partial_lab | test_revocation_immediate, test_rotation_invalidates_all_target_cookies_and_old_bearer, test_signed_policy_activation_rollback_and_revocation |
| IAM-010 | partial_lab | test_sessions_list_hides_secrets, test_revoke_one_session_keeps_other, test_oidc_idle_absolute_and_no_lab_fallback |
| IAM-011 | partial_lab | test_cross_tenant_transition, test_10000_scoped_reads, test_03_rls_and_outbox |
| IAM-012 | partial_lab | test_role_denial_audited |
| TEN-001 | partial_lab | test_tenant_from_server_only |
| TEN-002 | partial_lab | test_06_pg_oidc_and_rls, test_10000_scoped_reads, test_search_cursor_and_filter, test_03_rls_and_outbox, test_all_pages_and_scope, test_outbox_concurrent_workers_and_tenant_binding, test_07_pg_gateway_and_delivery, test_batch_cache_isolated_by_tenant_and_round_robin, test_08_pg_parallel_batches_and_scoped_windows, test_sbom_cmdb_fixture_immutable_idempotent_and_isolated, test_sbom_scope_stale_version_and_page, test_09_pg_sbom_reconciliation_and_provenance, test_retention_concurrent_prune_ingest_and_tenant_isolation, test_10_pg_retention_import_and_scoped_prune, test_11_pg_evidence_vault_after_import_and_live_append |
| TEN-003 | not_implemented |  |
| TEN-004 | not_implemented |  |
| TEN-005 | partial_lab | test_quota_concurrency_cannot_oversubscribe, test_one_tenant_quota_does_not_block_another, test_capacity_concurrent_tenant_and_restart, test_retention_byte_limit_multibyte_concurrent_load |
| TEN-006 | partial_lab | test_retention_opt_in_policy_version_and_permissions |
| TEN-007 | not_implemented |  |
| TEN-008 | not_implemented |  |
| TEN-009 | not_implemented |  |
| TEN-010 | partial_lab | test_retention_hold_revalidated_at_prune_and_release_cas, test_retention_protects_pending_dead_linked_and_young_events |
| TEN-011 | not_implemented |  |
| TEN-012 | partial_lab | test_10000_scoped_reads |
| AST-001 | partial_lab | test_durable_ack_restart_and_dedup |
| AST-002 | not_implemented |  |
| AST-003 | not_implemented |  |
| AST-004 | not_implemented |  |
| AST-005 | not_implemented |  |
| AST-006 | partial_lab | test_http_create_and_tenant_spoof |
| AST-007 | not_implemented |  |
| AST-008 | not_implemented |  |
| AST-009 | not_implemented |  |
| AST-010 | not_implemented |  |
| AST-011 | not_implemented |  |
| AST-012 | not_implemented |  |
| WIN-001 | not_implemented |  |
| WIN-002 | partial_lab | test_mtls_collector_spool |
| WIN-003 | not_implemented |  |
| WIN-004 | not_implemented |  |
| WIN-005 | not_implemented |  |
| WIN-006 | not_implemented |  |
| WIN-007 | partial_lab | test_collector_queue_cap_preserves_oldest, test_collector_restart_preserves_event_ids, test_encrypted_spool_restart_and_ack, test_encrypted_wrong_key_and_tamper_fail_closed, test_spool_migration_preserves_sequence_event_and_retry |
| WIN-008 | not_implemented |  |
| WIN-009 | partial_lab | test_signed_update_activate_rollback_preserves_spool, test_update_rejects_tampered_archive_and_signature, test_update_rejects_active_spool_and_modified_release, test_update_launch_verifies_signed_active_version |
| WIN-010 | not_implemented |  |
| WIN-011 | partial_lab | test_collector_cli_sample_and_status, test_collector_runtime_stop_and_recovery |
| WIN-012 | not_implemented |  |
| WIN-013 | partial_lab | test_spool_process_lock_released_after_crash, test_collector_runtime_stop_and_recovery |
| LNX-001 | not_implemented |  |
| LNX-002 | not_implemented |  |
| LNX-003 | not_implemented |  |
| LNX-004 | not_implemented |  |
| LNX-005 | not_implemented |  |
| LNX-006 | not_implemented |  |
| LNX-007 | not_implemented |  |
| LNX-008 | partial_lab | test_collector_byte_cap, test_collector_lost_ack_replays_identical_event, test_encrypted_spool_restart_and_ack, test_encrypted_wrong_key_and_tamper_fail_closed, test_spool_migration_preserves_sequence_event_and_retry |
| LNX-009 | partial_lab | test_signed_update_activate_rollback_preserves_spool, test_update_rejects_tampered_archive_and_signature, test_update_rejects_active_spool_and_modified_release, test_update_launch_verifies_signed_active_version |
| LNX-010 | not_implemented |  |
| LNX-011 | not_implemented |  |
| LNX-012 | not_implemented |  |
| ING-001 | partial_lab | test_mtls_tls_and_source_scope, test_mtls_enrollment_and_durable_dedup |
| ING-002 | partial_lab | test_bad_event_time_and_oversize, test_schema_registry_and_atomic_validation |
| ING-003 | partial_lab | test_registered_source_binds_collector_and_assets, test_admin_cannot_spoof_registered_collector, test_mtls_enrollment_and_durable_dedup |
| ING-004 | partial_lab | test_concurrent_dedup, test_idempotency_conflict_rolls_back_batch, test_outbox_lost_ack_and_restart, test_retention_prune_archive_receipt_duplicate_and_sequence |
| ING-005 | partial_lab | test_durable_ack_restart_and_dedup, test_outbox_atomic_and_backfill, test_outbox_lost_ack_and_restart, test_outbox_process_exit_after_broker_commit |
| ING-006 | partial_lab | test_backpressure_relieved_after_processing, test_connection_limit_releases_slot_and_backpressure, test_global_rate_budget_and_refill, test_storage_capacity_atomic_batch_and_duplicate |
| ING-007 | not_implemented |  |
| ING-008 | not_implemented |  |
| ING-009 | partial_lab | test_three_attempts_dead_letter_and_redacted_metadata, test_manual_retry_does_not_duplicate_logical_effects, test_outbox_failure_retry_and_dlq |
| ING-010 | not_implemented |  |
| ING-011 | partial_lab | test_bad_event_time_and_oversize |
| ING-012 | not_implemented |  |
| ING-013 | partial_lab | test_health_routes_and_error_contract, test_outbox_http_authorization_and_redaction, test_idle_heartbeat_and_worker_failure_recovery, test_readiness_storage_queue_and_disk_degradation |
| ING-014 | partial_lab | test_poison_event_does_not_rollback_healthy_event, test_outbox_poison_does_not_block_healthy, test_storage_failure_rolls_back_current_batch |
| ING-015 | partial_lab | test_search_cursor_and_filter, test_search_half_open_timezone_range, test_filtered_cursor_has_no_duplicates, test_search_window_budget_hidden_prefix_and_cursor |
| ING-016 | not_implemented |  |
| ING-017 | not_implemented |  |
| ING-018 | not_implemented |  |
| STO-001 | not_implemented |  |
| STO-002 | not_implemented |  |
| STO-003 | partial_lab | test_retention_prune_archive_receipt_duplicate_and_sequence, test_retention_audit_ledger_cleanup_preserves_chain_and_holds |
| STO-004 | not_implemented |  |
| STO-005 | partial_lab | test_retention_hold_revalidated_at_prune_and_release_cas, test_vault_append_idempotency_holds_and_tenant_sequence_gaps |
| STO-006 | not_implemented |  |
| STO-007 | not_implemented |  |
| STO-008 | not_implemented |  |
| STO-009 | partial_lab | test_tampered_payload_and_metadata |
| STO-010 | not_implemented |  |
| STO-011 | not_implemented |  |
| STO-012 | not_implemented |  |
| STO-013 | not_implemented |  |
| STO-014 | not_implemented |  |
| DET-001 | partial_lab | test_no_self_publish, test_rule_immutable_published |
| DET-002 | partial_lab | test_rule_validation, test_composite_validation |
| DET-003 | not_implemented |  |
| DET-004 | not_implemented |  |
| DET-005 | partial_lab | test_draft_does_not_alert_and_replay_is_deterministic, test_fixtures_no_side_effects_and_failed_expectation, test_composite_live_replay_and_explanation |
| DET-006 | not_implemented |  |
| DET-007 | not_implemented |  |
| DET-008 | not_implemented |  |
| DET-009 | not_implemented |  |
| DET-010 | partial_lab | test_detection_restart_exact_logical_effect, test_batch_reads_rules_once_and_keeps_order, test_batch_cache_fresh_after_publish_between_commits, test_concurrent_batches_do_not_duplicate_or_reorder |
| DET-011 | not_implemented |  |
| DET-012 | not_implemented |  |
| DET-013 | not_implemented |  |
| DET-014 | not_implemented |  |
| DET-015 | not_implemented |  |
| DET-016 | not_implemented |  |
| INC-001 | not_implemented |  |
| INC-002 | partial_lab | test_case_idempotency |
| INC-003 | partial_lab | test_state_machine_version_and_reason |
| INC-004 | not_implemented |  |
| INC-005 | partial_lab | test_state_machine_version_and_reason |
| INC-006 | not_implemented |  |
| INC-007 | partial_lab | test_evidence_export_and_offline_verifier |
| INC-008 | not_implemented |  |
| INC-009 | not_implemented |  |
| INC-010 | not_implemented |  |
| INC-011 | not_implemented |  |
| INC-012 | not_implemented |  |
| INC-013 | not_implemented |  |
| INC-014 | not_implemented |  |
| RSP-001 | partial_lab | test_no_arbitrary_command |
| RSP-002 | not_implemented |  |
| RSP-003 | partial_lab | test_approval_quorum_and_no_execution |
| RSP-004 | not_implemented |  |
| RSP-005 | partial_lab | test_expired_approval, test_expiry_persists_once_and_preserves_terminal, test_approval_cancel_race_version |
| RSP-006 | not_implemented |  |
| RSP-007 | not_implemented |  |
| RSP-008 | not_implemented |  |
| RSP-009 | not_implemented |  |
| RSP-010 | partial_lab | test_approval_quorum_and_no_execution |
| RSP-011 | not_implemented |  |
| RSP-012 | not_implemented |  |
| RSP-013 | not_implemented |  |
| RSP-014 | not_implemented |  |
| RSP-015 | not_implemented |  |
| VUL-001 | partial_lab | test_posture_import_atomic_and_idempotent, test_posture_conflicting_observation_rolls_back, test_sbom_exact_match_and_repeated_cross_format_observation, test_sbom_concurrent_duplicate_restart_stale_and_conflicting_replay |
| VUL-002 | not_implemented |  |
| VUL-003 | partial_lab | test_sbom_feed_revision_freshness_and_validation |
| VUL-004 | partial_lab | test_sbom_parse_formats_and_nested_components, test_sbom_reject_ambiguous_and_unsupported_documents, test_sbom_tampered_provenance_blocks_review |
| VUL-005 | partial_lab | test_sbom_exact_match_and_repeated_cross_format_observation, test_sbom_absence_unknown_mixed_versions_and_no_auto_fix |
| VUL-006 | not_implemented |  |
| VUL-007 | not_implemented |  |
| VUL-008 | partial_lab | test_posture_fixed_requires_same_asset_evidence, test_posture_plan_requires_date_and_owner, test_sbom_confirm_independent_review_and_reopen, test_sbom_confirmation_requires_fresh_scan_after_plan_and_evidence |
| VUL-009 | partial_lab | test_sbom_exact_match_and_repeated_cross_format_observation, test_sbom_confirm_independent_review_and_reopen |
| VUL-010 | not_implemented |  |
| VUL-011 | not_implemented |  |
| VUL-012 | partial_lab | test_posture_stale_and_invalid_transition, test_posture_terminal_decisions_require_lead, test_sbom_confirm_independent_review_and_reopen, test_sbom_tampered_provenance_blocks_review |
| VUL-013 | not_implemented |  |
| VUL-014 | not_implemented |  |
| INT-001 | partial_lab | test_contract_routes, test_gateway_contract, test_sbom_http_routes_and_csrf |
| INT-002 | not_implemented |  |
| INT-003 | not_implemented |  |
| INT-004 | not_implemented |  |
| INT-005 | partial_lab | test_search_cursor_and_filter, test_all_pages_and_scope, test_findings_priority_pages, test_identity_pages, test_search_window_budget_hidden_prefix_and_cursor, test_nested_scope_windows_match_single_object_checks |
| INT-006 | partial_lab | test_error_contract_and_no_stacktrace |
| INT-007 | not_implemented |  |
| INT-008 | not_implemented |  |
| INT-009 | not_implemented |  |
| INT-010 | not_implemented |  |
| INT-011 | not_implemented |  |
| INT-012 | not_implemented |  |
| INT-013 | not_implemented |  |
| INT-014 | not_implemented |  |
| UIX-001 | not_implemented |  |
| UIX-002 | not_implemented |  |
| UIX-003 | not_implemented |  |
| UIX-004 | not_implemented |  |
| UIX-005 | not_implemented |  |
| UIX-006 | not_implemented |  |
| UIX-007 | not_implemented |  |
| UIX-008 | not_implemented |  |
| UIX-009 | not_implemented |  |
| UIX-010 | not_implemented |  |
| UIX-011 | not_implemented |  |
| UIX-012 | not_implemented |  |
| UIX-013 | not_implemented |  |
| UIX-014 | not_implemented |  |
| UIX-015 | not_implemented |  |
| OPS-001 | not_implemented |  |
| OPS-002 | not_implemented |  |
| OPS-003 | not_implemented |  |
| OPS-004 | not_implemented |  |
| OPS-005 | partial_lab | test_04_backup_restore, test_backup_restores_cases_and_evidence, test_live_wal_backup_preserves_posture_and_evidence, test_backup_refuses_existing_destination, test_cli_backup_legacy_without_migrating_source, test_vault_recover_receipt_only_one_extension_matching_bundle |
| OPS-006 | not_implemented |  |
| OPS-007 | partial_lab | test_idle_heartbeat_and_worker_failure_recovery, test_worker_stale_and_starting, test_readiness_storage_queue_and_disk_degradation |
| OPS-008 | not_implemented |  |
| OPS-009 | partial_lab | test_sqlite_v3_upgrade_preserves_lab_data, test_00_pg_upgrade_v08_preserves_lab_session, test_01_migrations_and_role_rejection, test_02_import_and_workflow, test_v1_upgrade_preserves_data_and_keys_closes_sessions, test_future_schema_fails_closed, test_v2_to_v3_preserves_live_sessions_and_event_state, test_migration_aborts_if_snapshot_fails, test_outbox_atomic_and_backfill, test_spool_migration_preserves_sequence_event_and_retry, test_spool_migration_failure_preserves_original, test_retention_migration_v6_and_backup_preserve_counters, test_10_pg_retention_import_and_scoped_prune |
| OPS-010 | not_implemented |  |
| OPS-011 | not_implemented |  |
| OPS-012 | partial_lab | test_disk_guard_does_not_remove_history_or_spend_quota, test_storage_capacity_atomic_batch_and_duplicate, test_readiness_storage_queue_and_disk_degradation, test_retention_byte_limit_multibyte_concurrent_load, test_retention_transaction_rolls_back_after_delete_and_archive_reusable |
| OPS-013 | not_implemented |  |
| GOV-001 | partial_lab | test_role_denial_audited |
| GOV-002 | partial_lab | test_audit_tamper_and_truncation, test_retention_checkpoint_detects_tampered_prefix_and_tail, test_vault_rejects_rehashed_source_fork_and_rollback, test_vault_detects_intermediate_and_latest_deletion |
| GOV-003 | partial_lab | test_evidence_export_and_offline_verifier, test_vault_signed_copy_and_cli_without_database, test_vault_signed_manifest_must_match_material |
| GOV-004 | not_implemented |  |
| GOV-005 | partial_lab | test_retention_opt_in_policy_version_and_permissions, test_retention_stale_policy_record_and_tampered_archive |
| GOV-006 | not_implemented |  |
| GOV-007 | not_implemented |  |
| GOV-008 | not_implemented |  |
| GOV-009 | not_implemented |  |
| GOV-010 | not_implemented |  |
| GOV-011 | not_implemented |  |
| GOV-012 | not_implemented |  |
| GOV-013 | not_implemented |  |
| GOV-014 | not_implemented |  |
| PKI-001 | not_implemented |  |
| PKI-002 | not_implemented |  |
| PKI-003 | not_implemented |  |
| PKI-004 | not_implemented |  |
| PKI-005 | not_implemented |  |
| PKI-006 | not_implemented |  |
| PKI-007 | not_implemented |  |
| PKI-008 | not_implemented |  |
| PKI-009 | not_implemented |  |
| PKI-010 | not_implemented |  |
| KMS-001 | not_implemented |  |
| KMS-002 | not_implemented |  |
| KMS-003 | not_implemented |  |
| KMS-004 | not_implemented |  |
| KMS-005 | not_implemented |  |
| KMS-006 | not_implemented |  |
| KMS-007 | not_implemented |  |
| KMS-008 | not_implemented |  |
| KMS-009 | not_implemented |  |
| KMS-010 | not_implemented |  |
| EDX-001 | not_implemented |  |
| EDX-002 | not_implemented |  |
| EDX-003 | not_implemented |  |
| EDX-004 | not_implemented |  |
| EDX-005 | not_implemented |  |
| EDX-006 | not_implemented |  |
| EDX-007 | not_implemented |  |
| EDX-008 | not_implemented |  |
| EDX-009 | not_implemented |  |
| EDX-010 | not_implemented |  |
| MAC-001 | not_implemented |  |
| MAC-002 | not_implemented |  |
| MAC-003 | not_implemented |  |
| MAC-004 | not_implemented |  |
| MAC-005 | not_implemented |  |
| MAC-006 | not_implemented |  |
| MAC-007 | not_implemented |  |
| MAC-008 | not_implemented |  |
| MAC-009 | not_implemented |  |
| MAC-010 | not_implemented |  |
| NDR-001 | not_implemented |  |
| NDR-002 | not_implemented |  |
| NDR-003 | not_implemented |  |
| NDR-004 | not_implemented |  |
| NDR-005 | not_implemented |  |
| NDR-006 | not_implemented |  |
| NDR-007 | not_implemented |  |
| NDR-008 | not_implemented |  |
| NDR-009 | not_implemented |  |
| NDR-010 | not_implemented |  |
| CLD-001 | not_implemented |  |
| CLD-002 | not_implemented |  |
| CLD-003 | not_implemented |  |
| CLD-004 | not_implemented |  |
| CLD-005 | not_implemented |  |
| CLD-006 | not_implemented |  |
| CLD-007 | not_implemented |  |
| CLD-008 | not_implemented |  |
| CLD-009 | not_implemented |  |
| CLD-010 | not_implemented |  |
| K8S-001 | not_implemented |  |
| K8S-002 | not_implemented |  |
| K8S-003 | not_implemented |  |
| K8S-004 | not_implemented |  |
| K8S-005 | not_implemented |  |
| K8S-006 | not_implemented |  |
| K8S-007 | not_implemented |  |
| K8S-008 | not_implemented |  |
| K8S-009 | not_implemented |  |
| K8S-010 | not_implemented |  |
| IDT-001 | not_implemented |  |
| IDT-002 | not_implemented |  |
| IDT-003 | not_implemented |  |
| IDT-004 | not_implemented |  |
| IDT-005 | not_implemented |  |
| IDT-006 | not_implemented |  |
| IDT-007 | not_implemented |  |
| IDT-008 | not_implemented |  |
| IDT-009 | not_implemented |  |
| IDT-010 | not_implemented |  |
| UEB-001 | not_implemented |  |
| UEB-002 | not_implemented |  |
| UEB-003 | not_implemented |  |
| UEB-004 | not_implemented |  |
| UEB-005 | not_implemented |  |
| UEB-006 | not_implemented |  |
| UEB-007 | not_implemented |  |
| UEB-008 | not_implemented |  |
| UEB-009 | not_implemented |  |
| UEB-010 | not_implemented |  |
| GRF-001 | not_implemented |  |
| GRF-002 | not_implemented |  |
| GRF-003 | not_implemented |  |
| GRF-004 | not_implemented |  |
| GRF-005 | not_implemented |  |
| GRF-006 | not_implemented |  |
| GRF-007 | not_implemented |  |
| GRF-008 | not_implemented |  |
| GRF-009 | not_implemented |  |
| GRF-010 | not_implemented |  |
| TIX-001 | not_implemented |  |
| TIX-002 | not_implemented |  |
| TIX-003 | not_implemented |  |
| TIX-004 | not_implemented |  |
| TIX-005 | not_implemented |  |
| TIX-006 | not_implemented |  |
| TIX-007 | not_implemented |  |
| TIX-008 | not_implemented |  |
| TIX-009 | not_implemented |  |
| TIX-010 | not_implemented |  |
| HNT-001 | not_implemented |  |
| HNT-002 | not_implemented |  |
| HNT-003 | not_implemented |  |
| HNT-004 | not_implemented |  |
| HNT-005 | not_implemented |  |
| HNT-006 | not_implemented |  |
| HNT-007 | not_implemented |  |
| HNT-008 | not_implemented |  |
| HNT-009 | not_implemented |  |
| HNT-010 | not_implemented |  |
| ART-001 | not_implemented |  |
| ART-002 | not_implemented |  |
| ART-003 | not_implemented |  |
| ART-004 | not_implemented |  |
| ART-005 | not_implemented |  |
| ART-006 | not_implemented |  |
| ART-007 | not_implemented |  |
| ART-008 | not_implemented |  |
| ART-009 | not_implemented |  |
| ART-010 | not_implemented |  |
| SDX-001 | not_implemented |  |
| SDX-002 | not_implemented |  |
| SDX-003 | not_implemented |  |
| SDX-004 | not_implemented |  |
| SDX-005 | not_implemented |  |
| SDX-006 | not_implemented |  |
| SDX-007 | not_implemented |  |
| SDX-008 | not_implemented |  |
| SDX-009 | not_implemented |  |
| SDX-010 | not_implemented |  |
| DSP-001 | not_implemented |  |
| DSP-002 | not_implemented |  |
| DSP-003 | not_implemented |  |
| DSP-004 | not_implemented |  |
| DSP-005 | not_implemented |  |
| DSP-006 | not_implemented |  |
| DSP-007 | not_implemented |  |
| DSP-008 | not_implemented |  |
| DSP-009 | not_implemented |  |
| DSP-010 | not_implemented |  |
| ASM-001 | not_implemented |  |
| ASM-002 | not_implemented |  |
| ASM-003 | not_implemented |  |
| ASM-004 | not_implemented |  |
| ASM-005 | not_implemented |  |
| ASM-006 | not_implemented |  |
| ASM-007 | not_implemented |  |
| ASM-008 | not_implemented |  |
| ASM-009 | not_implemented |  |
| ASM-010 | not_implemented |  |
| EAS-001 | not_implemented |  |
| EAS-002 | not_implemented |  |
| EAS-003 | not_implemented |  |
| EAS-004 | not_implemented |  |
| EAS-005 | not_implemented |  |
| EAS-006 | not_implemented |  |
| EAS-007 | not_implemented |  |
| EAS-008 | not_implemented |  |
| EAS-009 | not_implemented |  |
| EAS-010 | not_implemented |  |
| DAT-001 | not_implemented |  |
| DAT-002 | not_implemented |  |
| DAT-003 | not_implemented |  |
| DAT-004 | not_implemented |  |
| DAT-005 | not_implemented |  |
| DAT-006 | not_implemented |  |
| DAT-007 | not_implemented |  |
| DAT-008 | not_implemented |  |
| DAT-009 | not_implemented |  |
| DAT-010 | not_implemented |  |
| OTI-001 | not_implemented |  |
| OTI-002 | not_implemented |  |
| OTI-003 | not_implemented |  |
| OTI-004 | not_implemented |  |
| OTI-005 | not_implemented |  |
| OTI-006 | not_implemented |  |
| OTI-007 | not_implemented |  |
| OTI-008 | not_implemented |  |
| OTI-009 | not_implemented |  |
| OTI-010 | not_implemented |  |
| SOA-001 | not_implemented |  |
| SOA-002 | not_implemented |  |
| SOA-003 | not_implemented |  |
| SOA-004 | not_implemented |  |
| SOA-005 | not_implemented |  |
| SOA-006 | not_implemented |  |
| SOA-007 | not_implemented |  |
| SOA-008 | not_implemented |  |
| SOA-009 | not_implemented |  |
| SOA-010 | not_implemented |  |
| PLG-001 | not_implemented |  |
| PLG-002 | not_implemented |  |
| PLG-003 | not_implemented |  |
| PLG-004 | not_implemented |  |
| PLG-005 | not_implemented |  |
| PLG-006 | not_implemented |  |
| PLG-007 | not_implemented |  |
| PLG-008 | not_implemented |  |
| PLG-009 | not_implemented |  |
| PLG-010 | not_implemented |  |
| BIZ-001 | not_implemented |  |
| BIZ-002 | not_implemented |  |
| BIZ-003 | not_implemented |  |
| BIZ-004 | not_implemented |  |
| BIZ-005 | not_implemented |  |
| BIZ-006 | not_implemented |  |
| BIZ-007 | not_implemented |  |
| BIZ-008 | not_implemented |  |
| BIZ-009 | not_implemented |  |
| BIZ-010 | not_implemented |  |
| FED-001 | not_implemented |  |
| FED-002 | not_implemented |  |
| FED-003 | not_implemented |  |
| FED-004 | not_implemented |  |
| FED-005 | not_implemented |  |
| FED-006 | not_implemented |  |
| FED-007 | not_implemented |  |
| FED-008 | not_implemented |  |
| FED-009 | not_implemented |  |
| FED-010 | not_implemented |  |
| DRP-001 | not_implemented |  |
| DRP-002 | not_implemented |  |
| DRP-003 | not_implemented |  |
| DRP-004 | not_implemented |  |
| DRP-005 | not_implemented |  |
| DRP-006 | not_implemented |  |
| DRP-007 | not_implemented |  |
| DRP-008 | not_implemented |  |
| DRP-009 | not_implemented |  |
| DRP-010 | not_implemented |  |
| MLS-001 | not_implemented |  |
| MLS-002 | not_implemented |  |
| MLS-003 | not_implemented |  |
| MLS-004 | not_implemented |  |
| MLS-005 | not_implemented |  |
| MLS-006 | not_implemented |  |
| MLS-007 | not_implemented |  |
| MLS-008 | not_implemented |  |
| MLS-009 | not_implemented |  |
| MLS-010 | not_implemented |  |
| EVD-001 | partial_lab | test_evidence_export_and_offline_verifier, test_vault_rejects_unheld_and_forged_provenance |
| EVD-002 | partial_lab | test_tampered_payload_and_metadata, test_verifier_bad_base64_and_size, test_verifier_sequence_and_duplicate_evidence, test_vault_rejects_tampered_signature_and_metadata, test_vault_rejects_source_digest_mismatch_and_insecure_signing_key |
| EVD-003 | partial_lab | test_audit_tamper_and_truncation, test_vault_concurrent_writers_do_not_overwrite, test_vault_rejects_rehashed_source_fork_and_rollback |
| EVD-004 | not_implemented |  |
| EVD-005 | not_implemented |  |
| EVD-006 | partial_lab | test_vault_rejects_unheld_and_forged_provenance, test_vault_rejects_forged_retention_hold_history |
| EVD-007 | partial_lab | test_evidence_export_and_offline_verifier, test_vault_signed_copy_and_cli_without_database, test_vault_rejects_wrong_tenant_key_and_unpinned_head, test_11_pg_evidence_vault_after_import_and_live_append |
| EVD-008 | not_implemented |  |
| EVD-009 | not_implemented |  |
| EVD-010 | not_implemented |  |
| PKA-001 | not_implemented |  |
| PKA-002 | not_implemented |  |
| PKA-003 | not_implemented |  |
| PKA-004 | not_implemented |  |
| PKA-005 | not_implemented |  |
| PKA-006 | not_implemented |  |
| PKA-007 | not_implemented |  |
| PKA-008 | not_implemented |  |
| PKA-009 | not_implemented |  |
| PKA-010 | not_implemented |  |
| CTL-001 | not_implemented |  |
| CTL-002 | not_implemented |  |
| CTL-003 | not_implemented |  |
| CTL-004 | not_implemented |  |
| CTL-005 | not_implemented |  |
| CTL-006 | not_implemented |  |
| CTL-007 | not_implemented |  |
| CTL-008 | not_implemented |  |
| CTL-009 | not_implemented |  |
| CTL-010 | not_implemented |  |
| SAT-001 | not_implemented |  |
| SAT-002 | not_implemented |  |
| SAT-003 | not_implemented |  |
| SAT-004 | not_implemented |  |
| SAT-005 | not_implemented |  |
| SAT-006 | not_implemented |  |
| SAT-007 | not_implemented |  |
| SAT-008 | not_implemented |  |
| SAT-009 | not_implemented |  |
| SAT-010 | not_implemented |  |
| SCA-001 | not_implemented |  |
| SCA-002 | not_implemented |  |
| SCA-003 | partial_lab | test_10000_scoped_reads, test_batch_reads_rules_once_and_keeps_order, test_search_window_budget_hidden_prefix_and_cursor |
| SCA-004 | not_implemented |  |
| SCA-005 | not_implemented |  |
| SCA-006 | partial_lab | test_csrf, test_cookie_security_and_csp |
| SCA-007 | not_implemented |  |
| SCA-008 | partial_lab | test_error_contract_and_no_stacktrace |
| SCA-009 | not_implemented |  |
| SCA-010 | not_implemented |  |
| NFR-048 | not_implemented |  |
| NFR-049 | not_implemented |  |
| NFR-050 | not_implemented |  |
| NFR-051 | not_implemented |  |
| NFR-052 | not_implemented |  |
| NFR-053 | not_implemented |  |
| NFR-054 | not_implemented |  |
| NFR-055 | not_implemented |  |
| NFR-056 | not_implemented |  |
| NFR-057 | not_implemented |  |
| NFR-058 | not_implemented |  |
| NFR-059 | not_implemented |  |
| NFR-060 | not_implemented |  |
| NFR-061 | not_implemented |  |
| NFR-062 | not_implemented |  |
| NFR-063 | not_implemented |  |
| NFR-064 | not_implemented |  |
| NFR-065 | not_implemented |  |
| NFR-066 | not_implemented |  |
| NFR-067 | not_implemented |  |
| NFR-068 | not_implemented |  |
| NFR-069 | not_implemented |  |
| NFR-070 | not_implemented |  |
| NFR-071 | not_implemented |  |
| NFR-072 | not_implemented |  |
| NFR-073 | not_implemented |  |
| NFR-074 | not_implemented |  |
| NFR-075 | not_implemented |  |
| NFR-076 | not_implemented |  |
| NFR-077 | not_implemented |  |
| NFR-078 | not_implemented |  |
| NFR-079 | not_implemented |  |
| NFR-080 | not_implemented |  |
| NFR-081 | not_implemented |  |
| NFR-082 | not_implemented |  |
| NFR-083 | not_implemented |  |
| NFR-084 | not_implemented |  |
| NFR-085 | not_implemented |  |
| NFR-086 | not_implemented |  |
| NFR-087 | not_implemented |  |
| NFR-088 | not_implemented |  |
| NFR-089 | not_implemented |  |
| NFR-090 | not_implemented |  |
| NFR-091 | not_implemented |  |
| NFR-092 | not_implemented |  |
| NFR-093 | not_implemented |  |
| NFR-094 | not_implemented |  |
| NFR-095 | not_implemented |  |
| NFR-096 | not_implemented |  |
| NFR-097 | not_implemented |  |
| NFR-098 | not_implemented |  |
| NFR-099 | not_implemented |  |
| NFR-100 | not_implemented |  |
| NFR-101 | not_implemented |  |
| NFR-102 | not_implemented |  |
| NFR-103 | partial_lab | test_retention_cli_archive_verify_and_explicit_prune, test_retention_checkpoint_detects_tampered_prefix_and_tail, test_retention_transaction_rolls_back_after_delete_and_archive_reusable |
| NFR-104 | not_implemented |  |
| NFR-105 | not_implemented |  |
| NFR-106 | not_implemented |  |
| NFR-107 | not_implemented |  |
| NFR-108 | not_implemented |  |
| NFR-109 | not_implemented |  |
| NFR-110 | not_implemented |  |
| NFR-111 | not_implemented |  |
| NFR-001 | not_implemented |  |
| NFR-002 | not_implemented |  |
| NFR-003 | not_implemented |  |
| NFR-004 | not_implemented |  |
| NFR-005 | not_implemented |  |
| NFR-006 | not_implemented |  |
| NFR-007 | not_implemented |  |
| NFR-008 | not_implemented |  |
| NFR-009 | not_implemented |  |
| NFR-010 | not_implemented |  |
| NFR-011 | not_implemented |  |
| NFR-012 | not_implemented |  |
| NFR-013 | not_implemented |  |
| NFR-014 | not_implemented |  |
| NFR-015 | not_implemented |  |
| NFR-016 | not_implemented |  |
| NFR-017 | not_implemented |  |
| NFR-018 | not_implemented |  |
| NFR-019 | not_implemented |  |
| NFR-020 | not_implemented |  |
| NFR-021 | not_implemented |  |
| NFR-022 | not_implemented |  |
| NFR-023 | not_implemented |  |
| NFR-024 | not_implemented |  |
| NFR-025 | not_implemented |  |
| NFR-026 | not_implemented |  |
| NFR-027 | not_implemented |  |
| NFR-028 | not_implemented |  |
| NFR-029 | not_implemented |  |
| NFR-030 | not_implemented |  |
| NFR-031 | not_implemented |  |
| NFR-032 | not_implemented |  |
| NFR-033 | not_implemented |  |
| NFR-034 | not_implemented |  |
| NFR-035 | not_implemented |  |
| NFR-036 | not_implemented |  |
| NFR-037 | not_implemented |  |
| NFR-038 | not_implemented |  |
| NFR-039 | not_implemented |  |
| NFR-040 | not_implemented |  |
| NFR-041 | not_implemented |  |
| NFR-042 | not_implemented |  |
| NFR-043 | not_implemented |  |
| NFR-044 | not_implemented |  |
| NFR-045 | not_implemented |  |
| NFR-046 | not_implemented |  |
| NFR-047 | not_implemented |  |
