"""Preserve every RFP item; never infer acceptance from presence of a feature."""
import json
from pathlib import Path
from release_version import version_tag

PARTIAL = {
 'VUL-001':['test_posture_import_atomic_and_idempotent','test_posture_conflicting_observation_rolls_back'],
 'VUL-008':['test_posture_fixed_requires_same_asset_evidence','test_posture_plan_requires_date_and_owner'],
 'VUL-012':['test_posture_stale_and_invalid_transition','test_posture_terminal_decisions_require_lead'],
 'WIN-007':['test_collector_queue_cap_preserves_oldest','test_collector_restart_preserves_event_ids'],
 'LNX-008':['test_collector_byte_cap','test_collector_lost_ack_replays_identical_event'],
 'WIN-011':['test_collector_cli_sample_and_status'],
 'IAM-001':['test_oidc_real_code_exchange_and_policy','test_oidc_state_cookie_pkce_replay_and_expiry','test_oidc_invalid_claims_and_signatures','test_oidc_discovery_and_tls'],
 'IAM-003':['test_oidc_privileged_freshness_and_reauth','test_oidc_invalid_claims_and_signatures'],
 'IAM-005':['test_signed_policy_activation_rollback_and_revocation'],
 'IAM-002':['test_revocation_invalidates_cookie','test_logout_invalidates_session','test_oidc_idle_absolute_and_no_lab_fallback'],
 'IAM-004':['test_asset_group_and_sensitivity_filter','test_assigned_only_cases_and_related_objects','test_oidc_real_code_exchange_and_policy'], 'IAM-006':['test_approval_quorum_and_no_execution','test_self_approval_even_if_role_elevated'],
 'IAM-009':['test_revocation_immediate','test_rotation_invalidates_all_target_cookies_and_old_bearer','test_signed_policy_activation_rollback_and_revocation'],
 'IAM-010':['test_sessions_list_hides_secrets','test_revoke_one_session_keeps_other','test_oidc_idle_absolute_and_no_lab_fallback'],
 'OPS-009':['test_sqlite_v3_upgrade_preserves_lab_data','test_00_pg_upgrade_v08_preserves_lab_session','test_01_migrations_and_role_rejection','test_02_import_and_workflow','test_v1_upgrade_preserves_data_and_keys_closes_sessions','test_future_schema_fails_closed','test_v2_to_v3_preserves_live_sessions_and_event_state','test_migration_aborts_if_snapshot_fails'], 'IAM-011':['test_cross_tenant_transition','test_10000_scoped_reads','test_03_rls_and_outbox'],
 'IAM-012':['test_role_denial_audited'], 'TEN-001':['test_tenant_from_server_only'],
 'TEN-002':['test_06_pg_oidc_and_rls','test_10000_scoped_reads','test_search_cursor_and_filter','test_03_rls_and_outbox','test_all_pages_and_scope'], 'TEN-012':['test_10000_scoped_reads'],
 'AST-001':['test_durable_ack_restart_and_dedup'], 'AST-006':['test_http_create_and_tenant_spoof'],
 'ING-002':['test_bad_event_time_and_oversize'], 'ING-004':['test_concurrent_dedup','test_idempotency_conflict_rolls_back_batch'],
 'ING-003':['test_registered_source_binds_collector_and_assets','test_admin_cannot_spoof_registered_collector'],
 'ING-005':['test_durable_ack_restart_and_dedup'],
 'ING-006':['test_backpressure_relieved_after_processing'],
 'ING-009':['test_three_attempts_dead_letter_and_redacted_metadata','test_manual_retry_does_not_duplicate_logical_effects'],
 'ING-013':['test_health_routes_and_error_contract'],
 'ING-014':['test_poison_event_does_not_rollback_healthy_event'],
 'TEN-005':['test_quota_concurrency_cannot_oversubscribe','test_one_tenant_quota_does_not_block_another'], 'ING-011':['test_bad_event_time_and_oversize'],
 'ING-015':['test_search_cursor_and_filter','test_search_half_open_timezone_range','test_filtered_cursor_has_no_duplicates'], 'STO-009':['test_tampered_payload_and_metadata'],
 'DET-001':['test_no_self_publish','test_rule_immutable_published'], 'DET-002':['test_rule_validation','test_composite_validation'],
 'DET-005':['test_draft_does_not_alert_and_replay_is_deterministic','test_fixtures_no_side_effects_and_failed_expectation','test_composite_live_replay_and_explanation'],
 'DET-010':['test_detection_restart_exact_logical_effect'],
 'INC-002':['test_case_idempotency'], 'INC-003':['test_state_machine_version_and_reason'],
 'INC-005':['test_state_machine_version_and_reason'], 'INC-007':['test_evidence_export_and_offline_verifier'],
 'RSP-001':['test_no_arbitrary_command'], 'RSP-003':['test_approval_quorum_and_no_execution'],
 'RSP-005':['test_expired_approval','test_expiry_persists_once_and_preserves_terminal','test_approval_cancel_race_version'], 'RSP-010':['test_approval_quorum_and_no_execution'],
 'INT-001':['test_contract_routes'], 'INT-005':['test_search_cursor_and_filter','test_all_pages_and_scope','test_findings_priority_pages','test_identity_pages'],
 'INT-006':['test_error_contract_and_no_stacktrace'], 'OPS-005':['test_04_backup_restore','test_backup_restores_cases_and_evidence','test_live_wal_backup_preserves_posture_and_evidence','test_backup_refuses_existing_destination','test_cli_backup_legacy_without_migrating_source'],
 'GOV-001':['test_role_denial_audited'], 'GOV-002':['test_audit_tamper_and_truncation'],
 'GOV-003':['test_evidence_export_and_offline_verifier'],
 'EVD-001':['test_evidence_export_and_offline_verifier'], 'EVD-002':['test_tampered_payload_and_metadata','test_verifier_bad_base64_and_size','test_verifier_sequence_and_duplicate_evidence'],
 'EVD-003':['test_audit_tamper_and_truncation'], 'EVD-007':['test_evidence_export_and_offline_verifier'],
 'SCA-003':['test_10000_scoped_reads'], 'SCA-006':['test_csrf','test_cookie_security_and_csp'],
 'SCA-008':['test_error_contract_and_no_stacktrace'],
}

# v0.10.0 is partial lab evidence only, not external-broker or formal RFP acceptance.
PARTIAL.setdefault('ING-001',[]).extend(['test_mtls_tls_and_source_scope','test_mtls_enrollment_and_durable_dedup'])
PARTIAL['ING-002'].append('test_schema_registry_and_atomic_validation')
PARTIAL['ING-003'].append('test_mtls_enrollment_and_durable_dedup')
PARTIAL['ING-004'].append('test_outbox_lost_ack_and_restart')
PARTIAL['ING-005'].extend(['test_outbox_atomic_and_backfill','test_outbox_lost_ack_and_restart','test_outbox_process_exit_after_broker_commit'])
PARTIAL['ING-009'].append('test_outbox_failure_retry_and_dlq')
PARTIAL['ING-013'].append('test_outbox_http_authorization_and_redaction')
PARTIAL['ING-014'].append('test_outbox_poison_does_not_block_healthy')
PARTIAL['TEN-002'].extend(['test_outbox_concurrent_workers_and_tenant_binding','test_07_pg_gateway_and_delivery'])
PARTIAL['OPS-009'].append('test_outbox_atomic_and_backfill')
PARTIAL['INT-001'].append('test_gateway_contract')

# v0.11.0: local mechanisms only, not OS packaging/signing or formal acceptance.
PARTIAL['WIN-007'].extend(['test_encrypted_spool_restart_and_ack','test_encrypted_wrong_key_and_tamper_fail_closed','test_spool_migration_preserves_sequence_event_and_retry'])
PARTIAL['LNX-008'].extend(PARTIAL['WIN-007'][-3:])
PARTIAL['WIN-011'].append('test_collector_runtime_stop_and_recovery')
PARTIAL['WIN-013']=['test_spool_process_lock_released_after_crash','test_collector_runtime_stop_and_recovery']
PARTIAL['WIN-009']=['test_signed_update_activate_rollback_preserves_spool','test_update_rejects_tampered_archive_and_signature','test_update_rejects_active_spool_and_modified_release','test_update_launch_verifies_signed_active_version']
PARTIAL['LNX-009']=list(PARTIAL['WIN-009'])
PARTIAL['WIN-002']=['test_mtls_collector_spool']
PARTIAL['OPS-009'].extend(['test_spool_migration_preserves_sequence_event_and_retry','test_spool_migration_failure_preserves_original'])

# v0.11.2: local guardrails, not a measured SLO, physical quota or production retention.
PARTIAL['ING-006'].extend(['test_connection_limit_releases_slot_and_backpressure',
                           'test_global_rate_budget_and_refill','test_storage_capacity_atomic_batch_and_duplicate'])
PARTIAL['TEN-005'].append('test_capacity_concurrent_tenant_and_restart')
PARTIAL['ING-013'].extend(['test_idle_heartbeat_and_worker_failure_recovery',
                           'test_readiness_storage_queue_and_disk_degradation'])
PARTIAL['OPS-007']=['test_idle_heartbeat_and_worker_failure_recovery',
                    'test_worker_stale_and_starting','test_readiness_storage_queue_and_disk_degradation']
PARTIAL['OPS-012']=['test_disk_guard_does_not_remove_history_or_spend_quota',
                    'test_storage_capacity_atomic_batch_and_duplicate','test_readiness_storage_queue_and_disk_degradation']

# v0.11.3: bounded local batches and snapshot-scoped query regressions.
PARTIAL['DET-010'].extend(['test_batch_reads_rules_once_and_keeps_order',
                           'test_batch_cache_fresh_after_publish_between_commits',
                           'test_concurrent_batches_do_not_duplicate_or_reorder'])
PARTIAL['ING-014'].append('test_storage_failure_rolls_back_current_batch')
PARTIAL['IAM-004'].extend(['test_nested_scope_windows_match_single_object_checks',
                           'test_visibility_uses_one_snapshot_but_not_cross_request_cache'])
PARTIAL['ING-015'].append('test_search_window_budget_hidden_prefix_and_cursor')
PARTIAL['TEN-002'].extend(['test_batch_cache_isolated_by_tenant_and_round_robin',
                           'test_08_pg_parallel_batches_and_scoped_windows'])
PARTIAL['INT-005'].extend(['test_search_window_budget_hidden_prefix_and_cursor',
                           'test_nested_scope_windows_match_single_object_checks'])
PARTIAL['SCA-003'].extend(['test_batch_reads_rules_once_and_keeps_order',
                           'test_search_window_budget_hidden_prefix_and_cursor'])

# v0.12.0: offline fixtures and conservative SBOM subset, never formal acceptance.
PARTIAL['VUL-001'].extend(['test_sbom_exact_match_and_repeated_cross_format_observation','test_sbom_concurrent_duplicate_restart_stale_and_conflicting_replay'])
PARTIAL['VUL-003']=['test_sbom_feed_revision_freshness_and_validation']
PARTIAL['VUL-004']=['test_sbom_parse_formats_and_nested_components','test_sbom_reject_ambiguous_and_unsupported_documents','test_sbom_tampered_provenance_blocks_review']
PARTIAL['VUL-005']=['test_sbom_exact_match_and_repeated_cross_format_observation','test_sbom_absence_unknown_mixed_versions_and_no_auto_fix']
PARTIAL['VUL-008'].extend(['test_sbom_confirm_independent_review_and_reopen','test_sbom_confirmation_requires_fresh_scan_after_plan_and_evidence'])
PARTIAL['VUL-009']=['test_sbom_exact_match_and_repeated_cross_format_observation','test_sbom_confirm_independent_review_and_reopen']
PARTIAL['VUL-012'].extend(['test_sbom_confirm_independent_review_and_reopen','test_sbom_tampered_provenance_blocks_review'])
PARTIAL['TEN-002'].extend(['test_sbom_cmdb_fixture_immutable_idempotent_and_isolated','test_sbom_scope_stale_version_and_page','test_09_pg_sbom_reconciliation_and_provenance'])
PARTIAL['INT-001'].append('test_sbom_http_routes_and_csrf')

# v0.12.1: conservative opt-in lab retention; not erasure, WORM or physical quotas.
PARTIAL['TEN-005'].append('test_retention_byte_limit_multibyte_concurrent_load')
PARTIAL['TEN-006']=['test_retention_opt_in_policy_version_and_permissions']
PARTIAL['TEN-010']=['test_retention_hold_revalidated_at_prune_and_release_cas','test_retention_protects_pending_dead_linked_and_young_events']
PARTIAL['STO-003']=['test_retention_prune_archive_receipt_duplicate_and_sequence','test_retention_audit_ledger_cleanup_preserves_chain_and_holds']
PARTIAL['STO-005']=['test_retention_hold_revalidated_at_prune_and_release_cas']
PARTIAL['GOV-005']=['test_retention_opt_in_policy_version_and_permissions','test_retention_stale_policy_record_and_tampered_archive']
PARTIAL['NFR-103']=['test_retention_cli_archive_verify_and_explicit_prune','test_retention_checkpoint_detects_tampered_prefix_and_tail','test_retention_transaction_rolls_back_after_delete_and_archive_reusable']
PARTIAL['OPS-009'].extend(['test_retention_migration_v6_and_backup_preserve_counters','test_10_pg_retention_import_and_scoped_prune'])
PARTIAL['TEN-002'].extend(['test_retention_concurrent_prune_ingest_and_tenant_isolation','test_10_pg_retention_import_and_scoped_prune'])
PARTIAL['ING-004'].append('test_retention_prune_archive_receipt_duplicate_and_sequence')
PARTIAL['OPS-012'].extend(['test_retention_byte_limit_multibyte_concurrent_load','test_retention_transaction_rolls_back_after_delete_and_archive_reusable'])
PARTIAL['GOV-002'].append('test_retention_checkpoint_detects_tampered_prefix_and_tail')

# v0.12.2: independent local signed vault, not production WORM/KMS/TSA or formal custody acceptance.
PARTIAL['GOV-002'].extend(['test_vault_rejects_rehashed_source_fork_and_rollback','test_vault_detects_intermediate_and_latest_deletion'])
PARTIAL['GOV-003'].extend(['test_vault_signed_copy_and_cli_without_database','test_vault_signed_manifest_must_match_material'])
PARTIAL['EVD-001'].append('test_vault_rejects_unheld_and_forged_provenance')
PARTIAL['EVD-002'].extend(['test_vault_rejects_tampered_signature_and_metadata','test_vault_rejects_source_digest_mismatch_and_insecure_signing_key'])
PARTIAL['EVD-003'].extend(['test_vault_concurrent_writers_do_not_overwrite','test_vault_rejects_rehashed_source_fork_and_rollback'])
PARTIAL['EVD-006']=['test_vault_rejects_unheld_and_forged_provenance','test_vault_rejects_forged_retention_hold_history']
PARTIAL['EVD-007'].extend(['test_vault_signed_copy_and_cli_without_database','test_vault_rejects_wrong_tenant_key_and_unpinned_head','test_11_pg_evidence_vault_after_import_and_live_append'])
PARTIAL['STO-005'].append('test_vault_append_idempotency_holds_and_tenant_sequence_gaps')
PARTIAL['OPS-005'].append('test_vault_recover_receipt_only_one_extension_matching_bundle')
PARTIAL['TEN-002'].append('test_11_pg_evidence_vault_after_import_and_live_append')

def build():
    source=json.loads(Path('spec/requirements-r2.json').read_text(encoding='utf-8'))
    records=[]
    for section in ['functional_requirements','nonfunctional_requirements']:
        for item in source[section]:
            identifier=item['id']
            records.append({'id':identifier,'status':'partial_lab' if identifier in PARTIAL else 'not_implemented',
                            'tests':PARTIAL.get(identifier,[]), 'accepted':False})
    output={'release':version_tag()[1:],'scope':'local-lab','full_rfp_accepted':False,'requirements':records,
            'formal_acceptance':{'passed':0,'total':len(source['acceptance_tests']),
                                 'e2e_passed':0,'e2e_total':len(source['omega_e2e'])}}
    Path('docs/acceptance/coverage.json').write_text(json.dumps(output,ensure_ascii=False,indent=2)+'\n', encoding='utf-8', newline='\n')
    lines=['# Матрица реализации '+version_tag()[1:],'','`partial_lab` — проверен отдельный локальный механизм, но требование целиком не принято. '
           '`not_implemented` — реализации нет. Ни один AT или OMEGA E2E не объявлен пройденным.','',
           '| Требование | Состояние | Локальные тесты |','|---|---|---|']
    for r in records:
        lines.append('| '+r['id']+' | '+r['status']+' | '+', '.join(r['tests'])+' |')
    Path('docs/acceptance/TRACEABILITY.md').write_text('\n'.join(lines)+'\n', encoding='utf-8', newline='\n')

if __name__=='__main__':
    build()
