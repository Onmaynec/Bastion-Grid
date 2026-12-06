def remove_v7(db):
    for trigger in ('retention_usage_insert','retention_usage_delete','retention_usage_update'):
        db.execute('DROP TRIGGER '+trigger)
    for index in ('retention_event_age','retention_detection_reference','retention_alert_reference'):
        db.execute('DROP INDEX '+index)
    for table in ('retention_tombstones','retention_archives','retention_holds','retention_policy','retention_usage'):
        db.execute('DROP TABLE '+table)
    db.execute('DELETE FROM schema_version WHERE version=7')
