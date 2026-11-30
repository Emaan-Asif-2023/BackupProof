"""Regression tests for the final requirements; all data is temporary."""
from datetime import datetime, timedelta, timezone
from tests.recovery_helpers import upload, stored_path, set_created_at


def test_minimum_policy_enforced(app, admin, operator, asset_id):
    old = upload(operator, asset_id)
    policy = admin.post('/api/retention/policies', json={'name':'Minimum', 'retention_days':90}).get_json()['id']
    url = f'/api/retention/assignments/{asset_id}'
    assert admin.c.put(url, headers=admin._h(), json={'policy_id':policy}).status_code == 200
    assert operator.upload('short.txt', b'test', asset_id, retention_days='30').status_code == 400
    assert operator.post('/api/backups/register', json={'source_file':'ok.sql','asset_id':asset_id,'retention_days':30}).status_code == 400
    set_created_at(app, old, (datetime.now(timezone.utc)-timedelta(days=40)).strftime('%Y-%m-%dT%H:%M:%SZ'))
    assert admin.get(f'/api/backups/{old}/retention').get_json()['effective_retention_days'] == 90
    assert admin.delete(f'/api/backups/{old}').status_code == 409
    assert operator.c.put(url, headers=operator._h(), json={'policy_id':None}).status_code == 403


def test_dashboard_filters_and_recommendations(admin, operator, asset_id):
    pid = upload(operator, asset_id)
    rows = admin.get('/api/dashboard?status=unverified&retention=active').get_json()['backups']
    assert len(rows) == 1 and rows[0]['backup_id'] == pid and rows[0]['recommendation']
    assert admin.get('/api/dashboard?status=missing').get_json()['backups'] == []
    assert admin.get('/api/dashboard?status=invalid').status_code == 400
    assert b'Backup recommendations' in admin.get('/dashboard').data


def test_decision_metadata(admin, operator, asset_id):
    pid = upload(operator, asset_id)
    result = operator.post(f'/api/backups/{pid}/verify').get_json()
    row = admin.get('/api/verification-runs').get_json()['rows'][0]
    for k in ('rule_name','rule_version','expected_size','actual_size','duration_ms'):
        assert row[k] == result[k] and row[k] is not None
    assert row['duration_ms'] >= 0
