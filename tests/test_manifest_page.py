"""The readable manifest page sits beside the raw JSON API."""


def test_manifest_page_requires_login(client):
    assert client.get("/backups/abc/manifest").status_code in (302, 401)


def test_manifest_page_shows_checksum_and_logs_view(operator, asset_id):
    r = operator.upload("db.sql", b"manifest page bytes", asset_id)
    backup = r.get_json()
    page = operator.get(f"/backups/{backup['public_id']}/manifest")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert backup["sha256"] in html and "Raw JSON" in html


def test_manifest_page_unknown_backup_is_404(operator):
    assert operator.get("/backups/doesnotexist/manifest").status_code == 404
