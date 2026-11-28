"""Visit every parameter-free GET page/endpoint as admin: nothing may crash (no 5xx)."""


def test_every_get_route_works_for_admin(app, admin):
    skipped = {"static"}
    checked = []
    for rule in app.url_map.iter_rules():
        if "GET" not in rule.methods or rule.arguments or rule.endpoint in skipped:
            continue
        r = admin.get(rule.rule)
        assert r.status_code < 500, f"{rule.rule} returned {r.status_code}"
        checked.append(rule.rule)
    assert len(checked) >= 20, checked


def test_every_page_redirects_or_rejects_anonymous(app, client):
    for rule in app.url_map.iter_rules():
        if "GET" not in rule.methods or rule.arguments or rule.endpoint == "static":
            continue
        if rule.rule in ("/login", "/api/csrf", "/api/me"):
            continue
        r = client.get(rule.rule)
        assert r.status_code in (301, 302, 401, 403), f"{rule.rule} open to anonymous: {r.status_code}"
