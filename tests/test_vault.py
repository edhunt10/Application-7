import time
import flask_app


#Original functionality is retained
def test_page_loads(client):
    assert client.get("/").status_code == 200

def test_lookup_seed_secret(client, auth):
    r = client.post("/api/secrets/lookup", data={"name": "db_password"}, headers=auth("user2"))
    assert r.status_code == 200 and r.get_json()["value"] == "ci-test-value"

def test_store_then_lookup(client, auth):
    r = client.post("/api/secrets", data={"name": "t-store", "value": "abc", "ttl_seconds": "3600"}, headers=auth("user1"))
    assert r.status_code == 201
    r = client.post("/api/secrets/lookup", data={"name": "t-store"}, headers=auth("user2"))
    assert r.get_json()["value"] == "abc"


#Authentication and role-based access control
def test_no_token_rejected(client):
    r = client.get("/api/secrets")
    assert r.status_code == 401

def test_invalid_token_rejected(client):
    r = client.get("/api/secrets", headers={"Authorization": "Bearer v7_admin_" + "x" * 43})
    assert r.status_code == 401

def test_reader_cannot_store(client, auth):
    r = client.post("/api/secrets", data={"name": "t-x", "value": "v"}, headers=auth("user2"))
    assert r.status_code == 403

def test_writer_cannot_delete(client, auth):
    assert client.delete("/api/secrets/db_password", headers=auth("user1")).status_code == 403

def test_admin_can_delete(client, auth):
    client.post("/api/secrets", data={"name": "t-del", "value": "v"}, headers=auth("admin"))
    assert client.delete("/api/secrets/t-del", headers=auth("admin")).status_code == 204
    assert client.delete("/api/secrets/t-del", headers=auth("admin")).status_code == 404


#Input validation, error handling, CSRF
def test_unknown_name_is_404_not_500(client, auth):
    r = client.post("/api/secrets/lookup", data={"name": "does-not-exist"}, headers=auth("user2"))
    assert r.status_code == 404 and r.is_json

def test_invalid_name_rejected(client, auth):
    r = client.post("/api/secrets/lookup", data={"name": "../etc/passwd"}, headers=auth("user2"))
    assert r.status_code == 400

def test_bad_ttl_rejected(client, auth):
    r = client.post("/api/secrets", data={"name": "t-ttl", "value": "v", "ttl_seconds": "abc"}, headers=auth("user1"))
    assert r.status_code == 400

def test_oversized_request_rejected(client, auth):
    r = client.post("/api/secrets", data={"name": "t-big", "value": "A" * 20000}, headers=auth("user1"))
    assert r.status_code == 413

def test_browser_post_without_csrf_rejected(client):
    assert client.post("/api/secrets/lookup", data={"name": "db_password"}).status_code == 403


#Data protection 
def test_search_never_returns_values(client, auth):
    r = client.get("/api/secrets?q=db", headers=auth("user2"))
    assert r.status_code == 200
    assert all("value" not in item for item in r.get_json()["results"])

def test_values_encrypted_at_rest_in_memory():
    record = flask_app.STORE._data["db_password"]
    assert b"ci-test-value" not in record["ct"]

def test_expired_secret_is_gone(client, auth):
    client.post("/api/secrets", data={"name": "t-exp", "value": "v", "ttl_seconds": "60"}, headers=auth("user1"))
    flask_app.STORE._data["t-exp"]["expires"] = time.time() - 1
    r = client.post("/api/secrets/lookup", data={"name": "t-exp"}, headers=auth("user2"))
    assert r.status_code == 404

def test_secret_values_never_logged(client, auth):
    client.post("/api/secrets", data={"name": "t-log", "value": "NEVER-LOG-ME"}, headers=auth("user1"))
    client.post("/api/secrets/lookup", data={"name": "t-log"}, headers=auth("user2"))
    with open(flask_app.LOG_FILE) as f:
        assert "NEVER-LOG-ME" not in f.read()
