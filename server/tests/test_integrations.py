"""
Regression tests for tracehost's integrations: outbound webhooks and the
read-only API-key SIEM export.

Focus areas, mirroring test_security.py's priorities:

  1. RBAC: only admins manage webhooks and API keys.
  2. Secret hygiene: a webhook's signing secret is never returned; an API key's
     full value is shown exactly once and only its prefix thereafter.
  3. Delivery correctness: webhooks fire on new alerts, respect their minimum
     severity, and sign the payload with HMAC-SHA256 when a secret is set.
  4. SIEM export isolation: a key only ever sees its own org's data, a disabled
     key is rejected, and cursor pagination advances.

Run with:  python -m unittest discover -s tests -v
Stdlib unittest only; no real network calls are made (delivery is stubbed).
"""
import os
import sys
import json
import hmac
import hashlib
import tempfile
import unittest

# Isolated throwaway DB chosen BEFORE importing server (DB_PATH is read at import).
_TMP_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_TMP_DB.close()
os.environ["KL_DB"] = _TMP_DB.name
os.environ["KL_AUTH_MODE"] = "local"
os.environ.setdefault("KL_SECRET_KEY", "test-secret-key-not-for-production")
TEST_ADMIN_PASSWORD = "TestAdminPass123"
os.environ["KL_LOCAL_USERS"] = (
    '[{"username":"admin","password":"%s","role":"admin"}]' % TEST_ADMIN_PASSWORD)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import server  # noqa: E402

server.init_db()

_ALL_TABLES = ("records", "alerts", "agents", "policies", "audit_log",
               "users", "device_aliases", "orgs", "webhooks", "api_keys")


def _wipe_db():
    conn = server.get_db()
    for table in _ALL_TABLES:
        conn.execute(f"DELETE FROM {table}")
    conn.commit()
    conn.close()
    server._LOGIN_ATTEMPTS.clear()
    server.init_db()


class _SyncThread:
    """Stand-in for threading.Thread that runs the target synchronously on
    start(), so webhook delivery is deterministic in tests."""
    def __init__(self, target=None, args=(), kwargs=None, daemon=None):
        self._target, self._args, self._kwargs = target, args, kwargs or {}

    def start(self):
        if self._target:
            self._target(*self._args, **self._kwargs)


class IntegrationsTestCase(unittest.TestCase):
    def setUp(self):
        _wipe_db()
        server.app.config["TESTING"] = True
        self.admin = server.app.test_client()
        self.admin.post("/login", data={"username": "admin", "password": TEST_ADMIN_PASSWORD})

    def _make_viewer(self):
        r = self.admin.post("/api/users", json={"username": "val", "password": "ViewerPass123", "role": "viewer"})
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        c = server.app.test_client()
        c.post("/login", data={"username": "val", "password": "ViewerPass123"})
        return c


class WebhookRbacTests(IntegrationsTestCase):
    def test_viewer_cannot_list_or_create_webhooks(self):
        viewer = self._make_viewer()
        self.assertEqual(viewer.get("/api/webhooks").status_code, 403)
        self.assertEqual(viewer.post("/api/webhooks", json={"url": "https://x.test/h"}).status_code, 403)

    def test_admin_can_create_and_list_webhook(self):
        r = self.admin.post("/api/webhooks", json={"url": "https://x.test/hook", "min_severity": "high"})
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        listed = self.admin.get("/api/webhooks").get_json()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["url"], "https://x.test/hook")
        self.assertEqual(listed[0]["min_severity"], "high")

    def test_create_rejects_non_http_url(self):
        r = self.admin.post("/api/webhooks", json={"url": "ftp://x.test/hook"})
        self.assertEqual(r.status_code, 400)

    def test_webhook_secret_is_never_returned(self):
        self.admin.post("/api/webhooks", json={"url": "https://x.test/h", "secret": "topsecret"})
        row = self.admin.get("/api/webhooks").get_json()[0]
        self.assertNotIn("secret", row, "the signing secret must never be sent to the client")
        self.assertTrue(row["has_secret"], "has_secret should flag that a secret is configured")


class ApiKeyRbacTests(IntegrationsTestCase):
    def test_viewer_cannot_create_api_key(self):
        viewer = self._make_viewer()
        self.assertEqual(viewer.post("/api/api-keys", json={"name": "x"}).status_code, 403)
        self.assertEqual(viewer.get("/api/api-keys").status_code, 403)

    def test_full_key_returned_once_then_only_prefix(self):
        created = self.admin.post("/api/api-keys", json={"name": "Splunk"})
        self.assertEqual(created.status_code, 201)
        body = created.get_json()
        full_key = body["key"]
        self.assertTrue(full_key.startswith("thk_"))
        # The list view must expose only the prefix, never the key or its hash.
        row = self.admin.get("/api/api-keys").get_json()[0]
        self.assertNotIn("key", row)
        self.assertNotIn("key_hash", row)
        self.assertEqual(row["prefix"], full_key[:12])

    def test_create_requires_name(self):
        self.assertEqual(self.admin.post("/api/api-keys", json={}).status_code, 400)


class WebhookDeliveryTests(IntegrationsTestCase):
    def setUp(self):
        super().setUp()
        self._orig_thread = server.threading.Thread
        server.threading.Thread = _SyncThread
        self.captured = []

        def _capture(url, secret, payload_bytes, webhook_id):
            self.captured.append({
                "url": url, "secret": secret,
                "payload": json.loads(payload_bytes.decode()), "id": webhook_id,
            })
            return "200"
        self._orig_deliver = server._deliver_webhook
        server._deliver_webhook = _capture

    def tearDown(self):
        server.threading.Thread = self._orig_thread
        server._deliver_webhook = self._orig_deliver

    def _ingest_triggering_record(self, text):
        enroll = self.admin.post("/api/agents/enroll", json={"machine": "WH-TEST"})
        token = enroll.get_json()["token"]
        anon = server.app.test_client()
        return anon.post("/ingest", json={"records": [{
            "type": "keys", "machine": "WH-TEST", "user": "u", "window_title": "w",
            "process": "p.exe", "text": text,
            "ts_start": "2026-01-01T00:00:00", "ts_end": "2026-01-01T00:00:00",
        }]}, headers={"X-Token": token})

    def test_webhook_fires_on_matching_alert(self):
        self.admin.post("/api/webhooks", json={"url": "https://sink.test/h", "min_severity": "low"})
        # An SSN triggers a critical default-policy alert.
        self._ingest_triggering_record("my ssn is 123-45-6789 ok")
        self.assertEqual(len(self.captured), 1, "one webhook delivery expected")
        payload = self.captured[0]["payload"]
        self.assertEqual(payload["source"], "tracehost")
        self.assertGreaterEqual(payload["alert_count"], 1)
        self.assertTrue(any(a["severity"] == "critical" for a in payload["alerts"]))

    def test_webhook_respects_min_severity(self):
        # min_severity=critical should drop a medium-only alert.
        self.admin.post("/api/webhooks", json={"url": "https://sink.test/h", "min_severity": "critical"})
        # "anydesk" window triggers a *medium* remote-access policy, not critical.
        token = self.admin.post("/api/agents/enroll", json={"machine": "WH-TEST"}).get_json()["token"]
        anon = server.app.test_client()
        anon.post("/ingest", json={"records": [{
            "type": "keys", "machine": "WH-TEST", "user": "u",
            "window_title": "AnyDesk", "process": "anydesk.exe", "text": "hello",
            "ts_start": "2026-01-01T00:00:00", "ts_end": "2026-01-01T00:00:00",
        }]}, headers={"X-Token": token})
        self.assertEqual(self.captured, [], "a medium alert must not reach a critical-only webhook")

    def test_disabled_webhook_does_not_fire(self):
        self.admin.post("/api/webhooks", json={"url": "https://sink.test/h", "min_severity": "low"})
        wh_id = self.admin.get("/api/webhooks").get_json()[0]["id"]
        self.admin.put(f"/api/webhooks/{wh_id}", json={"enabled": False})
        self._ingest_triggering_record("ssn 123-45-6789")
        self.assertEqual(self.captured, [], "a disabled webhook must not fire")


class WebhookSignatureTests(IntegrationsTestCase):
    """Exercises the real _deliver_webhook path (signing + headers) with a
    stubbed urlopen, so no network call is made."""
    def setUp(self):
        super().setUp()
        self.requests = []
        test_self = self

        class _Resp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def _fake_urlopen(req, timeout=None):
            test_self.requests.append(req)
            return _Resp()
        self._orig = server.urllib.request.urlopen
        server.urllib.request.urlopen = _fake_urlopen

    def tearDown(self):
        server.urllib.request.urlopen = self._orig

    def test_test_endpoint_signs_payload_with_hmac(self):
        secret = "sign-me"
        self.admin.post("/api/webhooks", json={"url": "https://sink.test/h", "secret": secret})
        wh_id = self.admin.get("/api/webhooks").get_json()[0]["id"]
        r = self.admin.post(f"/api/webhooks/{wh_id}/test")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(self.requests), 1)
        req = self.requests[0]
        sig_header = req.headers.get("X-tracehost-signature")  # urllib title-cases header keys
        self.assertIsNotNone(sig_header, "a signed webhook must set X-Tracehost-Signature")
        expected = "sha256=" + hmac.new(secret.encode(), req.data, hashlib.sha256).hexdigest()
        self.assertEqual(sig_header, expected)

    def test_unsigned_webhook_has_no_signature_header(self):
        self.admin.post("/api/webhooks", json={"url": "https://sink.test/h"})
        wh_id = self.admin.get("/api/webhooks").get_json()[0]["id"]
        self.admin.post(f"/api/webhooks/{wh_id}/test")
        self.assertEqual(len(self.requests), 1)
        self.assertIsNone(self.requests[0].headers.get("X-tracehost-signature"))


class SiemExportTests(IntegrationsTestCase):
    def _new_key(self, client):
        return client.post("/api/api-keys", json={"name": "siem"}).get_json()["key"]

    def _seed_alert(self, org_id, severity="high", title="t"):
        conn = server.get_db()
        conn.execute(
            "INSERT INTO alerts (org_id,severity,category,title,detail,machine,user,created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (org_id, severity, "test", title, "d", "M", "u", "2026-01-01 00:00:00"))
        conn.commit()
        conn.close()

    def test_siem_requires_api_key(self):
        anon = server.app.test_client()
        self.assertEqual(anon.get("/api/siem/alerts").status_code, 401)

    def test_siem_alerts_scoped_to_key_org(self):
        org2 = server.create_org("Acme", "acme")
        server.create_org_admin(org2, "acmeadmin", "AcmePass123")
        org2_client = server.app.test_client()
        org2_client.post("/login", data={"username": "acmeadmin", "password": "AcmePass123"})

        self._seed_alert(1, title="org1-alert")
        self._seed_alert(org2, title="org2-alert")

        key2 = self._new_key(org2_client)
        anon = server.app.test_client()
        resp = anon.get("/api/siem/alerts", headers={"Authorization": f"Bearer {key2}"}).get_json()
        titles = {a["title"] for a in resp["alerts"]}
        self.assertEqual(titles, {"org2-alert"}, "a key must only see its own org's alerts")

    def test_siem_min_severity_filter(self):
        self._seed_alert(1, severity="low", title="low1")
        self._seed_alert(1, severity="critical", title="crit1")
        key = self._new_key(self.admin)
        anon = server.app.test_client()
        resp = anon.get("/api/siem/alerts?min_severity=high",
                        headers={"Authorization": f"Bearer {key}"}).get_json()
        sevs = {a["severity"] for a in resp["alerts"]}
        self.assertTrue(sevs <= {"high", "critical"})
        self.assertIn("critical", sevs)
        self.assertNotIn("low", sevs)

    def test_siem_events_cursor_pagination(self):
        key = self._new_key(self.admin)
        conn = server.get_db()
        for i in range(5):
            conn.execute(
                "INSERT INTO records (org_id,type,machine,user,text,ts_end,received_at) "
                "VALUES (1,'keys','M','u',?,?,?)",
                (f"rec{i}", "2026-01-01T00:00:00", "2026-01-01 00:00:00"))
        conn.commit()
        conn.close()
        anon = server.app.test_client()
        page1 = anon.get("/api/siem/events?limit=2", headers={"X-Api-Key": key}).get_json()
        self.assertEqual(page1["count"], 2)
        page2 = anon.get(f"/api/siem/events?limit=2&after_id={page1['next_after_id']}",
                         headers={"X-Api-Key": key}).get_json()
        self.assertEqual(page2["count"], 2)
        ids1 = {e["id"] for e in page1["events"]}
        ids2 = {e["id"] for e in page2["events"]}
        self.assertTrue(ids1.isdisjoint(ids2), "pages must not overlap")

    def test_disabled_key_is_rejected(self):
        created = self.admin.post("/api/api-keys", json={"name": "siem"}).get_json()
        key, key_id = created["key"], created["id"]
        self.admin.post(f"/api/api-keys/{key_id}/toggle")  # disable
        anon = server.app.test_client()
        r = anon.get("/api/siem/alerts", headers={"Authorization": f"Bearer {key}"})
        self.assertEqual(r.status_code, 401, "a disabled key must be rejected")


if __name__ == "__main__":
    unittest.main()
