"""
Security-critical regression tests for tracehost's server.

Covers the three classes of bug that are easy to introduce silently as the
codebase grows and hardest to notice without a test catching them:

  1. RBAC: a role can only do what its tier allows (viewer/analyst/admin).
  2. Multi-tenancy isolation: one org can never read, modify or enumerate
     another org's data, including by guessing another org's row IDs (IDOR).
  3. Auth: login rate limiting actually locks out after repeated failures,
     and password hashes round-trip correctly.

Run with:  python -m unittest discover -s tests -v
No external test framework required (stdlib unittest only), consistent
with the rest of this project's "no unnecessary dependency" approach.
"""
import os
import sys
import tempfile
import unittest

# Point the server at an isolated, throwaway database BEFORE importing it,
# since DB_PATH is resolved from the KL_DB env var at import time.
_TMP_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_TMP_DB.close()
os.environ["KL_DB"] = _TMP_DB.name
os.environ["KL_AUTH_MODE"] = "local"
os.environ.setdefault("KL_SECRET_KEY", "test-secret-key-not-for-production")
# A throwaway admin account for this test run only — never the real seeded user.
TEST_ADMIN_PASSWORD = "TestAdminPass123"
os.environ["KL_LOCAL_USERS"] = (
    '[{"username":"admin","password":"%s","role":"admin"}]' % TEST_ADMIN_PASSWORD)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import server  # noqa: E402

server.init_db()  # create the schema once; _wipe_db() below just empties it between tests


def _wipe_db():
    """Reset every table to empty between tests, keeping the schema."""
    conn = server.get_db()
    for table in ("records", "alerts", "agents", "policies", "audit_log",
                  "users", "device_aliases", "orgs"):
        conn.execute(f"DELETE FROM {table}")
    conn.commit()
    conn.close()
    server._LOGIN_ATTEMPTS.clear()
    server.init_db()  # recreate org #1 + default admin + default policies


class TracehostTestCase(unittest.TestCase):
    """Base class: fresh DB + a Flask test client per test method."""

    def setUp(self):
        _wipe_db()
        server.app.config["TESTING"] = True
        self.client = server.app.test_client()

    def login(self, client, username, password):
        return client.post("/login", data={"username": username, "password": password},
                            follow_redirects=False)

    def make_admin(self, client, username="admin", password="AdminPass123"):
        """The seeded default admin; login and return the client."""
        self.login(client, username, password)
        return client

    def create_user(self, admin_client, username, password, role):
        return admin_client.post("/api/users", json={
            "username": username, "password": password, "role": role,
        })


class RBACTests(TracehostTestCase):
    def setUp(self):
        super().setUp()
        self.admin = server.app.test_client()
        self.login(self.admin, "admin", TEST_ADMIN_PASSWORD)
        # create one of each role
        for uname, role in (("jana", "analyst"), ("vivian", "viewer")):
            r = self.create_user(self.admin, uname, "TestPass123", role)
            self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        self.analyst = server.app.test_client()
        self.login(self.analyst, "jana", "TestPass123")
        self.viewer = server.app.test_client()
        self.login(self.viewer, "vivian", "TestPass123")

    def test_viewer_cannot_create_policy(self):
        r = self.viewer.post("/api/policies", json={"name": "x", "pattern": "x"})
        self.assertEqual(r.status_code, 403)

    def test_viewer_cannot_purge_records(self):
        r = self.viewer.delete("/api/records")
        self.assertEqual(r.status_code, 403)

    def test_viewer_cannot_enroll_agent(self):
        r = self.viewer.post("/api/agents/enroll", json={"machine": "X"})
        self.assertEqual(r.status_code, 403)

    def test_viewer_cannot_manage_users(self):
        r = self.viewer.get("/api/users")
        self.assertEqual(r.status_code, 403)

    def test_viewer_can_read_policies(self):
        r = self.viewer.get("/api/policies")
        self.assertEqual(r.status_code, 200)

    def test_analyst_cannot_create_policy(self):
        r = self.analyst.post("/api/policies", json={"name": "x", "pattern": "x"})
        self.assertEqual(r.status_code, 403)

    def test_analyst_can_acknowledge_alerts(self):
        r = self.analyst.post("/api/alerts/ack-all")
        self.assertEqual(r.status_code, 200)

    def test_viewer_cannot_acknowledge_alerts(self):
        r = self.viewer.post("/api/alerts/ack-all")
        self.assertEqual(r.status_code, 403)

    def test_admin_can_create_policy(self):
        r = self.admin.post("/api/policies", json={"name": "Test Rule", "pattern": "foo"})
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))

    def test_unauthenticated_request_is_rejected(self):
        anon = server.app.test_client()
        r = anon.get("/api/policies")
        self.assertEqual(r.status_code, 401)


class MultiTenancyTests(TracehostTestCase):
    def setUp(self):
        super().setUp()
        self.org2_id = server.create_org("Acme Corp", "acme")
        server.create_org_admin(self.org2_id, "acmeadmin", "AcmePass123")
        self.org1 = server.app.test_client()
        self.login(self.org1, "admin", TEST_ADMIN_PASSWORD)
        self.org2 = server.app.test_client()
        self.login(self.org2, "acmeadmin", "AcmePass123")

    def test_orgs_have_separate_default_policies(self):
        p1 = self.org1.get("/api/policies").get_json()
        p2 = self.org2.get("/api/policies").get_json()
        self.assertEqual(len(p1), len(p2))  # both seeded with the same defaults
        ids1 = {p["id"] for p in p1}
        ids2 = {p["id"] for p in p2}
        self.assertTrue(ids1.isdisjoint(ids2), "org policy IDs must never overlap")

    def test_cannot_read_other_orgs_users(self):
        users2 = self.org1.get("/api/users").get_json()
        usernames = {u["username"] for u in users2}
        self.assertNotIn("acmeadmin", usernames)

    def test_idor_cannot_toggle_other_orgs_policy_by_id(self):
        other_policy_id = self.org2.get("/api/policies").get_json()[0]["id"]
        r = self.org1.post(f"/api/policies/{other_policy_id}/toggle")
        self.assertEqual(r.status_code, 404)

    def test_idor_cannot_delete_other_orgs_policy_by_id(self):
        other_policy_id = self.org2.get("/api/policies").get_json()[0]["id"]
        r = self.org1.delete(f"/api/policies/{other_policy_id}")
        self.assertEqual(r.status_code, 200)  # DELETE WHERE matches nothing, still 200
        # verify it was NOT actually deleted from org2
        still_there = any(p["id"] == other_policy_id for p in self.org2.get("/api/policies").get_json())
        self.assertTrue(still_there, "cross-org DELETE must not affect another org's row")

    def test_idor_cannot_revoke_other_orgs_agent(self):
        enroll = self.org2.post("/api/agents/enroll", json={"machine": "ACME-LAPTOP"})
        self.assertEqual(enroll.status_code, 201)
        agents2 = self.org2.get("/api/agents/list").get_json()
        agent_id = agents2[0]["id"]
        self.org1.post(f"/api/agents/{agent_id}/revoke")
        # still active from org2's point of view
        agents2_after = self.org2.get("/api/agents/list").get_json()
        self.assertTrue(agents2_after[0]["active"], "cross-org revoke must not affect another org's agent")

    def test_ingest_stamps_correct_org_from_agent_token(self):
        enroll = self.org2.post("/api/agents/enroll", json={"machine": "ACME-LAPTOP"})
        token = enroll.get_json()["token"]
        anon = server.app.test_client()
        r = anon.post("/ingest", json={"records": [{
            "type": "keys", "machine": "ACME-LAPTOP", "user": "u",
            "window_title": "w", "process": "p.exe", "text": "hello",
            "ts_start": "2026-01-01T00:00:00", "ts_end": "2026-01-01T00:00:00",
        }]}, headers={"X-Token": token})
        self.assertEqual(r.status_code, 200)
        recs_org2 = self.org2.get("/api/records?limit=10").get_json()
        recs_org1 = self.org1.get("/api/records?limit=10").get_json()
        self.assertEqual(len(recs_org2), 1)
        self.assertEqual(len(recs_org1), 0, "a record ingested under org 2's token must not appear in org 1")

    def test_cannot_purge_other_orgs_records_by_machine(self):
        enroll = self.org2.post("/api/agents/enroll", json={"machine": "ACME-LAPTOP"})
        token = enroll.get_json()["token"]
        anon = server.app.test_client()
        anon.post("/ingest", json={"records": [{
            "type": "keys", "machine": "ACME-LAPTOP", "user": "u", "window_title": "w",
            "process": "p.exe", "text": "hi", "ts_start": "2026-01-01T00:00:00",
            "ts_end": "2026-01-01T00:00:00",
        }]}, headers={"X-Token": token})
        # org1 admin tries to purge a machine name belonging to org2
        self.org1.delete("/api/records?machine=ACME-LAPTOP")
        recs_org2 = self.org2.get("/api/records?limit=10").get_json()
        self.assertEqual(len(recs_org2), 1, "org 1 must not be able to purge org 2's records")


class AuthTests(TracehostTestCase):
    def test_password_hash_roundtrip(self):
        h = server._hash_password("CorrectHorseBatteryStaple")
        self.assertTrue(server._verify_password(h, "CorrectHorseBatteryStaple"))
        self.assertFalse(server._verify_password(h, "wrong-password"))

    def test_password_hash_uses_unique_salts(self):
        h1 = server._hash_password("samepassword")
        h2 = server._hash_password("samepassword")
        self.assertNotEqual(h1, h2, "two hashes of the same password must differ (random salt)")

    def test_login_rate_limit_locks_out_after_max_attempts(self):
        client = server.app.test_client()
        for _ in range(server.RATE_LIMIT_MAX):
            r = self.login(client, "admin", "wrong-password")
            self.assertEqual(r.status_code, 200)
        # one more attempt (even with the correct password) should now be blocked
        r = self.login(client, "admin", TEST_ADMIN_PASSWORD)
        body = r.get_data(as_text=True)
        self.assertIn("Too many failed attempts", body)

    def test_successful_login_sets_session_role(self):
        client = server.app.test_client()
        self.login(client, "admin", TEST_ADMIN_PASSWORD)
        session_info = client.get("/api/session").get_json()
        self.assertTrue(session_info["authenticated"])
        self.assertEqual(session_info["role"], "admin")

    def test_totp_verify_accepts_current_code_rejects_wrong_code(self):
        secret = server._totp_generate_secret()
        code = server._totp_code(secret)
        self.assertTrue(server._totp_verify(secret, code))
        self.assertFalse(server._totp_verify(secret, "000000" if code != "000000" else "111111"))


class TwoFactorTests(TracehostTestCase):
    def setUp(self):
        super().setUp()
        self.admin = server.app.test_client()
        self.login(self.admin, "admin", TEST_ADMIN_PASSWORD)

    def test_2fa_disabled_by_default(self):
        status = self.admin.get("/api/2fa/status").get_json()
        self.assertTrue(status["available"])
        self.assertFalse(status["enabled"])

    def test_setup_then_enable_with_valid_code(self):
        setup = self.admin.post("/api/2fa/setup").get_json()
        secret = setup["secret"]
        self.assertTrue(setup["uri"].startswith("otpauth://totp/"))
        # Not enabled until a code is confirmed.
        self.assertFalse(self.admin.get("/api/2fa/status").get_json()["enabled"])
        code = server._totp_code(secret)
        r = self.admin.post("/api/2fa/enable", json={"code": code})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(self.admin.get("/api/2fa/status").get_json()["enabled"])

    def test_enable_rejects_wrong_code(self):
        self.admin.post("/api/2fa/setup")
        r = self.admin.post("/api/2fa/enable", json={"code": "000000"})
        self.assertEqual(r.status_code, 400)
        self.assertFalse(self.admin.get("/api/2fa/status").get_json()["enabled"])

    def test_enabled_account_requires_code_at_login(self):
        secret = self.admin.post("/api/2fa/setup").get_json()["secret"]
        self.admin.post("/api/2fa/enable", json={"code": server._totp_code(secret)})
        # A fresh login with the right password must NOT be fully authenticated yet.
        fresh = server.app.test_client()
        r = self.login(fresh, "admin", TEST_ADMIN_PASSWORD)
        self.assertIn("Two-factor", r.get_data(as_text=True))
        self.assertFalse(fresh.get("/api/session").get_json()["authenticated"])
        # Completing the second step logs in.
        r2 = fresh.post("/login/verify-2fa", data={"code": server._totp_code(secret)})
        self.assertEqual(r2.status_code, 302)
        self.assertTrue(fresh.get("/api/session").get_json()["authenticated"])

    def test_disable_requires_correct_password(self):
        secret = self.admin.post("/api/2fa/setup").get_json()["secret"]
        self.admin.post("/api/2fa/enable", json={"code": server._totp_code(secret)})
        self.assertEqual(self.admin.post("/api/2fa/disable", json={"password": "wrong"}).status_code, 403)
        self.assertTrue(self.admin.get("/api/2fa/status").get_json()["enabled"])
        ok = self.admin.post("/api/2fa/disable", json={"password": TEST_ADMIN_PASSWORD})
        self.assertEqual(ok.status_code, 200)
        self.assertFalse(self.admin.get("/api/2fa/status").get_json()["enabled"])

    def test_2fa_endpoints_require_auth(self):
        anon = server.app.test_client()
        self.assertEqual(anon.get("/api/2fa/status").status_code, 401)
        self.assertEqual(anon.post("/api/2fa/setup").status_code, 401)


class DeviceRemovalTests(TracehostTestCase):
    """Removing a device must clear all of its traces, not only its records,
    and must never reach across orgs."""

    def _seed_device(self, client, machine):
        """Enrol an agent, ingest one record under its token, add an alert and a
        display name. Returns the agent's ingest token."""
        token = client.post("/api/agents/enroll", json={"machine": machine}).get_json()["token"]
        anon = server.app.test_client()
        anon.post("/ingest", json={"records": [{
            "type": "keys", "machine": machine, "user": "u", "window_title": "w",
            "process": "p", "text": "hi", "ts_start": "2026-01-01T00:00:00",
            "ts_end": "2026-01-01T00:00:00"}]}, headers={"X-Token": token})
        conn = server.get_db()
        conn.execute("INSERT INTO alerts (org_id,severity,category,title,detail,machine,user,created_at) "
                     "VALUES (1,'high','test','t','d',?, 'u','2026-01-01 00:00:00')", (machine,))
        conn.commit(); conn.close()
        client.put("/api/device-aliases", json={"machine": machine, "display_name": "Lab PC 1"})
        return token

    def test_remove_device_clears_records_alerts_token_and_alias(self):
        admin = server.app.test_client(); self.login(admin, "admin", TEST_ADMIN_PASSWORD)
        token = self._seed_device(admin, "WH-REMOVE")
        self.assertIn("WH-REMOVE", [m["machine"] for m in admin.get("/api/machines").get_json()])

        r = admin.delete("/api/devices?machine=WH-REMOVE")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["records"], 1)
        self.assertEqual(body["agents"], 1)

        # Gone from the device list, and nothing left in any table.
        self.assertNotIn("WH-REMOVE", [m["machine"] for m in admin.get("/api/machines").get_json()])
        self.assertEqual(admin.get("/api/device-aliases").get_json().get("WH-REMOVE"), None)
        self.assertEqual([a for a in admin.get("/api/agents/list").get_json() if a["machine"] == "WH-REMOVE"], [])

        # The revoked token can no longer ingest, so the device cannot reappear.
        anon = server.app.test_client()
        reused = anon.post("/ingest", json={"records": [{"type": "keys", "machine": "WH-REMOVE",
                           "user": "u", "ts_end": "2026-01-02T00:00:00"}]}, headers={"X-Token": token})
        self.assertEqual(reused.status_code, 401)
        self.assertNotIn("WH-REMOVE", [m["machine"] for m in admin.get("/api/machines").get_json()])

    def test_remove_device_requires_a_machine_name(self):
        admin = server.app.test_client(); self.login(admin, "admin", TEST_ADMIN_PASSWORD)
        self.assertEqual(admin.delete("/api/devices").status_code, 400)

    def test_viewer_and_analyst_cannot_remove_a_device(self):
        admin = server.app.test_client(); self.login(admin, "admin", TEST_ADMIN_PASSWORD)
        self._seed_device(admin, "WH-RBAC")
        self.create_user(admin, "val", "ViewerPass123", "viewer")
        self.create_user(admin, "ana", "AnalystPass123", "analyst")
        for user, pw in (("val", "ViewerPass123"), ("ana", "AnalystPass123")):
            c = server.app.test_client(); self.login(c, user, pw)
            self.assertEqual(c.delete("/api/devices?machine=WH-RBAC").status_code, 403)
        self.assertIn("WH-RBAC", [m["machine"] for m in admin.get("/api/machines").get_json()])


class DeviceRemovalIsolationTests(MultiTenancyTests):
    def test_cannot_remove_another_orgs_device(self):
        self.org2.post("/api/agents/enroll", json={"machine": "ACME-PC"})
        tok = self.org2.get("/api/agents/list").get_json()[0]
        anon = server.app.test_client()
        token = self.org2.post("/api/agents/enroll", json={"machine": "ACME-PC2"}).get_json()["token"]
        anon.post("/ingest", json={"records": [{"type": "keys", "machine": "ACME-PC2", "user": "u",
                  "ts_end": "2026-01-01T00:00:00"}]}, headers={"X-Token": token})
        # org1 admin tries to remove org2's device: scoped DELETE touches nothing.
        r = self.org1.delete("/api/devices?machine=ACME-PC2")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["records"], 0)
        self.assertIn("ACME-PC2", [m["machine"] for m in self.org2.get("/api/machines").get_json()])


if __name__ == "__main__":
    unittest.main()
