"""Isolated tests: no connection to Supabase and no real credentials."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from utils import user_management as um
from utils.auth import hash_password, verify_password, register_user


ADMIN_PASSWORD = "Unit test admin passphrase"
NEW_PASSWORD = "Unit test different passphrase"


class DuplicateError(Exception):
    code = "23505"


class Query:
    def __init__(self, db, table):
        self.db = db
        self.table = table
        self.filters = {}
        self.payload = None
        self.columns = "*"
        self.bounds = None
        self.returning = None

    def select(self, columns):
        self.columns = columns
        self.db.selected.append(columns)
        return self

    def eq(self, key, value):
        self.filters[key] = value
        return self

    def limit(self, n):
        self.bounds = (0, n - 1)
        return self

    def order(self, *args):
        return self

    def range(self, start, end):
        self.bounds = (start, end)
        return self

    def insert(self, payload, returning=None):
        self.payload = payload.copy()
        self.returning = returning
        return self

    def execute(self):
        if self.payload is not None:
            if self.db.insert_error:
                raise self.db.insert_error
            self.db.inserts.append((self.payload, self.returning))
            self.db.users.append(dict(self.payload, id=2, created_at="2026-12-27"))
            return SimpleNamespace(data=[])
        records = [
            r for r in self.db.users
            if all(r.get(key) == value for key, value in self.filters.items())
        ]
        if self.bounds:
            records = records[self.bounds[0]:self.bounds[1]+1]
        return SimpleNamespace(data=[
            {k: r.get(k) for k in self.columns.split(",")} for r in records
        ])


class Database:
    def __init__(self):
        salt, digest = hash_password(ADMIN_PASSWORD)
        self.users = [
            dict(id=1, username="admin", username_key="admin",
                 display_name="Test Administrator", role="security_admin",
                 salt=salt, password_hash=digest, created_at="2026-12-27")
        ]
        self.inserts = []
        self.selected = []
        self.insert_error = None

    def table(self, table):
        assert table == "security_users"
        return Query(self, table)


class TestManagedUsers(unittest.TestCase):
    def setUp(self):
        self.db = Database()
        self.actor = {"user_id": 1, "role": "security_admin"}
        p = patch.object(um.persistence, "context", return_value=(self.db, self.actor))
        self.context = p.start()
        self.addCleanup(p.stop)
        p = patch.object(um.persistence, "audit")
        self.audit = p.start()
        self.addCleanup(p.stop)

    def create(self, username="Test_Analyst", role="security_analyst",
               password=NEW_PASSWORD, confirmation=ADMIN_PASSWORD):
        return um.create_managed_user(username, "Test Analyst", password, role, confirmation)

    def test_public_registration_stays_disabled(self):
        with self.assertRaises(PermissionError):
            register_user("new", "New", NEW_PASSWORD, "security_admin")

    def test_analyst_cannot_list_or_create(self):
        self.actor["role"] = "security_analyst"
        with self.assertRaises(PermissionError):
            um.list_managed_users()
        with self.assertRaises(PermissionError):
            self.create(role="security_admin")
        self.assertEqual(self.db.selected, [])
        self.assertEqual(self.db.inserts, [])

    def test_unauthenticated_cannot_list_or_create(self):
        self.context.side_effect = PermissionError("Login diperlukan")
        for operation in (um.list_managed_users, self.create):
            with self.assertRaises(PermissionError):
                operation()
        self.assertEqual(self.db.inserts, [])
        self.audit.assert_not_called()

    def test_stale_admin_role_is_denied(self):
        self.db.users[0]["role"] = "security_analyst"
        with self.assertRaises(PermissionError):
            um.list_managed_users()
        with self.assertRaises(PermissionError):
            self.create()
        self.assertEqual(self.db.inserts, [])

    def test_valid_create(self):
        self.assertTrue(self.create())
        [(payload, returning)] = self.db.inserts
        self.assertEqual(returning, "minimal")
        self.assertEqual(payload["username_key"], "test_analyst")
        self.assertEqual(payload["role"], "security_analyst")
        self.assertNotIn("password", payload)
        self.assertNotIn("id", payload)
        self.assertNotIn("id_text", payload)
        self.assertTrue(verify_password(NEW_PASSWORD, payload["salt"], payload["password_hash"]))
        self.assertEqual([c.args[1] for c in self.audit.call_args_list], ["requested", "success"])
        # Neither any plaintext password nor credential material enters the audit.
        logs = repr(self.audit.call_args_list)
        for secret in (ADMIN_PASSWORD, NEW_PASSWORD, payload["salt"], payload["password_hash"]):
            self.assertNotIn(secret, logs)

    def test_admin_can_create_another_admin_with_confirmation(self):
        self.assertTrue(self.create(role="security_admin"))
        self.assertEqual(self.db.inserts[0][0]["role"], "security_admin")

    def test_wrong_admin_password_denied(self):
        with self.assertRaises(PermissionError):
            self.create(confirmation="wrong")
        self.assertEqual(self.db.inserts, [])
        self.assertEqual(self.audit.call_args.args[1], "denied")

    def test_short_password_is_denied(self):
        with self.assertRaises(um.UserManagementError):
            self.create(password="short")
        self.assertEqual(self.db.inserts, [])

    def test_invalid_role_is_denied(self):
        with self.assertRaises(um.UserManagementError):
            self.create(role="postgres")
        self.assertEqual(self.db.inserts, [])

    def test_invalid_username_is_denied(self):
        with self.assertRaises(um.UserManagementError):
            self.create(username="bad username")
        self.assertEqual(self.db.inserts, [])

    def test_admin_password_cannot_be_reused_for_new_user(self):
        with self.assertRaises(um.UserManagementError):
            self.create(password=ADMIN_PASSWORD)
        self.assertEqual(self.db.inserts, [])

    def test_case_insensitive_duplicate_denied(self):
        with self.assertRaises(um.UserManagementError):
            self.create(username="ADMIN")
        self.assertEqual(self.db.inserts, [])

    def test_concurrent_duplicate_is_denied(self):
        self.db.insert_error = DuplicateError()
        with self.assertRaisesRegex(um.UserManagementError, "sudah terdaftar"):
            self.create()
        self.assertEqual(self.audit.call_args.args[1], "failed")
        self.assertEqual(self.db.inserts, [])

    def test_list_does_not_include_password_material(self):
        users = um.list_managed_users()
        self.assertEqual(set(users[0]), set(um.PUBLIC_COLUMNS.split(",")))
        self.assertNotIn("password_hash", self.db.selected[0])
        self.assertEqual(self.db.selected[1], um.PUBLIC_COLUMNS)

    def test_audit_preflight_fails_closed(self):
        self.audit.side_effect = RuntimeError("unavailable")
        with self.assertRaisesRegex(um.UserManagementError, "Akun belum dibuat"):
            self.create()
        self.assertEqual(self.db.inserts, [])

    def test_audit_completion_error_returns_warning(self):
        self.audit.side_effect = [None, RuntimeError("unavailable")]
        self.assertFalse(self.create())
        self.assertEqual(len(self.db.inserts), 1)

    def test_uncertain_insert_does_not_expose_exception(self):
        self.db.insert_error = RuntimeError("internal sensitive details")
        with self.assertRaisesRegex(um.UserManagementError, "belum dapat dipastikan") as err:
            self.create()
        self.assertNotIn("internal sensitive details", str(err.exception))
        self.assertEqual(self.audit.call_args.args[1], "unknown")


if __name__ == "__main__":
    unittest.main()
