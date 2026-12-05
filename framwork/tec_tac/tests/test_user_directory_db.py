"""core.user_directory 1.0.1 against a real Django test database (Core 1.18.68).

The in-memory regression (tests/user-directory-1.18.67.py and 1.18.68.py) fakes the user table. This module runs the real people query on
real Tactical ``User`` and ``Role`` rows, so the real ``values()``, ``icontains``, offset slice and ``agent__isnull`` run on the Django
version of the server (4.2 and 5.2).

Run only through Django's test runner, on the dev server or the pipeline validator (Django is not installed on the development PC)::

    python manage.py test tec_tac.tests.test_user_directory_db

Django creates and destroys a separate test database before this TestCase runs. Only two things are patched: the caller walk, which
cannot identify a module in a test run, and the registry of registered permissions, which lists installed modules.
"""
from __future__ import annotations

from unittest import mock

from accounts.models import Role, User
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from model_bakery import baker

from tec_tac import resources, user_directory
from tec_tac.models import ExtensionRolePermission

PERM = "hadedaremote.manage"
ROW_KEYS = {"id", "username", "first_name", "last_name", "display_name", "role_id", "role_name", "active"}


def _service() -> resources.ResourceAccessContext:
    # The audited global service context as the module receives it. The audit row is written when Core makes the context, not on a read,
    # so the test builds the same object and needs no permission rows for the people-read assertions.
    return resources.ResourceAccessContext(service_actor="hadedaremote", service_purpose="user directory test", trusted_global=True)


class _DirectoryBase(TestCase):
    password = "TecTac-Directory-Test-Only!123"

    def setUp(self):
        caller = mock.patch.object(
            user_directory, "calling_module_for_core_provider", return_value=mock.Mock(module_id="hadedaremote")
        )
        registry = mock.patch.object(user_directory.rbac, "registered_permissions", return_value=frozenset({PERM}))
        caller.start()
        registry.start()
        self.addCleanup(caller.stop)
        self.addCleanup(registry.stop)
        self.assertEqual(connection.settings_dict["NAME"], str(connection.creation._get_test_db_name()), "must run on Django's test database")

    def make_user(self, username, **fields):
        user = User(username=username, **fields)
        user.set_password(self.password)
        user.save()
        return user


class UserDirectoryPeopleReadTests(_DirectoryBase):
    """The people read on real rows: one query, the right people, the right keys."""

    def setUp(self):
        super().setUp()
        self.role = Role.objects.create(name="Directory test technician")
        self.alice = self.make_user("dir_alice", first_name="Alice", last_name="Zulu", role=self.role, email="alice@example.test")
        self.bob = self.make_user("dir_bob", first_name="Bob", last_name="Smith", role=self.role)
        self.norole = self.make_user("dir_norole")
        self.percent = self.make_user("dir_100%_done", first_name="Pat", last_name="Under_score")
        self.inactive = self.make_user("dir_inactive", is_active=False, role=self.role)
        self.installer = self.make_user("dir_installer", is_installer_user=True, role=self.role)
        self.blocked = self.make_user("dir_blocked", block_dashboard_login=True, role=self.role)
        self.agent_user = self.make_user("dir_agent", agent=baker.make("agents.Agent"))

    def test_search_is_one_query_and_lists_only_active_people(self):
        with self.assertNumQueries(1):
            out = user_directory.search_people(context=_service(), search="dir_")
        names = [row["username"] for row in out["data"]]
        self.assertEqual(names, sorted(names), "ordered by username")
        self.assertEqual(set(names), {"dir_alice", "dir_bob", "dir_norole", "dir_100%_done"})
        for hidden in ("dir_inactive", "dir_installer", "dir_agent", "dir_blocked"):
            self.assertNotIn(hidden, names)
        self.assertEqual((out["page"], out["page_size"], out["has_more"]), (1, 100, False))

    def test_rows_hold_exactly_the_eight_keys_and_the_role_name(self):
        with self.assertNumQueries(1):
            out = user_directory.search_people(context=_service(), search="dir_alice")
        self.assertEqual(len(out["data"]), 1)
        row = out["data"][0]
        self.assertEqual(set(row), ROW_KEYS)
        self.assertEqual(tuple(row), user_directory.ROW_FIELDS)
        self.assertEqual((row["id"], row["role_id"], row["role_name"], row["active"]), (self.alice.id, self.role.id, self.role.name, True))
        self.assertEqual(row["display_name"], "Alice Zulu")
        text = repr(row)
        self.assertNotIn("alice@example.test", text)
        self.assertNotIn("pbkdf2", text)
        self.assertNotIn(self.alice.password, text)

    def test_a_person_with_no_role_has_none_for_role_and_the_username_for_display_name(self):
        with self.assertNumQueries(1):
            row = user_directory.get_person(self.norole.id, context=_service())
        self.assertIsNone(row["role_id"])
        self.assertIsNone(row["role_name"])
        self.assertEqual(row["display_name"], "dir_norole")

    def test_search_matches_username_first_and_last_name_ignoring_case(self):
        for term, expected in (("ALICE", {self.alice.id}), ("zulu", {self.alice.id}), ("bOb", {self.bob.id}), ("smith", {self.bob.id}), ("  Pat  ", {self.percent.id})):
            ids = {row["id"] for row in user_directory.search_people(context=_service(), search=term)["data"]}
            self.assertEqual(ids, expected, term)

    def test_percent_and_underscore_in_search_are_plain_text(self):
        def ids(term):
            return {row["id"] for row in user_directory.search_people(context=_service(), search=term)["data"]}

        self.assertEqual(ids("100%"), {self.percent.id})
        self.assertEqual(ids("dir_%_done"), set(), "% is not a wildcard")
        self.assertEqual(ids("Under_score"), {self.percent.id})
        self.assertEqual(ids("Under-score"), set())
        self.assertEqual(ids("dir_a_ice"), set(), "_ is not a wildcard")

    def test_has_more_comes_from_the_one_extra_row_and_pages_do_not_overlap(self):
        for n in range(5):
            self.make_user(f"dir_page{n}", role=self.role)
        with self.assertNumQueries(1):
            first = user_directory.search_people(context=_service(), search="dir_page", page_size=2)
        self.assertEqual((len(first["data"]), first["has_more"], first["page_size"]), (2, True, 2))
        second = user_directory.search_people(context=_service(), search="dir_page", page=2, page_size=2)
        last = user_directory.search_people(context=_service(), search="dir_page", page=3, page_size=2)
        self.assertEqual((len(second["data"]), second["has_more"]), (2, True))
        self.assertEqual((len(last["data"]), last["has_more"]), (1, False))
        seen = [row["id"] for page in (first, second, last) for row in page["data"]]
        self.assertEqual(len(seen), len(set(seen)))
        self.assertEqual([row["username"] for page in (first, second, last) for row in page["data"]], [f"dir_page{n}" for n in range(5)])

    def test_get_person_and_get_people_are_one_query_each_and_hide_the_excluded(self):
        with self.assertNumQueries(1):
            row = user_directory.get_person(self.bob.id, context=_service())
        self.assertEqual(row["username"], "dir_bob")
        for hidden in (self.inactive, self.installer, self.agent_user, self.blocked):
            with self.assertRaises(user_directory.PersonNotFound):
                user_directory.get_person(hidden.id, context=_service())
        ids = [self.bob.id, self.alice.id, self.inactive.id, self.installer.id, self.agent_user.id, self.blocked.id, 99999999]
        with self.assertNumQueries(1):
            rows = user_directory.get_people(ids, context=_service())
        self.assertEqual([row["id"] for row in rows], sorted([self.alice.id, self.bob.id]))
        self.assertTrue(all(set(row) == ROW_KEYS for row in rows))


class UserDirectoryPersonPathTests(_DirectoryBase):
    """The person path: the authority reads come first, and a person without can_list_accounts reads nothing from the user table."""

    def setUp(self):
        super().setUp()
        self.target = self.make_user("dir_target", first_name="Target", last_name="Person")
        self.with_flag = Role.objects.create(name="Directory test with list accounts", can_list_accounts=True)
        self.without_flag = Role.objects.create(name="Directory test without list accounts", can_list_accounts=False)
        for role in (self.with_flag, self.without_flag):
            ExtensionRolePermission.objects.create(role_id=role.id, codename=PERM, granted=True)

    def _fresh(self, role, username):
        # A fresh object, so the role cache is read in the captured block and counted.
        return User.objects.get(pk=self.make_user(username, role=role).pk)

    @staticmethod
    def _people_reads(captured):
        # The people read is the one statement that filters on the agent link and the dashboard block.
        return [q["sql"] for q in captured if "block_dashboard_login" in q["sql"] and "agent_id" in q["sql"]]

    def test_a_person_without_can_list_accounts_is_refused_before_the_people_read(self):
        caller = self._fresh(self.without_flag, "dir_caller_noflag")
        for call in (
            lambda: user_directory.search_people(context=resources.user_context(caller), permission=PERM),
            lambda: user_directory.get_person(self.target.id, context=resources.user_context(caller), permission=PERM),
            lambda: user_directory.get_people([self.target.id], context=resources.user_context(caller), permission=PERM),
        ):
            with CaptureQueriesContext(connection) as captured, self.assertRaises(user_directory.DirectoryPermissionDenied) as raised:
                call()
            self.assertEqual(raised.exception.code, "directory_permission_required")
            self.assertEqual(self._people_reads(captured.captured_queries), [], "the user table is not read for a refused person")

    def test_a_person_with_the_module_permission_and_can_list_accounts_passes_after_a_few_authority_reads(self):
        caller = self._fresh(self.with_flag, "dir_caller_flag")
        with CaptureQueriesContext(connection) as captured:
            out = user_directory.search_people(context=resources.user_context(caller), permission=PERM, search="dir_target")
        self.assertEqual([row["username"] for row in out["data"]], ["dir_target"])
        reads = self._people_reads(captured.captured_queries)
        self.assertEqual(len(reads), 1, "exactly one people read")
        self.assertEqual(captured.captured_queries[-1]["sql"], reads[0], "the authority reads come before the people read")
        authority = len(captured.captured_queries) - 1
        self.assertGreaterEqual(authority, 1, "the role and the module permission are read")
        self.assertLessEqual(authority, 4, "a few small authority reads, no more")

    def test_can_list_accounts_without_the_module_permission_is_refused(self):
        bare = Role.objects.create(name="Directory test flag only", can_list_accounts=True)
        caller = self._fresh(bare, "dir_caller_flag_only")
        with CaptureQueriesContext(connection) as captured, self.assertRaises(user_directory.DirectoryPermissionDenied):
            user_directory.search_people(context=resources.user_context(caller), permission=PERM)
        self.assertEqual(self._people_reads(captured.captured_queries), [])

    def test_the_service_context_needs_no_can_list_accounts(self):
        with self.assertNumQueries(1):
            out = user_directory.search_people(context=_service(), search="dir_target")
        self.assertEqual([row["username"] for row in out["data"]], ["dir_target"])
