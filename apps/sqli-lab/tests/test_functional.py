import importlib.util
import os
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
        "target", Path(__file__).parents[1] / "app/server.py"
                  )
target = importlib.util.module_from_spec(spec)
spec.loader.exec_module(target)


class Functional(unittest.TestCase):
    def test_health(self):
        self.assertEqual(target.dispatch("/health", { })[0], 200)

    def test_lookup(self):
        self.assertEqual(target.lookup("alice"), [("alice", "reader")])

    def test_unknown_user(self):
        self.assertEqual(target.lookup("missing"), [])

    def test_sql_injection_is_not_accepted(self):
        self.assertEqual(target.lookup("'OR 1--"), [])

    def test_admin_denied(self):
        self.assertEqual(target.dispatch("/admin", { })[0], 403)

    def test_admin_allowed(self):
        os.environ["ADMIN_TOKEN"] = "LOCAL_TEST_VALUE"
        try:
            self.assertEqual(
                    target.dispatch(
                            "/admin", { "Authorization": "Bearer LOCAL_TEST_VALUE" }
                    )[0], 200
            )
        finally:
            del os.environ["ADMIN_TOKEN"]

    def test_not_found(self):
        self.assertEqual(target.dispatch("/missing", { })[0], 404)


if __name__ == "__main__":
    unittest.main()
