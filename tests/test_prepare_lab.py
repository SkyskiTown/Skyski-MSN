import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, unquote

from tools.prepare_lab import DISABLED, HOST_PREFIXES, prepare, render


class LabConfigTests(unittest.TestCase):
    def execute(self, password="fake-laboratory-password-not-a-secret"):
        values = {}
        with patch.dict(os.environ, {"AZUL_LAB_DB_PASSWORD": password}, clear=True):
            exec(compile(render("isolated.test"), "<generated-lab-config>", "exec"), values)
        return values

    def test_only_msn_enabled(self):
        values = self.execute()
        self.assertTrue(values["ENABLE_FRONT_MSN"])
        self.assertTrue(all(values[k] is False for k in DISABLED))
        self.assertTrue(values["ADMIN_COOKIE_SECURE"])
        self.assertEqual(values["PKI_CRL_UPSTREAM"], "")
        self.assertEqual(values["SMTP_HOST"], "127.0.0.1")
        self.assertEqual(values["TARGET_IP"], "127.0.0.1")
        self.assertEqual(values["HTTP_PORT"], 8080)

    def test_domains(self):
        values = self.execute()
        for var, prefix in HOST_PREFIXES.items():
            self.assertEqual(values[var], prefix + ".isolated.test")
        self.assertEqual(values["ALERT_SITE_URL"], "https://www.isolated.test/")

    def test_domain_rejection(self):
        for domain in ("crosstalk.im", "test", "bad-.test", "UPPER.test", "a..test", "x.test\nADMIN_KEY='x'"):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                render(domain)

    def test_database_names_and_password_escaping(self):
        password = "fake-password-with-special/?:@#%"
        values = self.execute(password)
        for name, database in (("DB", "azul_lab"), ("STATS_DB", "azul_stats")):
            parsed = urlsplit(values[name])
            self.assertEqual(parsed.hostname, "db")
            self.assertEqual(parsed.port, 3306)
            self.assertEqual(parsed.username, "azul_lab")
            self.assertEqual(parsed.path, "/" + database)
            self.assertEqual(unquote(parsed.password), password)
        self.assertNotIn(password, render("isolated.test"))

    def test_no_password_fails_closed(self):
        for env in ({}, {"AZUL_LAB_DB_PASSWORD": "short"}):
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                with self.assertRaises((KeyError, RuntimeError)):
                    exec(render("isolated.test"), {})

    def test_existing_configuration_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "run_all.py").touch()
            (root / "config").mkdir()
            path = prepare(root, "isolated.test")
            saved = path.read_text()
            with self.assertRaises(FileExistsError):
                prepare(root, "another.test")
            self.assertEqual(path.read_text(), saved)

    def test_invalid_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                prepare(Path(tmp), "isolated.test")


if __name__ == "__main__":
    unittest.main()
