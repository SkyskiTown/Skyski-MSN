"""Check the live harness's explicit Secret contract with synthetic values only."""
import os
import unittest
from unittest.mock import patch

from tools.check_crosstalk_private import AcceptanceError, credentials


class LiveAcceptanceSetupTests(unittest.TestCase):
    def test_uses_exact_workflow_secret_names_for_all_three(self):
        env = {
            "SKYSKI_CROSSTALK_ACCOUNT": "robot@example.invalid",
            "SKYSKI_CROSSTALK_PASSWORD": "fixture-a",
            "SKYSKI_CROSSTALK_TEST_ACCOUNT": "peer1@example.invalid",
            "SKYSKI_CROSSTALK_TEST_PASSWORD": "fixture-b",
            "SKYSKI_CROSSTALK_TEST_ACCOUNT_2": "peer2@example.invalid",
            "SKYSKI_CROSSTALK_TEST_PASSWORD_2": "fixture-c",
        }
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(credentials(), [
                ("robot@example.invalid", "fixture-a"),
                ("peer1@example.invalid", "fixture-b"),
                ("peer2@example.invalid", "fixture-c"),
            ])
        del env["SKYSKI_CROSSTALK_TEST_PASSWORD_2"]
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(AcceptanceError, "dedicated_secrets_missing_account_3"):
                credentials()

    def test_cannot_use_the_same_actual_account_twice(self):
        env = {
            "SKYSKI_CROSSTALK_ACCOUNT": "robot@example.invalid",
            "SKYSKI_CROSSTALK_PASSWORD": "fixture-a",
            "SKYSKI_CROSSTALK_TEST_ACCOUNT": "ROBOT@example.invalid",
            "SKYSKI_CROSSTALK_TEST_PASSWORD": "fixture-b",
            "SKYSKI_CROSSTALK_TEST_ACCOUNT_2": "peer2@example.invalid",
            "SKYSKI_CROSSTALK_TEST_PASSWORD_2": "fixture-c",
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(AcceptanceError, "accounts_must_be_distinct"):
                credentials()
