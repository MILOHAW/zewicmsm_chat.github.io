import os
import tempfile
import unittest
from unittest.mock import patch

import main as server


class AuthFeatureTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        server.DB_PATH = os.path.join(self.temp_dir.name, "chat.db")
        server.ATTEMPT_STORE.clear()
        server.init_db()
        server.app.config.update(TESTING=True, SECRET_KEY="test-secret")
        self.client = server.app.test_client()

    def _user_count(self):
        db = server.sqlite3.connect(server.DB_PATH)
        try:
            return db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        finally:
            db.close()

    def test_register_blocks_after_max_users(self):
        for i in range(server.MAX_USERS):
            self.client.post(
                "/register",
                data={
                    "username": f"user{i}",
                    "password": "pw",
                    "email": f"user{i}@example.com",
                },
                follow_redirects=True,
            )

        response = self.client.post(
            "/register",
            data={"username": "overflow", "password": "pw", "email": "overflow@example.com"},
            follow_redirects=True,
        )

        self.assertEqual(self._user_count(), server.MAX_USERS)
        self.assertIn(b"maximum", response.get_data().lower())

    def test_login_requires_email_verification(self):
        self.client.post(
            "/register",
            data={"username": "verifyme", "password": "pw", "email": "verifyme@example.com"},
            follow_redirects=True,
        )

        response = self.client.post(
            "/login",
            data={"username": "verifyme", "password": "pw"},
            follow_redirects=True,
        )

        self.assertIn(b"verify your email", response.get_data().lower())

    def test_honeypot_blocks_bot_registration(self):
        response = self.client.post(
            "/register",
            data={"username": "botuser", "password": "pw", "email": "bot@example.com", "website": "x"},
            follow_redirects=True,
        )

        self.assertEqual(self._user_count(), 0)
        self.assertIn(b"bot activity detected", response.get_data().lower())

    def test_registration_sends_verification_email(self):
        with patch("main.send_verification_email", return_value=True) as send_mock:
            response = self.client.post(
                "/register",
                data={"username": "mailuser", "password": "pw", "email": "mail@example.com"},
                follow_redirects=True,
            )

        self.assertTrue(send_mock.called)
        self.assertEqual(send_mock.call_args.args[0], "mail@example.com")
        self.assertIn(b"check your email", response.get_data().lower())

    def test_load_mail_config_reads_dotenv_values(self):
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as handle:
            handle.write("VERIFICATION_EMAIL=zewicmsm@gmail.com\n")
            handle.write("VERIFICATION_PASSWORD=321456987os\n")
            temp_path = handle.name
        try:
            loaded = server.load_mail_config(temp_path)
            self.assertEqual(loaded["VERIFICATION_EMAIL"], "zewicmsm@gmail.com")
            self.assertEqual(loaded["VERIFICATION_PASSWORD"], "321456987os")
        finally:
            os.remove(temp_path)

    def test_login_rate_limit_blocks_repeated_attempts(self):
        for _ in range(5):
            self.client.post(
                "/login",
                data={"username": "unknown", "password": "wrong"},
                follow_redirects=True,
            )

        response = self.client.post(
            "/login",
            data={"username": "unknown", "password": "wrong"},
            follow_redirects=True,
        )

        self.assertIn(b"too many login attempts", response.get_data().lower())


if __name__ == "__main__":
    unittest.main()
