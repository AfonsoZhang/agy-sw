import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agy_sw.credential import Credential


def token(sub="one", email=None, **extra):
    if email is None:
        email = "user@example.test" if sub == "one" else f"{sub}@example.test"
    payload = json.dumps({"sub": sub, "email": email}).encode()
    jwt = "header." + base64.urlsafe_b64encode(payload).decode().rstrip("=") + ".sig"
    return json.dumps(
        dict(
            {
                "id_token": jwt,
                "refresh_token": "secret-refresh",
                "access_token": "secret-access",
            },
            **extra,
        )
    ).encode()


class IdentityTests(unittest.TestCase):
    def test_paygo_email_fallback(self):
        fallback = "paygo@example.test"
        payload = base64.urlsafe_b64encode(b'{"sub":"one"}').decode().rstrip("=")
        fields = {"auth_method": "gcp", "id_token": f"header.{payload}.sig"}
        cred = Credential.parse(token(**fields, id_token_email=fallback))
        self.assertEqual(cred.email, fallback)
        self.assertTrue(cred.has_sub)
        self.assertEqual(cred.dedup_key, (fallback, "gcp", ""))
        self.assertIsNone(Credential.parse(token(**fields, id_token_email=123)))
        self.assertEqual(
            Credential.parse(token(id_token_email=fallback)).email, "user@example.test"
        )

    def test_refresh_and_project_scope(self):
        account = Credential.parse(token())
        self.assertTrue(account.has_sub)
        self.assertEqual(account.dedup_key, ("user@example.test", "consumer", ""))
        self.assertEqual(account.email, "user@example.test")
        self.assertEqual(
            account.id, Credential.parse(token(refresh_token="rotated")).id
        )
        project = Credential.parse(token(auth_method="gcp", project_id="work"))
        self.assertEqual(project.dedup_key, ("user@example.test", "gcp", "work"))
        self.assertNotEqual(account.id, project.id)
        self.assertNotEqual(
            project.id,
            Credential.parse(token(auth_method="gcp", project_id="other")).id,
        )
        self.assertNotIn("secret", repr(account))

    def test_missing_claims(self):
        first = Credential.parse(token(id_token="broken"))
        self.assertFalse(first.has_sub)
        self.assertIsNone(first.dedup_key)
        self.assertIsNone(Credential.parse(token(email="  ")).dedup_key)
        fallback = Credential.parse(token("", email="  USER@Example.Test "))
        self.assertFalse(fallback.has_sub)
        self.assertEqual(fallback.dedup_key, ("user@example.test", "consumer", ""))

        def h(s):
            return hashlib.sha256(s.encode()).hexdigest()

        self.assertEqual(first.id, "acct_" + h("rt:" + h("secret-refresh"))[:12])

    def test_invalid(self):
        for raw in (None, b"", b"[]", b"{", b"null", b'{"refresh_token": 1}', b"{}"):
            self.assertIsNone(Credential.parse(raw))
