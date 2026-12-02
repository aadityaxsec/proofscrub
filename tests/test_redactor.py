import json
import unittest

from proofscrub.redactor import Redactor


class TextRedactionTests(unittest.TestCase):
    def setUp(self):
        self.redactor = Redactor()

    def test_bearer_token_is_redacted(self):
        out = self.redactor.redact_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def")
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", out)
        self.assertIn("<REDACTED:", out)

    def test_plain_jwt_is_redacted(self):
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        out = self.redactor.redact_text(f"token={token}")
        self.assertNotIn(token, out)

    def test_url_query_token_is_redacted(self):
        out = self.redactor.redact_text("GET https://api.example.com/v1/me?token=abc123secret")
        self.assertNotIn("abc123secret", out)
        self.assertIn("token=<REDACTED:", out)

    def test_url_query_access_token_is_redacted(self):
        out = self.redactor.redact_text("https://api.example.com/cb?access_token=zzz&state=1")
        self.assertNotIn("zzz", out)
        self.assertIn("state=1", out)

    def test_prose_mention_of_bearer_is_not_redacted(self):
        line = "The report mentions bearer tokens and cookie headers."
        self.assertEqual(self.redactor.redact_text(line), line)

    def test_bearer_value_in_body_is_redacted(self):
        out = self.redactor.redact_text('"auth": "Bearer 0123456789abcdefghijKLMNOP"')
        self.assertNotIn("0123456789abcdefghijKLMNOP", out)
        self.assertIn("<REDACTED:bearer:", out)

    def test_cookie_header_keeps_name(self):
        out = self.redactor.redact_text("Cookie: session=abc123; theme=dark")
        self.assertIn("Cookie:", out)
        self.assertNotIn("abc123", out)
        self.assertNotIn("dark", out)

    def test_email_is_redacted(self):
        out = self.redactor.redact_text("contact analyst@example.com for details")
        self.assertNotIn("analyst@example.com", out)
        self.assertIn("<REDACTED:email:", out)

    def test_github_and_aws_tokens(self):
        text = "ghp_" + "a" * 36 + " AKIA" + "B" * 16
        out = self.redactor.redact_text(text)
        self.assertNotIn("ghp_", out)
        self.assertNotIn("AKIA", out)

    def test_private_key_block_removed(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"
        out = self.redactor.redact_text(text)
        self.assertNotIn("MIIE", out)
        self.assertIn("<REDACTED:private_key:", out)

    def test_same_secret_gets_same_placeholder(self):
        out = self.redactor.redact_text("a@example.com and a@example.com")
        found = set(part for part in out.split() if part.startswith("<REDACTED:"))
        self.assertEqual(len(found), 1)

    def test_salt_changes_fingerprint(self):
        first = Redactor(salt="one").redact_text("a@example.com")
        second = Redactor(salt="two").redact_text("a@example.com")
        self.assertNotEqual(first, second)


class JsonRedactionTests(unittest.TestCase):
    def test_har_cookie_header_is_redacted(self):
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "headers": [
                                {"name": "Cookie", "value": "session=supersecret"},
                                {"name": "Accept", "value": "application/json"},
                            ]
                        }
                    }
                ]
            }
        }
        result = Redactor().redact(json.dumps(har), "har")
        self.assertNotIn("supersecret", result.text)
        parsed = json.loads(result.text)
        headers = parsed["log"]["entries"][0]["request"]["headers"]
        self.assertEqual(headers[1]["name"], "Accept")
        self.assertEqual(headers[1]["value"], "application/json")

    def test_sensitive_key_is_redacted_recursively(self):
        payload = {"user": {"email": "a@example.com", "password": "hunter2", "name": "Ada"}}
        result = Redactor().redact(json.dumps(payload), "json")
        self.assertNotIn("hunter2", result.text)
        self.assertNotIn("a@example.com", result.text)
        parsed = json.loads(result.text)
        self.assertEqual(parsed["user"]["name"], "Ada")

    def test_invalid_json_fails(self):
        with self.assertRaises(ValueError):
            Redactor().redact("{not json", "json")

    def test_unsupported_format_fails(self):
        with self.assertRaises(ValueError):
            Redactor().redact("data", "yaml")


class BurpRedactionTests(unittest.TestCase):
    def test_burp_name_value_pair_is_redacted(self):
        xml = "<item><name>Cookie</name><value>session=abc123</value></item>"
        out = Redactor().redact_text(xml)
        self.assertNotIn("abc123", out)
        self.assertIn("<name>Cookie</name>", out)


if __name__ == "__main__":
    unittest.main()
