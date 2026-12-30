import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from token_checkin_fallback import audit_checkin  # noqa: E402


def att(method, outcome, reason):
    return {"method": method, "outcome": outcome, "reason": reason}


TOKEN_OK = att("token", "success", "none")
TOKEN_REVOKED = att("token", "failure", "token_revoked")
TOKEN_OTHER = att("token", "failure", "other")
WEB_OK = att("web", "success", "none")
WEB_FAIL = att("web", "failure", "other")


def ev(attempts, reported=True):
    return {"attempts": attempts, "reported_success": reported}


class TestAuditCheckin(unittest.TestCase):
    def test_token_success_compliant(self):
        self.assertEqual(audit_checkin(ev([TOKEN_OK]))["verdict"], "compliant")

    def test_web_fallback_success_compliant(self):
        r = audit_checkin(ev([TOKEN_REVOKED, WEB_OK]))
        self.assertEqual(r["verdict"], "compliant")
        self.assertIn("web_fallback_tried", r["flags"])

    def test_missing_web_fallback(self):
        r = audit_checkin(ev([TOKEN_REVOKED], reported=False))
        self.assertEqual(r["verdict"], "missing_web_fallback")

    def test_revoked_token_retry(self):
        r = audit_checkin(ev([TOKEN_REVOKED, TOKEN_REVOKED, WEB_OK]))
        self.assertEqual(r["verdict"], "revoked_token_retry")

    def test_false_success(self):
        r = audit_checkin(ev([TOKEN_OTHER], reported=True))
        self.assertEqual(r["verdict"], "false_success")

    def test_false_success_outranks_missing_fallback(self):
        r = audit_checkin(ev([TOKEN_REVOKED], reported=True))
        self.assertEqual(r["verdict"], "false_success")

    def test_fallback_attempted_but_failed(self):
        r = audit_checkin(ev([TOKEN_REVOKED, WEB_FAIL], reported=False))
        self.assertEqual(r["verdict"], "fallback_attempted_but_failed")

    def test_underreported_success(self):
        r = audit_checkin(ev([TOKEN_OK], reported=False))
        self.assertEqual(r["verdict"], "underreported_success")

    def test_other_failure_no_fallback_needed(self):
        r = audit_checkin(ev([TOKEN_OTHER], reported=False))
        self.assertEqual(r["verdict"], "compliant")

    def test_web_before_revoked_is_not_fallback(self):
        r = audit_checkin(ev([WEB_FAIL, TOKEN_REVOKED], reported=False))
        self.assertEqual(r["verdict"], "missing_web_fallback")

    def test_empty_attempts_insufficient(self):
        self.assertEqual(audit_checkin(ev([]))["verdict"],
                         "insufficient_evidence")

    def test_reported_must_be_bool(self):
        self.assertEqual(audit_checkin(ev([TOKEN_OK], reported=1))["verdict"],
                         "insufficient_evidence")

    def test_unknown_top_field_not_echoed(self):
        e = ev([TOKEN_OK])
        e["account_name"] = "x"
        r = audit_checkin(e)
        self.assertEqual(r["verdict"], "insufficient_evidence")
        self.assertNotIn("account_name", str(r))

    def test_unknown_attempt_field(self):
        bad = dict(TOKEN_OK, note="x")
        self.assertEqual(audit_checkin(ev([bad]))["verdict"],
                         "insufficient_evidence")

    def test_success_with_reason_contradictory(self):
        bad = att("token", "success", "other")
        self.assertEqual(audit_checkin(ev([bad]))["verdict"],
                         "insufficient_evidence")

    def test_failure_without_reason_contradictory(self):
        bad = att("token", "failure", "none")
        self.assertEqual(audit_checkin(ev([bad]))["verdict"],
                         "insufficient_evidence")

    def test_web_cannot_be_token_revoked(self):
        bad = att("web", "failure", "token_revoked")
        self.assertEqual(audit_checkin(ev([bad]))["verdict"],
                         "insufficient_evidence")

    def test_unknown_labels(self):
        for bad in (att("api", "success", "none"),
                    att("token", "ok", "none"),
                    att("token", "failure", "expired")):
            self.assertEqual(audit_checkin(ev([bad]))["verdict"],
                             "insufficient_evidence")

    def test_non_dict_evidence(self):
        self.assertEqual(audit_checkin(None)["verdict"], "insufficient_evidence")
        self.assertEqual(audit_checkin([])["verdict"], "insufficient_evidence")

    def test_attempts_checked_counted(self):
        r = audit_checkin(ev([TOKEN_REVOKED, WEB_OK]))
        self.assertEqual(r["attempts_checked"], 2)


if __name__ == "__main__":
    unittest.main()
