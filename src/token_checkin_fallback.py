"""Offline pure-function audit: did a daily check-in fall back correctly?

Evidence in, verdict out. No I/O, no network, no clock, no credentials.

Background (abstracted): a service lets ordinary users check in daily
with an access token -- until the service revokes that token class.
From then on token check-in always fails, and the only compliant path
is a same-round web-login fallback. Three failure shapes recur:

- the token fails as revoked and nobody tries the web route
  (``missing_web_fallback``)
- the revoked token is simply retried (``revoked_token_retry``)
- success is reported although no attempt succeeded
  (``false_success``)

Iron rules: missing, malformed, or unknown-field evidence never yields
``compliant``; unknown field names are never echoed back; booleans must
be exact ``bool``; labels must be exact known strings; a success must
carry reason ``none`` and a failure a real reason, or the evidence is
contradictory and judged insufficient.
"""

VERDICTS = (
    "insufficient_evidence",
    "revoked_token_retry",
    "false_success",
    "missing_web_fallback",
    "fallback_attempted_but_failed",
    "underreported_success",
    "compliant",
)

FLAG_ORDER = (
    "token_revoked_seen",
    "web_fallback_tried",
    "success_seen",
    "unknown_field",
    "invalid_evidence",
)

_TOP_FIELDS = ("attempts", "reported_success")
_ATTEMPT_FIELDS = ("method", "outcome", "reason")
_METHODS = ("token", "web")
_OUTCOMES = ("success", "failure")
_REASONS = ("token_revoked", "other", "none")
_MAX_ATTEMPTS = 256  # example sanity cap


def _result(verdict, flags, reasons, attempts_checked):
    return {
        "verdict": verdict,
        "flags": [f for f in FLAG_ORDER if f in flags],
        "reasons": reasons,
        "attempts_checked": attempts_checked,
    }


def _insufficient(flags, reason, attempts_checked=0):
    return _result("insufficient_evidence", flags | {"invalid_evidence"},
                   [reason], attempts_checked)


def audit_checkin(evidence):
    """Audit one recorded check-in round from evidence alone."""
    if type(evidence) is not dict:
        return _insufficient(set(), "evidence must be a dict")
    flags = set()
    if set(evidence) - set(_TOP_FIELDS):
        flags.add("unknown_field")
        return _insufficient(flags, "evidence carries unknown fields")
    if set(_TOP_FIELDS) - set(evidence):
        return _insufficient(flags, "evidence is missing required fields")

    attempts = evidence["attempts"]
    reported = evidence["reported_success"]
    if type(reported) is not bool:
        return _insufficient(flags, "reported_success must be bool")
    if type(attempts) is not list or not (1 <= len(attempts) <= _MAX_ATTEMPTS):
        return _insufficient(flags, "attempts must be a non-empty bounded list")

    for i, attempt in enumerate(attempts):
        if type(attempt) is not dict:
            return _insufficient(flags, "each attempt must be a dict", i)
        if set(attempt) - set(_ATTEMPT_FIELDS):
            flags.add("unknown_field")
            return _insufficient(flags, "attempt carries unknown fields", i)
        if set(_ATTEMPT_FIELDS) - set(attempt):
            return _insufficient(flags, "attempt is missing fields", i)
        method, outcome, reason = (attempt["method"], attempt["outcome"],
                                   attempt["reason"])
        if type(method) is not str or method not in _METHODS:
            return _insufficient(flags, "unknown method label", i)
        if type(outcome) is not str or outcome not in _OUTCOMES:
            return _insufficient(flags, "unknown outcome label", i)
        if type(reason) is not str or reason not in _REASONS:
            return _insufficient(flags, "unknown reason label", i)
        if outcome == "success" and reason != "none":
            return _insufficient(flags, "success cannot carry a failure reason", i)
        if outcome == "failure" and reason == "none":
            return _insufficient(flags, "failure must carry a reason", i)
        if reason == "token_revoked" and method != "token":
            return _insufficient(flags, "only token attempts can be token_revoked", i)

    n = len(attempts)
    revoked_at = [i for i, a in enumerate(attempts)
                  if a["reason"] == "token_revoked"]
    success = any(a["outcome"] == "success" for a in attempts)
    if revoked_at:
        flags.add("token_revoked_seen")
    if success:
        flags.add("success_seen")
    web_after_revoked = bool(revoked_at) and any(
        a["method"] == "web" for a in attempts[revoked_at[0] + 1:])
    if web_after_revoked:
        flags.add("web_fallback_tried")

    if revoked_at and any(a["method"] == "token"
                          for a in attempts[revoked_at[0] + 1:]):
        return _result("revoked_token_retry", flags,
                       ["token retried after a token_revoked failure"], n)
    if reported and not success:
        return _result("false_success", flags,
                       ["success reported but no attempt succeeded"], n)
    if revoked_at and not web_after_revoked:
        return _result("missing_web_fallback", flags,
                       ["token revoked and no web fallback in the same round"], n)
    if revoked_at and web_after_revoked and not success:
        return _result("fallback_attempted_but_failed", flags,
                       ["web fallback tried but did not succeed"], n)
    if success and not reported:
        return _result("underreported_success", flags,
                       ["an attempt succeeded but success was not reported"], n)
    return _result("compliant", flags,
                   ["check-in path and report agree with the evidence"], n)
