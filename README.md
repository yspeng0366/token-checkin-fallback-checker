# token-checkin-fallback-checker

Offline, pure-function audit of **recorded** daily check-in rounds.
It answers one question: *when the access token stopped working, did
the check-in fall back correctly -- and was the result reported
honestly?*

> This project does **not** log in anywhere, hold credentials, or touch
> the network. It judges attempt records a caller already logged.

## Why

A service may let ordinary users check in daily with an access token --
until it revokes that token class. From then on token check-in always
fails, and the only compliant path is a same-round web-login fallback.
In practice three failure shapes recur, all invisible if only the final
"reported success" flag is trusted:

- token fails as revoked and nobody tries the web route,
- the revoked token is simply retried,
- success is reported although no attempt succeeded.

## Verdicts

| Verdict | Meaning |
|---|---|
| `compliant` | Path and report agree with the evidence. |
| `missing_web_fallback` | Token revoked, no web attempt later in the same round. |
| `revoked_token_retry` | Token attempted again after a `token_revoked` failure. |
| `false_success` | Success reported, but no attempt succeeded. |
| `fallback_attempted_but_failed` | Web fallback tried after revocation, did not succeed, honestly reported. |
| `underreported_success` | An attempt succeeded but success was not reported. |
| `insufficient_evidence` | Missing, malformed, contradictory, or unknown-field evidence. Never a pass. |

## Iron rules

- Missing, malformed, or unknown-field evidence is **never** `compliant`.
- Unknown field names are never echoed back in reasons or errors.
- A success cannot carry a failure reason; a failure must carry one;
  only token attempts can fail as `token_revoked`.

## Usage (shell)

```python
from token_checkin_fallback import audit_checkin

result = audit_checkin({
    "attempts": [  # example recorded round, in order
        {"method": "token", "outcome": "failure", "reason": "token_revoked"},
        {"method": "web", "outcome": "success", "reason": "none"},
    ],
    "reported_success": True,  # example
})
# -> verdict compliant, flag web_fallback_tried
```

Run tests: `python3 -m unittest discover -s tests -v`

## Scope

Shell project: interface, evidence shape, verdict policy, and tests.
No real accounts, tokens, addresses, or service data. MIT licensed.
