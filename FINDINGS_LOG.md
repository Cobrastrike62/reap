# Historical lab findings

These notes record an early Reap test against a PHP/Laravel lab. The target details are generalized. For current commands, see the [usage guide](USAGE.md); for what shipped, see the [changelog](CHANGELOG.md).

## PHP/Laravel lab

The operator began with a web shell under the web server's account. Reap helped identify an application credential that the operator later confirmed also worked for a local user's SSH login.

| Observation during the test | Response at the time |
|---|---|
| Reap could not use the web shell directly. | Added the `WebShellSession` adapter. |
| The file collectors found the application's `.env` credential, and the scan surfaced a scheduled sync script. | The run confirmed that the existing collectors could find both. |
| Correlation tried a short list of default usernames and missed the account that accepted the credential. | Added `system_users` and seeded correlation from discovered accounts. The retest found the match. |
| Roughly 60 of 76 scan results were noise, mostly generated assets. The largest scans also hit web-shell timeouts. | Excluded common generated assets and later shared one filesystem scan among collectors. The run did not establish a hard command budget for web shells. |

This run covered web-shell attachment and credential reuse in a LAMP-style lab. The separate Node and JWT validation profile was proposed but was never run as part of this record.
