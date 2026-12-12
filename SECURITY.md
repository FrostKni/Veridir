# Security policy

## Supported scope

Security maintenance applies to the current unreleased `0.1.0` development
line on `main`. No release branch, long-term-support line, service-level
agreement, or production security certification exists. Version `0.1.0`
describes package metadata, not a supported production release.

The intended deployment is one local process bound to a numeric loopback
address for one operator. Network exposure, reverse proxies, shared users,
multi-tenant operation, and autonomous evidence processing are outside the
supported operating boundary. Read the
[code-derived security review](docs/security-review.md) for existing controls
and unresolved risks before handling sensitive cases.

## Report privately

Use GitHub **Security → Advisories → Report a vulnerability** on the intended
project repository once that private reporting feature is available. Do not
send vulnerability details, tokens, private data, or case evidence to a public
issue. Do not infer a public contact address from Git commit metadata; those
addresses are development placeholders, not a security mailbox.

Include the affected commit, local reproduction, expected and actual impact,
and the smallest synthetic proof of concept that demonstrates the issue.
Remove bearer/bootstrap tokens, control-root paths, identifying evidence, and
third-party secrets from the report. Initial reports are assessed by the
project owner; no acknowledgement, remediation deadline, bounty, or safe
harbor guarantee is stated here.

Until a private advisory channel exists, this document provides no alternate
contact mechanism. Do not publish sensitive findings merely because that
channel is unavailable.

## Publication boundary

A repository revision can be suitable for local evaluation without being ready
for production or public distribution. Publication of any revision requires
an owner-approved exact commit, independent source/security review, current
validation, a full tracked-history content/privacy scan, and an actual
vulnerability-service result. After review, any change requires re-review.

Original VERIDIR code is MIT-licensed. Redistributed HTMX and test-only
axe-core retain their separate licenses; see [NOTICE](NOTICE).
