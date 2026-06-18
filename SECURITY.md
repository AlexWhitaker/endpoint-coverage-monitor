# Security Policy

## Reporting a vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Report security issues by emailing the maintainer directly. You can find contact details on the GitHub profile. Include a description of the issue, reproduction steps, and any suggested fix if you have one. Expect a response within 5 business days.

## Credentials

All credentials in this repo are loaded from environment variables. No secrets are committed to version control. If you find a committed secret, please report it immediately so it can be revoked.

Before any push, verify no secrets are present:

```bash
grep -rn "AKIA\|client_secret\s*=\s*['\"][^'\"]\|api_key\s*=\s*['\"][^'\"]" \
    --include="*.py" --include="*.sh" .
```
