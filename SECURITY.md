# Security Policy

## Supported Versions

NetPanel is a local desktop tool. Only the latest release on the `main` branch
receives security fixes.

## Reporting a Vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Describe the issue, the affected version/commit, and a minimal reproduction.

You can expect an initial response within a few days. Once a fix is available,
the report will be disclosed with credit unless you prefer to stay anonymous.

## Scope

NetPanel binds to `127.0.0.1` only. Reports are especially welcome for:

- Bypasses of the API token, `Host` or `Origin` checks
- Cross-site request forgery or DNS-rebinding issues
- Local privilege escalation through the collector service
- Command injection or unsafe subprocess usage
- Cross-site scripting in the dashboard
- Data exposure through file permissions

Out of scope:

- Attacks that require an already-compromised local account with sudo access
- Issues in third-party tools (`vnstat`, `nethogs`, `ss`)
- Denial of service that requires local access to the loopback interface
