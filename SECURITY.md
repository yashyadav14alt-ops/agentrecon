# Security Policy

AgentRecon is a **defensive, local-only static analysis tool**. It does not send data to any
server, does not exploit anything, and only launches an MCP server process when the user
explicitly passes `--probe` for a server already present in their own configuration.

## Reporting a vulnerability in AgentRecon

Please do not open a public issue for security problems. Use GitHub's private vulnerability
reporting ("Security" tab -> "Report a vulnerability") or email the maintainers. Include
reproduction steps and affected version. We aim to acknowledge within 72 hours.

## Scope notes

- Findings are heuristics for triage, not proof of compromise or a penetration test.
- Secret values are masked in every report; if you find a path where a raw secret is printed,
  that is a security bug - please report it.
- Scan only configurations and servers you own or are authorised to review.
