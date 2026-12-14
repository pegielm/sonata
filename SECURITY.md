# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |
| < 0.1 | No |

Security fixes are released for the latest 0.1.x version.

## Reporting a vulnerability

Please do **not** report security vulnerabilities in public issues, discussions or pull requests.

Report them privately through GitHub's private vulnerability reporting:

1. Go to https://github.com/pegielm/sonata/security/advisories/new
   (or the repository's **Security** tab, then **Report a vulnerability**).
2. Describe the issue, the affected version or commit, and the steps to reproduce it. Include a proof of
   concept if you have one, and the impact you expect.

You should receive an acknowledgement within a few days. We will keep you informed while we investigate
and fix the issue, and we will credit you in the advisory unless you prefer otherwise. Please give us a
reasonable amount of time to release a fix before you disclose the issue publicly.

Examples of what is in scope:

- bypasses of API authentication or of the loopback, Host or Origin checks
- ways for a web page or a remote party to drive a local sonata instance
- escapes from scope enforcement, the approval gate, role restrictions or the Docker sandbox
- leaks of API keys, tokens or loot values that are meant to be protected or redacted
- injection into exported reports (for example script execution in the HTML export)

Out of scope: actions that an agent takes after you approved them, or with auto-approval toggles that you
turned on; and vulnerabilities in the deliberately insecure `sample-target/` app.

## Safe use

sonata runs AI agents that execute commands and send network traffic on your behalf.

- Test only systems that you own or are explicitly authorized in writing to test, and define the scope
  in every engagement.
- Keep the server bound to `127.0.0.1`. If you must expose it, set a strong `SONATA_TOKEN` and put TLS in
  front of it. Access to the API is equivalent to shell access on the host.
- Start with the `supervised` autonomy level. Turn on auto-approval toggles only when you understand what
  they allow.
- Run engagements on a dedicated machine or virtual machine. Consider the Docker sandbox (experimental)
  for additional isolation.
- Keep `data/`, `.pentests/` and engagement `outputs/` private. They can contain credentials and
  sensitive findings.
