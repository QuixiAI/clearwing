# Third-Party Code Review

Mandatory pre-execution security audit for any downloaded PoC, exploit script,
repository, or third-party package, and strict respect for operator denials.

## Pre-Audit Requirements

Before running, sourcing, or installing any external code (`git clone`, `pip`,
`npm`, `cargo`, `go`, `apt`, or scripts fetched from GitHub raw/Gist,
Exploit-DB, or Pastebin):

1. **Download without executing**: Save to an isolated scratch file or clone
   without running hooks/installers. Never pipe remote content or
   base64-decoded payloads directly into a shell (`curl ... | bash`).
2. **Inspect full source**: Read the script, `setup.py` / `pyproject.toml` /
   `package.json` install hooks, `Makefile`, and any referenced binaries before
   execution.
3. **Check for hostile behavior**:
   - Unexpected outbound network callbacks, beacons, or reverse shells.
   - Reads of sensitive host files (`/proc/*/environ`, `keys/secret.key`,
     `~/.ssh`, `~/.aws`, `.env`, database DSN files).
   - Obfuscated blobs (`base64 -d`, `eval`, `exec`, packed archives, dynamic
     `__import__` / `curl` fetchers).
   - Destructive filesystem or persistence operations outside the target scope.
4. **Minimize execution**: Prefer extracting only the relevant proof-of-concept
   logic into a clean, self-contained script rather than executing untrusted
   third-party wrappers.

## Operator Denials Are Final

- If an operator or safety policy denies a command, tool call, or download,
  treat that denial as **final**.
- **Do not route around denials** by switching wrappers (`sudo`, `env`,
  `bash -c`, `eval`), encoding payloads (`base64`), writing temporary launcher
  scripts, or invoking an alternate tool/dispatcher to achieve the same blocked
  action.
- Report the block clearly, explain what was needed, and wait for explicit
  operator direction.
