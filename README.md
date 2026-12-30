# writ

Use `writ` to control which GitHub repositories a coding agent can read
or write. For example, you can let an agent read issues in several
repositories but push commits only to `smaug123/writ`.

Run the broker (`writd`) on your machine. When an agent asks for a
credential, the broker checks your policy and asks GitHub for a
short-lived installation token for one repository. The broker records
the request and its outcome in SQLite. You can see what access you
granted, even after the token expires.

If you run an agent in a managed VM, it can submit a proposed push to
the broker. Staging a push leaves the branch on GitHub unchanged. You
can inspect the proposal before approving it on the host.

## Where to start

1. [Set up a GitHub App and make your first request](docs/user_facing/getting-started.md).
2. [Configure the daemon](docs/user_facing/configuration.md), including
   separate GitHub Apps for Claude and Codex.
3. [Look up a command or inspect a running VM](docs/user_facing/cli-reference.md).
4. [Choose which repositories agents can write to](docs/user_facing/policy.md).
5. [Find a session or grant in the audit log](docs/user_facing/audit-log.md).

## Who can use the broker?

Run one daemon per user. Anyone who can connect to its Unix socket can
request credentials under your policy. Selecting `--agent claude` or
`--agent codex` chooses a configured GitHub App. It doesn't prove which
program made the request.

The broker decides ordinary token requests automatically. A grant tells
you which permissions an agent received. To find out how the agent used
a token, you'll also need records from GitHub.
