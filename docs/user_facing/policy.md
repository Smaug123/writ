# Policy

When you run `writ request`, the broker first checks your request
against `policy` in `config.json`. If the policy allows it, the broker
tries to get a token from the GitHub App selected for your session.
A request can pass the first check and still fail at the second.

## The decision rules

| Request | When the policy allows it |
| --- | --- |
| `github metadata <repo>` | Always. Every token includes read access to metadata. |
| `github <resource> read <repo>` | Always. GitHub limits access to repositories and permissions available to the installation. |
| `github <resource> write <repo>` | Only when `<repo>` appears in `writable_repos`. GitHub's limits still apply. |

For `<resource>`, use `contents`, `issues` or `pull-requests`.
The broker decides these requests automatically. Approving a push
staged by a VM is a separate operation.

## Read access

To stop an agent reading a repository, remove the repository from the
GitHub App installation the agent uses. Removing the repository from
`writable_repos` only stops write requests.

## Write access

Writes require an explicit allowlist entry in `config.json`:

```json
"policy": {
  "default_ttl": 3600,
  "writable_repos": ["smaug123/writ", "smaug123/notes"]
}
```

The broker compares repository names case-insensitively, so an entry for
`Smaug123/Writ` also allows `smaug123/writ`. Save the file and restart
`writd` to apply changes.

For example, the list above leaves out `someone-else/thing`. A request
to write to that repository fails before the broker contacts GitHub.

```text
$ writ request "$SESSION" github contents write someone-else/thing
error: denied: write access to someone-else/thing is not on the writable-repos allowlist
```

## The installation-owner check

Suppose you configure `github_apps.claude.installation_owner` as
`smaug123`. Your installation has access to `smaug123/agent-infra`.
What happens if a Claude session asks to read `openai/agent-infra`?

GitHub's installation token API accepts a repository name without its
owner. Sending just `agent-infra` could give the agent access to your
repository while the log named someone else's. The broker checks that
the requested owner matches the selected installation's owner before
it contacts GitHub. It ignores differences in capitalisation.

## Ceiling on grant lifetime

For ordinary token requests, set `policy.default_ttl` to `3600` seconds.
The setting limits the lifetime the broker will accept from GitHub.
It can't shorten a token's lifetime.

The configuration accepts values from 1 to 3600. GitHub normally
issues installation tokens for about an hour, so a setting of `300`
will cause requests to fail. The broker allows 60 seconds for differences
between clocks and records GitHub's actual expiry in `expires_at`.

## What ends up in the granted scope

Each token covers one repository. For example, `github contents write
smaug123/writ` asks for these permissions on `smaug123/writ`.

```json
{ "contents": "write", "metadata": "read" }
```

The agent needs a separate request to write issues or pull requests.
If GitHub reports more or fewer permissions than the broker requested,
the broker records a mint failure and withholds the token.
