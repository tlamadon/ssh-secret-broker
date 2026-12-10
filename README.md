# ssh-secret-broker

A minimal, stateless SSH server that brokers access to 1Password. Clients
authenticate with an SSH certificate or a whitelisted key; a config file maps
their principals to tagged items in a vault. An optional HTTP listener accepts
short-lived [voussh](https://github.com/tlamadon/voussh) tokens instead, for
clients with no SSH key: see [HTTP access](#http-access-with-voussh-tokens).

```sh
ssh -p 2222 broker list prod                              # item titles, one per line
ssh -p 2222 broker read prod/api/password                 # raw value on stdout
echo -n "$NEW" | ssh -p 2222 broker write prod/api/password   # value on stdin
```

Exit status: `0` ok, `1` not found or not permitted (deliberately the same),
`2` backend error, `64` usage error.

**On NixOS** the repository also ships a module that turns this into secret
management for a fleet: each host fetches the secrets it is allowed, writes
them to files, and restarts the services that use them when a value changes.
No secret is stored in your configuration repository, encrypted or otherwise.

```nix
services.secretBrokerClient.files.caddy-cloudflare = {
  path = "/var/lib/caddy-secrets/cloudflare.env";
  env.CF_API_TOKEN = "caddy-cloudflare/password";   # 1Password <item>/<field>
  units = [ "caddy.service" ];
};
```

See [Secrets on NixOS](#secrets-on-nixos).

## How access is decided

1. **Who.** A user certificate signed by one of `trusted_cas` yields the
   certificate's principals. A plain key listed in `whitelist` yields the
   principals configured there. Anything else is rejected. The SSH username is
   ignored. Over HTTP, a verified token yields its subject and `role:<role>`.
2. **What.** A request is allowed if some rule matches one of the caller's
   principals, the vault, the verb (`list`, `read`, `write`) and at least one
   tag of the item. No match means denied. Items without tags are unreachable.
3. **Writes cannot change scope.** Updating a field leaves the item's tags
   untouched. A new item gets exactly the tags of the rule that allowed the
   write. A title already used by an item outside the caller's scope is denied.

See [config.example.yaml](config.example.yaml). The config is read once at
startup; unknown keys and invalid rules stop the broker from starting. Restart
to apply changes.

## Running

Images for `linux/amd64` and `linux/arm64` are built by GitHub Actions and
published to `ghcr.io/tlamadon/ssh-secret-broker`: `latest` follows `main`,
`sha-<commit>` pins a commit, and pushing a `v1.2.3` tag publishes `1.2.3` and
`1.2`.

```sh
ssh-keygen -t ed25519 -N "" -f host_key

docker run -d --read-only --cap-drop ALL -p 2222:2222 \
  -e OP_SERVICE_ACCOUNT_TOKEN \
  -v ./config.yaml:/etc/ssh-secret-broker/config.yaml:ro \
  -v ./host_key:/run/secrets/host_key:ro \
  ghcr.io/tlamadon/ssh-secret-broker:latest
```

To build locally instead: `docker build -t ssh-secret-broker .`

The container runs as uid 65532, so the host key must be readable by that user.
The token can also come from a file via `OP_SERVICE_ACCOUNT_TOKEN_FILE`.

The 1Password service account is the outer bound: give it access only to the
vaults named in the rules, read-only unless a rule grants `write`. The broker
refuses to start if a vault in the rules is not visible to the account.

## Issuing a certificate

```sh
ssh-keygen -t ed25519 -f ca                       # once; ca.pub goes into trusted_cas
ssh-keygen -s ca -I alice@laptop -n ops,ci-deploy -V +8h -z 1 \
  -O source-address=10.0.0.0/8 ~/.ssh/id_ed25519.pub
```

`-n` sets the principals, `-I` and `-z` (key ID and serial) appear in the audit
log, `-O source-address` is optional and enforced. Certificates carrying any
other critical option, such as `force-command`, are rejected.

## HTTP access with voussh tokens

For a session that should not need an SSH key: voussh's device flow shows a
code, you approve it in a browser on any machine, and the session holds a token
for a few minutes.

```sh
eval "$(vsh init)"      # once per shell: lets --local hand the token to this shell
vsh token login --local --device --server https://auth.example.com --audience secret-broker
vsh http https://broker.example.net:8443/v1/prod                    # list
vsh http https://broker.example.net:8443/v1/prod/api/password       # read
echo -n "$NEW" | vsh http -X PUT -d @- https://broker.example.net:8443/v1/prod/api/password
```

Enable it with an `http` block; without one there is no HTTP listener.

```yaml
http:
  listen: ":8443"
  origin: "https://broker.example.net:8443"  # exactly what clients put in the URL
  issuer: "https://auth.example.com"         # voussh's jwt.issuer
  audience: "secret-broker"                  # this broker's name under voussh's jwt.audiences
  jwks: /etc/ssh-secret-broker/voussh-jwks.json   # from `voussh jwks`
  tls_cert: /run/secrets/tls.crt             # optional pair: the broker terminates TLS
  tls_key: /run/secrets/tls.key
```

The token is an EdDSA JWT bound to the client's key: every request also carries
a DPoP proof signed by that key, for that method and URL, usable once. The
broker checks all of it offline against the pinned `jwks` file and never calls
voussh.

A token becomes two principals, the subject and the role, which rules name like
any other:

```yaml
rules:
  - {principals: ["role:secrets-reader"], vault: prod, tags: [deploy], access: [list, read]}
  - {principals: ["alice@example.com"], vault: prod, tags: [db], access: [list, read, write]}
  - {principals: ["service:ci-runner"], vault: prod, tags: [deploy], access: [read]}
```

| Request | Does | Success |
|---|---|---|
| `GET /v1/<vault>` | list | 200, titles one per line |
| `GET /v1/<vault>/<item>/<field>` | read | 200, the raw value |
| `PUT /v1/<vault>/<item>/<field>` | write, value in the body | 204 |

`401` for any authentication failure, with the reason only in the audit log;
`404` for not found and for not permitted alike; `400` usage; `502` backend
error.

- **Without `tls_cert`** the broker speaks plain HTTP, for use behind a reverse
  proxy or on a private network. Values then cross that link unencrypted, and
  the audit log's `remote` is the proxy's address: forwarding headers are not
  trusted.
- **`origin` must match the client's URL** (scheme, host, port), or every proof
  is rejected.
- **Principals share one namespace with SSH.** A certificate or whitelist entry
  carrying the principal `role:deploy` matches the same rules as a token with
  that role. Both come from configuration you control; keep it in mind when
  naming principals.
- **`--local` keeps the token and its key in the shell's environment**, with
  nothing on disk, until the shell exits (voussh 0.3.2 or later). Without it
  `vsh` stores both in files under `~/.config/voussh`. Either way the token
  expires on its own.
- **Several replicas** each keep their own replay cache, so a captured proof
  could be replayed once per replica within its sixty seconds.

## Secrets on NixOS

The flake exports a NixOS module, `nixosModules.client`. A host declares which
files it needs and which 1Password fields go into them; the module fetches them
through the broker and keeps them current.

- **Nothing secret in the repository.** The configuration names items and
  fields. The values live only in 1Password and on the hosts allowed to read
  them.
- **No extra key to distribute.** A host authenticates with the SSH host key it
  already has.
- **Rotation is editing the item.** Hosts pick the new value up at their next
  hourly fetch and restart the services that use it.
- **Per-host scope.** What a host can read is decided by the broker's rules and
  the items' tags, not by what its configuration asks for.

### 1. Let the host in, on the broker

Whitelist the host's key and give it a `read` rule. Get the fingerprint with
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the host.

```yaml
whitelist:
  - fingerprint: "SHA256:..."        # web1's host key
    principals: [web1]
rules:
  - principals: [web1]
    vault: prod
    tags: [web]                      # web1 reads items tagged "web" and nothing else
    access: [read]
```

### 2. Declare the files, on the host

```nix
{
  inputs.ssh-secret-broker.url = "github:tlamadon/ssh-secret-broker";

  # in the host's modules:
  imports = [ inputs.ssh-secret-broker.nixosModules.client ];

  services.secretBrokerClient = {
    host = "broker.example.net";
    hostPublicKey = "ssh-ed25519 AAAA...";    # the broker's host_key.pub, pinned
    vault = "prod";

    # An environment file: one KEY=value line per entry.
    files.caddy-cloudflare = {
      path = "/var/lib/caddy-secrets/cloudflare.env";
      env.CF_API_TOKEN = "caddy-cloudflare/password";   # <item>/<field>
      units = [ "caddy.service" ];
    };

    # A file holding one bare value.
    files.backup-passphrase = {
      path = "/var/lib/backup-secrets/passphrase";
      value = "backup/password";
      owner = "backup";
      units = [ "backup.service" ];
    };
  };

  # The services read the files as they would any other.
  systemd.services.caddy.serviceConfig.EnvironmentFile =
    "/var/lib/caddy-secrets/cloudflare.env";
}
```

### What you get

Each file gets a unit, `secret-broker-fetch-<name>`, that runs before the units
listed in `units` start and again on a timer.

- **Content changed:** the file is replaced atomically and the listed units are
  restarted.
- **Fetch failed** (broker or backend unreachable, item missing or out of scope,
  empty value): the file is left exactly as it was and the fetch unit fails. The
  consumers start anyway, on the last good copy. The broker caches nothing, so
  this fallback is what covers an outage; write to persistent storage, not
  `/run`.
- **Retries:** a failed fetch is started again by systemd, five starts thirty
  seconds apart, which covers a broker being upgraded or a host still booting.
  After that the unit stays failed until the next timer run. A refusal is not
  retried at all: a key the broker does not accept, a broker host key that is
  not the pinned one, or an item that is missing or out of scope. To fetch by
  hand once the cause is fixed: `systemctl reset-failed
  secret-broker-fetch-<name>`, then `systemctl start` it.
- **Multi-line values** are refused for `env` files and allowed for `value`.

Values are written unquoted. That suits tokens; a value with quotes, backslashes
or leading and trailing spaces is read differently by systemd's
`EnvironmentFile` and docker's `env_file`.

### Options

Under `services.secretBrokerClient`:

| Option | Default | |
|---|---|---|
| `host` | required | Name the broker is reached at |
| `port` | `2222` | |
| `hostPublicKey` | required | The broker's SSH host key, pinned |
| `vault` | required | Vault the items are read from |
| `identityFile` | `/etc/ssh/ssh_host_ed25519_key` | Key the host authenticates with |
| `refresh` | `"hourly"` | systemd `OnCalendar` expression; `null` fetches only when a consumer starts |
| `after` | `[ ]` | Extra units to order the fetch after, such as a VPN |
| `files.<name>.path` | required | Where to write the file |
| `files.<name>.env` | `{ }` | Variable name to `<item>/<field>` |
| `files.<name>.value` | `null` | Instead of `env`: one `<item>/<field>` as the whole file |
| `files.<name>.owner`, `group`, `mode` | `root`, `root`, `0400` | |
| `files.<name>.units` | `[ ]` | Units that read the file |

The work is done by [`nix/fetch.sh`](nix/fetch.sh), also exported as the
`secret-broker-fetch` package for use outside NixOS.

## Audit log

One JSON line per request on stdout; operational messages go to stderr.

```json
{"time":"2026-11-14T17:38:52Z","level":"INFO","msg":"access","remote":"10.1.2.3:46900",
 "auth":"ssh","fingerprint":"SHA256:2UoF...","cert_key_id":"alice@laptop","cert_serial":9,
 "subject":"","token_id":"","principals":["ops"],"verb":"read","vault":"prod","item":"api",
 "field":"password","decision":"allow","rule":0,"duration_ms":212}
```

`decision` is `allow`, `deny` or `error`; `rule` is the index of the matching
rule; denials and errors carry a `reason`. `auth` is `ssh` or `jwt`. For a
token, `subject` and `token_id` are its `sub` and `jti`, and `fingerprint` is
the thumbprint of the key it is bound to. Rejected keys and rejected tokens are
logged with `"msg":"auth"`. Secret values, tokens and the service account token
are never logged.

## Details and limits

- Items are addressed by title and fields by ID or label. `/` separates the
  path, so titles and field names containing `/` are not addressable over SSH;
  over HTTP, write the `/` as `%2F`.
- If several items in the caller's scope share a title, the request fails
  rather than picking one.
- `write` drops one trailing newline from stdin and accepts up to 64 KiB. New
  items are created as Login items; fields other than `username` and `password`
  go into a section.
- Exec only: shell, PTY, subsystems and all forwarding are refused. One command
  per connection, 10 s handshake timeout, 30 s per connection.
- Not implemented: delete, certificate revocation lists (use short validity),
  config hot reload, rate limiting. 1Password service accounts are rate limited
  and every request costs two to four API calls.

## Threat model

- The broker holds a token that can read everything the service account can.
  Compromise of the broker host is compromise of those vaults: scope the
  account narrowly.
- The CA key mints identities. Whoever holds it can claim any principal. With
  an `http` block the same goes for voussh's token signing key, and for whoever
  can change the pinned `jwks` file.
- A token cannot be revoked before it expires. It is useless without the
  client's key, so keep voussh's `jwt.validity` short.
- Anyone who can edit tags in 1Password directly can move items in and out of
  scopes; the broker only guarantees that its own clients cannot.
- Clients must verify the broker's host key (`known_hosts`), otherwise a
  man-in-the-middle can receive the values they write.
- The audit log names vaults, items and fields. Treat it as sensitive metadata.

## Roadmap

- **Move into voussh.** The broker and
  [voussh](https://github.com/tlamadon/voussh) are released and upgraded
  together and share identities, so the plan is one repository, one binary and
  one image, with the broker as an optional part of voussh that is off unless
  configured. Its listeners stay on their own ports, and it can still run alone
  against pinned keys. The NixOS module moves with it, and this repository will
  then be archived with a pointer.
- **Separate token identities from SSH principals.** Rules will name token
  subjects and roles in their own fields, so an SSH principal can never match a
  rule written for tokens. See the shared namespace note under
  [HTTP access](#http-access-with-voussh-tokens).

## Development

```sh
go test -race ./...
nix flake check        # shellcheck, the fetch script against a stubbed broker, the module
```

The tests use an in-memory store, including an end-to-end test over a real SSH
connection with a generated CA.
