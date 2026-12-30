<p align="center">
  <img src="docs/logo.svg" alt="PulseReader logo" width="96">
</p>

<h1 align="center">pulse_ssh</h1>

<p align="center">SSH for <a href="https://github.com/PulseReader/pulse_app">PulseReader</a>: host key checks, sign-in, saved passwords and reading log files over SFTP.</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/PulseReader/pulse_app/main/docs/ssh.png" alt="PulseReader's form for connecting to a server with an SSH agent, a key file or a password" width="80%">
</p>

It never writes to the server and runs no commands there.

```rust
let client = SshClient::new();
let servers = Arc::new(Remembering::new(client, Arc::new(Keyring::default())));
```

Give `servers` to the engine's `Parts`, and keep a clone to call `forget(&server)`.

## Servers

The servers listed are the `Host` entries in `~/.ssh/config`. `HostName`, `User`, `Port`, `IdentityFile`, `IdentityAgent`, `IdentitiesOnly`, `ProxyJump` and `Include` are followed. `Match` blocks are skipped, apart from `Match all`. Settings under `Host *` also apply to a server typed in by address.

## Trust

- A server not seen before is shown with its fingerprint, and nothing is sent to it until it is trusted. It is then added to `~/.ssh/known_hosts`.
- `/etc/ssh/ssh_known_hosts` is also read.
- A server whose key has changed is refused.

## Signing in

| Choice | What is tried |
| --- | --- |
| SSH agent | The agent, then keys without a passphrase, then a password |
| Key file | The agent's copy of the key, then the file, asking for its passphrase |
| Password | The password, also over keyboard-interactive |

Not supported yet: host certificates, and one-time codes. A jump host must accept a key or the agent, never a password.

## Reading

- Rotated files are found by name, so following carries on through rotation.
- Compressed files are copied to a private folder in the system's temporary folder and unpacked there. Nothing is installed on the server.
- A lost connection is reported to the engine, which connects again and carries on.

## The keyring

`Remembering` wraps anything that implements `pulse_core::Servers`. It answers a password question from the keyring (Keychain on macOS, Credential Manager on Windows, Secret Service on Linux), saves what you type once the sign-in works, and replaces a saved password that stops working. The engine never sees the keyring.

- Passwords are saved against `user@host:port`, so pointing a server name at another machine does not send it the old password.
- `without_saving()` reads saved passwords and never changes the keyring. Use it for an MCP server, or do not wrap at all if it must not sign in with saved passwords.

## Tests

```sh
cargo test
cargo test -- --ignored
```

The tests run a small SSH server of their own on this computer. The second command also writes a test entry to your real keyring and removes it again.
