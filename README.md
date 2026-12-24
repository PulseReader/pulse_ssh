# pulse_ssh

SSH for PulseReader. For now it holds one part: keeping passwords and key passphrases in the system keyring (Keychain on macOS, Credential Manager on Windows, Secret Service on Linux). The connection itself is not written yet.

`Remembering` wraps anything that implements `pulse_core::Servers`. It answers a password question from the keyring, saves what you type once the sign-in works, and replaces a saved password that stops working. The engine never sees the keyring.

```rust
let servers = Arc::new(Remembering::new(client, Arc::new(Keyring::default())));
```

Give `servers` to the engine's `Parts`, and keep a clone to call `forget(&server)`.

- Passwords are saved against `user@host:port`, so pointing a server name at another machine does not send it the old password.
- `without_saving()` reads saved passwords and never changes the keyring. Use it for an MCP server, or do not wrap at all if it must not sign in with saved passwords.

```sh
cargo test
cargo test -- --ignored
```

The second command writes a test entry to your real keyring and removes it again.
