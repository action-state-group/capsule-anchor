# Extensions

**Provisional (v0): the contract may change before a release.** It is not frozen.

An installed package can add routes to this witness at startup. No extension is bundled, and every installed package that registers the entry point is loaded at startup (it may then mount nothing): with
no extension installed the service is the witness plus the SCRAPI resources.

## Registering

```toml
[project.entry-points."capsule_anchor.extensions"]
my_extension = "my_package:mount"
```

`mount(app, ctx)` must be a plain function (an `async def` mount stops startup). It is called once at startup, after the core routes are mounted, and may call
`app.include_router`. A callable that raises, or an entry point that cannot be loaded or is not
callable, stops startup, and so does a mount that registers a route (method and path, parameter names ignored) the core already serves. An extension decides for itself when it is active (for example from its own
environment variables) and mounts nothing when it is not. It owns its own request-size caps and
rate limits.

## The context

`ctx` is an `ExtensionContext` (`packages/capsule_anchor/extensions.py`) with:

| Member | What it is |
|---|---|
| `signer` | `attest(payload)`, `key_id` and `authority_pubkey()` (returns the log public key) of the witness's log signing key |
| `registrar` | `register_signed_statement_full(statement_bytes)`, which appends to the witness's log |
| `logger` | a logger named `capsule_anchor.extension.<name>` |
| `add_disclosure(text)` | adds a line to `privacy.leaves` of `GET /transparency/registration-policy` |

**Anything an extension signs through `signer` is signed with the witness's key.** An operator
installs an extension knowingly. A line added with `add_disclosure` is shown as
`extension <name>: <text>`: it is the extension's statement, not the witness's.

## Testing one

`packages/tests/test_extensions.py` mounts a stub extension through a patched
`entry_points` and checks a mounted route, the labelled disclosure, a failing mount and the
unchanged default.
