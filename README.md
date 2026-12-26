<p align="center">
  <img src="docs/assets/banner.png" alt="A beam of light leaves a phone, passes through the Passer logo and reaches a laptop">
</p>

<h1 align="center">passer-core</h1>

<p align="center"><b>Your devices, talking to each other directly, and only to each other.</b></p>

<p align="center">
  <a href="https://github.com/Walson-A/passer-core/actions/workflows/ci.yml"><img src="https://github.com/Walson-A/passer-core/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-2b2c2f" alt="License: MIT or Apache-2.0"></a>
</p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="#use-it-in-your-project">Use it in your project</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="docs/security.md">Security</a>
</p>

You want to send a video from your phone to your PC, or see the PC's screen from the sofa.
Before any of that can happen, the two devices have to recognise each other, find each other
and agree on what is allowed. passer-core is the Rust library that does this part:

1. **Recognise.** You scan a code once, and the phone joins the list of your devices. Strangers
   cannot get in.
2. **Reach.** The phone finds the PC, directly when it can, through a relay when it cannot.
   Everything is encrypted from one to the other.
3. **Ask.** The PC checks your rules, asks you if needed, then accepts or refuses.
4. **Pass.** The file, the command or the stream goes through.

Your app decides what the devices do and what people see. passer-core has no interface of its
own. It is the open core of [Passer](https://github.com/Walson-A/Passer).

> [!WARNING]
> This is a prototype (0.1). The protocol will change and nobody outside the project has
> audited it. Do not use it yet for anything that matters.

![Two terminals. A PC prints a one-time invitation, a laptop joins with it, both show the same six-digit code, then the laptop sends a file and reads the PC's description.](docs/assets/demo.svg)

## Why it is different

- **No server can add a device.** The list of your devices is a log signed by the devices
  themselves. Whoever stores it can only pass it along.
- **Nobody in the middle can read anything.** Connections go straight from one device to the
  other when the network allows it, and through a relay that only sees encrypted bytes when
  it does not.
- **One checkpoint for every action.** A person's device and an AI agent go through the same
  checks, on the device that acts.

![Every request crosses seven checks: member, input, rule, approval, indicator, session, journal. A laptop's file.drop goes through. An AI agent without a grant stops at the rule, and the refusal is written in the journal.](docs/assets/checkpoint.svg)

## Try it

You need [Rust](https://rustup.rs). Two terminals on one machine are enough.

```sh
git clone https://github.com/Walson-A/passer-core
cd passer-core
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

In PowerShell, the last line is `$env:Path = "$PWD\target\release;$env:Path"`. Set it in both
terminals.

In the first terminal, create a group and invite a device:

```sh
passer-core --home ./pc init --group Home --name PC
passer-core --home ./pc serve --invite --inbox ./Inbox
```

In the second, join with the link it printed, then use the PC:

```sh
passer-core --home ./laptop join '<link>' --name Laptop
passer-core --home ./laptop call PC device.info
passer-core --home ./laptop send PC ./video.mp4
```

Both terminals show the same six-digit code when the laptop joins. If the codes differ,
someone is in between: remove the device.

By default the command line finds devices through [n0](https://n0.computer)'s public relays,
which are meant for development. [The command-line guide](docs/cli.md) covers a purely local
network, your own servers, shared folders and permissions.

## Use it in your project

An ability is a small Rust module: it says what it offers, then does it. Here, a PC that can
show a note:

```rust
#[async_trait]
impl Module for Notes {
    fn manifest(&self) -> Manifest {
        let input = json!({
            "type": "object",
            "properties": { "text": { "type": "string", "maxLength": 200 } },
            "required": ["text"]
        });
        Manifest {
            module: "notes".into(),
            version: "0.1.0".into(),
            capabilities: vec![Capability::call(
                "note.show", "Show a note", "Shows a short note on the screen.", Effect::Write, input,
            )],
        }
    }

    // Runs only once the caller, the input and the rules have been checked.
    async fn invoke(&self, _: Ctx, _: &str, input: Value) -> Result<Value, ModuleError> {
        println!("Note: {}", input["text"]);
        Ok(json!({ "shown": true }))
    }
}
```

The PC adds it, and any device of the group can call it:

```rust
pc.add_module(Arc::new(Notes));
pc.start(NetworkKind::LocalOnly, None).await?;

// on the laptop
laptop.call("PC".into(), "note.show".into(), r#"{"text":"Dinner is ready"}"#.into()).await?;
```

The complete program, with the pairing, is
[`notes.rs`](crates/passer-ffi/examples/notes.rs). There is no crates.io release yet, so depend
on a commit:

```toml
[dependencies]
passer-ffi = { git = "https://github.com/Walson-A/passer-core", rev = "<commit>" }
passer-bus = { git = "https://github.com/Walson-A/passer-core", rev = "<commit>" }
```

[Integrating](docs/integrating.md) covers iPhone and Android apps, files, streams, and what is
still missing for a product.

## Let an AI agent use a device

passer-core speaks [MCP](https://modelcontextprotocol.io), so Claude Desktop, Claude Code or
Cursor can use what your devices offer. An agent starts with nothing. You grant it one
capability at a time, on the device concerned:

```sh
passer-core --home ./pc grant --agent claude --via Laptop --capability device.info --decision allow
```

With `--decision ask`, the PC asks you each time. Setting up the client takes one entry in
its configuration: [see the guide](docs/cli.md#connect-an-ai-agent).

## Where it runs

| | Embedded through | Checked in CI |
| --- | --- | --- |
| Windows, macOS, Linux | Rust | builds and tests |
| iOS | Swift bindings | builds |
| Android | Kotlin bindings | builds |

The bindings expose a single object, `PasserDevice`. Prototype builds for phones are in the
[releases](https://github.com/Walson-A/passer-core/releases). Details for each system are in
[docs/platforms.md](docs/platforms.md).

## What is inside

| Crate | Role |
| --- | --- |
| [`passer-identity`](crates/passer-identity) | the device's key, kept in the system's vault |
| [`passer-membership`](crates/passer-membership) | the signed list of devices, invitations, removals |
| [`passer-node`](crates/passer-node) | encrypted connections, over [iroh](https://github.com/n0-computer/iroh) |
| [`passer-bus`](crates/passer-bus) | the checkpoint: rules, approvals, sessions, journal |
| [`passer-files`](crates/passer-files) | module: send, list and fetch files |
| [`passer-exec`](crates/passer-exec) | module: run a command fixed by the host app |
| [`passer-forward`](crates/passer-forward) | module: reach a local TCP service of another device |
| [`passer-device-info`](crates/passer-device-info) | module: describe the device |
| [`passer-mcp`](crates/passer-mcp) | the bridge for AI agents |
| [`passer-ffi`](crates/passer-ffi) | the library for apps, with Swift and Kotlin bindings |
| [`passer-coord`](crates/passer-coord) | server: helps devices find each other |
| [`passer-push`](crates/passer-push) | server: wakes sleeping phones |
| [`passer-cli`](crates/passer-cli) | the `passer-core` command |

Screen sharing and remote control are left out on purpose: an app can build them on top, as
modules. There are no accounts and no hosted service.

## Documentation

- [Command-line guide](docs/cli.md): every command, with examples
- [Integrating](docs/integrating.md): use it in your app, and what is still missing for a product
- [Platforms](docs/platforms.md): Windows, macOS, Linux, iOS and Android
- [Self-hosting](docs/self-hosting.md): your own relay and coordination server
- [Architecture](docs/architecture.md): the protocol, layer by layer
- [Security model](docs/security.md): threats, defences, review findings and known gaps

## Contributing

Bug reports, questions and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says
how to start. Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) explains.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Contributions are accepted
under the same terms.
