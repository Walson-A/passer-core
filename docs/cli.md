# Command-line guide

`passer-core` is one device on the command line: enough to try everything without an app.
`passer-core <command> --help` lists every option.

Each device keeps its key, group, rules and journal in one folder, given by `--home` (or
`PASSER_CORE_HOME`). Two folders make two devices, even on one machine. Without it, the
device lives in your user's application data folder.

## Create a group and add a device

```sh
passer-core --home ./pc init --group Home --name PC
passer-core --home ./pc serve --invite
```

`serve` keeps the device reachable until Ctrl+C. `--invite` prints a link that works once, for
10 minutes (`--invite 5` for 5). The link contains a secret: anyone who has it can join.

```sh
passer-core --home ./laptop join '<link>' --name Laptop
```

Compare the six-digit code on both sides. If they differ, run
`passer-core --home ./pc remove Laptop`.

A device invited with `--invite --as-approver` can also invite others and approve sensitive
actions.

| Command | Does |
| --- | --- |
| `status` | shows this device and the members of the group |
| `remove <device>` | removes a device for good |
| `sync <device>` | fetches the latest list of devices from another member |

## Ask another device to do something

```sh
passer-core --home ./laptop call PC device.info
```

The device can be given by name or by the beginning of its id. A capability that takes input
gets it as JSON, after its name.

## Files

The receiving side chooses what it opens: a folder where files arrive, a folder it shares, or
both.

```sh
passer-core --home ./pc serve --inbox ./Inbox --share ./Public
```

```sh
passer-core --home ./laptop send PC ./video.mp4            # lands in the PC's Inbox
passer-core --home ./laptop files PC                       # what the PC shares
passer-core --home ./laptop get PC notes.pdf --to ./notes.pdf
```

## Permissions and journal

| Command | Does |
| --- | --- |
| `policy` | shows this device's rules |
| `grant` | gives an AI agent one capability on this device |
| `journal` | shows recent calls: who, what, allowed or refused, never the content |

A running `serve` reads the rules when it starts: restart it after a `grant`.

## Connect an AI agent

The agent talks to one device, the bridge, which passes its requests to the others. Here the
bridge is the laptop, and the PC accepts `device.info` from the agent named `claude`:

```sh
passer-core --home ./pc grant --agent claude --via Laptop --capability device.info --decision allow
```

`--decision` is `allow`, `ask` (the default: you approve each use on the PC or on another
approver) or `deny`.

Then declare the bridge in your MCP client. For Claude Desktop:

```json
{
  "mcpServers": {
    "passer": {
      "command": "passer-core",
      "args": ["--home", "C:/path/to/laptop", "mcp", "--agent", "claude"]
    }
  }
}
```

If you use a coordination server or your own relay, add the same `--coord`, `--network` and
`--relay` options to `args`, before `mcp`.

## How devices find each other

| Option | Uses |
| --- | --- |
| `--network n0` (default) | n0's public relays and address lookup, for development only |
| `--network local` | direct addresses only |
| `--network relay --relay <url>` | a relay you run |

With `--network local`, nothing looks devices up. Either give the address that `serve` prints:

```sh
passer-core --home ./laptop --network local call PC device.info --addr 192.168.1.20:53216
```

or run a coordination server, which remembers where each device is:

```sh
passer-coord --home ./coord                 # prints the --coord value to use
passer-core --home ./pc --network local --coord <id>@<ip:port> serve
passer-core --home ./laptop --network local --coord <id>@<ip:port> call PC device.info
```

[Self-hosting](self-hosting.md) explains how to run both servers for devices away from home.
`PASSER_CORE_COORD` and `PASSER_CORE_RELAY` replace the options.
