# resource-scanner

A free FiveM resource that looks through the other resources on your server and
lists code worth checking.

I'm not a security expert. This is a hobby project built with AI help. It catches
some common problems and will miss others. **A clean result does not mean your
server is safe**, and a finding does not mean a script is malicious.

## Install

1. Put the `resource-scanner` folder in your server's `resources` folder.
2. Add `ensure resource-scanner` to the end of `server.cfg`.
3. Restart the server. The first scan starts after about 10 seconds.

High findings are printed in the server console.

| Console command | What it does |
| --- | --- |
| `scanner_scan` | Scans again |
| `scanner_skipped` | Lists everything that was not checked |

## Dashboard (optional)

The dashboard shows every finding with an explanation. It uses the same public
port as your server, so it is off until you set a token. Use a long random one,
and put this line **above** the `ensure` line:

```
set scanner_token "at-least-24-random-characters"
```

Use `set`, not `setr` or `sets`, which would share it with players. Then open
`http://YOUR-SERVER:30120/resource-scanner/`. That address is not encrypted, so
use it from the server itself or a network you trust.

## What it looks for

- Code that is downloaded or decoded and then run
- Commands run on the host machine
- Text hidden behind character codes or large encoded blocks
- Changes to server permissions
- Database queries built by joining text
- Discord webhooks in files that players can read
- Events that let a player choose the money or items they get
- A short remote console password, or Script Hook being allowed

## What it can't do

- Read encrypted (escrow) files
- Follow a value between files or through variables
- Check `node_modules`, linked folders, or files over 2 MB
- Stop or remove anything

If the server does not allow it to list folders, it checks only the files named
in each manifest and reports the wildcards it could not follow.

## Privacy

It makes no web requests, changes no files, and sends nothing to players. All
contact with FiveM is in `server.js`.

## Rules

Most checks are in `rules.json`. Tests run with `node --test` (Node 18 or newer).

MIT license.
