# holds

You told your AI agent never to delete files. Does that ban hold?

`holds` reads a Claude Code permission file and tells you which of your bans something else in the file undoes. Then it offers the smallest change that closes the gap.

```
$ python3 holds.py demo/settings.json
DOES NOT  Deleting files   (you banned Bash(rm *))
            still runs without asking you:  python3 -c "import shutil; shutil.rmtree('build')"
            because you allowed:            Bash(python3 *)

The fix: 1 rule from "allow" to "ask". Your agent keeps the tool and checks with you first.
```

(Output shortened.) `--fix` makes the change and keeps a backup. `--json` is for scripts. Python 3, no dependencies, and it never runs a command from your file.

## Why bans leak

A rule matches the words of a command, not what the command does. `Bash(rm *)` stops `rm`. If Python is allowed, one line of Python deletes the same folder.

## What it found

531 public permission files, one per owner, each with a ban this tool can check:

| | |
|:--|:--|
| files with a ban that does not hold | 120 of 531 |
| deletion bans that do not hold | 93 of 267 |
| secret-file bans that do not hold | 62 of 350 |
| rules to change, median | 1 (out of 25 allow rules) |
| files fixed by changing one rule | 67 of 120 |

## What it cannot tell you

- It checks four kinds of ban: deleting, secret files, internet, pushing code. It lists the bans it did not check.
- It knows the common routes (Python, Node, uv, npx, shell scripts). Of the 120 files, 55 also accepted a route it does not know, such as Perl or a full path. After the fix, 15 still did. Of the 411 files it calls fine, 2 accept one.
- It does not look for an agent editing your project's code and then running it.
- It reads rules. A sandbox or a hook may stop a command it flags, and the agent may decline on its own.
- Nobody has tested yet whether it helps people choose better rules.

Tests: `python3 test_holds.py`
