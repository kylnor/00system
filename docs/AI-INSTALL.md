# Set up 00system from an AI chat

These instructions are for an AI agent (Claude, Codex or another) that a person has asked to set up
00system. People can follow the shorter steps in the [README](../README.md).

00system gives the AI apps on one computer a shared memory, stored as plain files on that computer.

Work in this order. Use plain, short sentences with the person. They may never have used a terminal.

## 1. Ask two questions

Ask both in the chat and wait for the answers. Do not guess either one.

1. What should I call you?
2. Do you want your AI apps to save your conversations, so each one can look them up later?
   Conversations are saved as plain text files on this computer. Anyone who can open your files can
   read them, and an AI app sees the parts it looks up.

Only a clear yes to question 2 counts as a yes.

## 2. Install

Windows, from any shell:

```
powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/kylnor/00system/main/install.ps1))) -NoSetup"
```

macOS or Linux:

```
curl -fsSL https://raw.githubusercontent.com/kylnor/00system/main/install.sh | sh -s -- --no-setup
```

It needs no administrator rights, and it brings its own Node.js if the computer has none that works.
The app's sandbox may need the person's approval for network access and for writing to their home folder.

The output has a line that starts with `Command:`. Use that full path in step 3, because this chat
may not see the new command yet.

## 3. Set up

Replace `COMMAND` with that path and `NAME` with the person's answer. Keep the quotes. Leave out any
character in the name that is not a letter, number, space, period, hyphen or apostrophe.

If they said yes to saving conversations:

```
COMMAND setup --name "NAME" --capture --json
```

If they said no:

```
COMMAND setup --name "NAME" --no-capture --json
```

In PowerShell, put `&` and a space before a quoted path.

This creates the memory folder, connects the Claude, Codex and Gemini apps it finds, and turns on a
daily check that reads the memory files and reports problems.

## 4. Report

Read the JSON result.

- `state` is `completed`: tell the person which `apps` are connected, then give them every item in
  `next_steps`, in order. Those steps are theirs to do. This chat cannot see the new memory until the
  app restarts.
- `state` is `partial`, or an app has `"ok": false`: run `COMMAND fix --json`, then explain what it
  says in plain words.
- `apps` is empty: no supported AI app was found. Tell the person to open Claude Code or Codex once,
  then run setup again.

Do not edit the apps' settings files by hand, delete the memory folder, or use `--force`. If something
fails twice, show the person the exact message and stop.
