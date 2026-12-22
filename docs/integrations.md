# Every agent harness

rSandBox confines a tool call where the call runs, and only there: on a Linux
machine you control. It is the same for every model and every vendor, because
the model is not what runs the command. What matters is whether the tool call
ends in a process on a machine of yours, and who wrote the grants it runs
with.

A harness can be given rSandBox in three ways. Each is described here as its
vendor documents it. Every row names the page that was read and the day it
was read, or says that it was not verified.

## What each way holds

| Way | What it is | What it holds |
| --- | --- | --- |
| `rsandbox mcp` | A server on the harness's standard streams, by the Model Context Protocol, with the tools `run`, `plan` and `doctor` | The cell, when the harness's own shell tool is denied: then the grants of the server are the only policy there is |
| `rsandbox hook claude-code`, `rsandbox hook codex` | The request a harness makes before a shell call, answered with the same call inside a cell | Convenience, and no boundary. Both vendors say so of their hooks |
| `rsandbox run` | The command line | The cell, wherever the tool is your own code |

The hooks are no boundary because a hook that does not run leaves the command
bare, and a hook can fail to run: its path is wrong, it crashes, it takes too
long. Claude Code: "On most events, when a hook fails or times out, Claude Code
still carries out the action", and it offers `onFailure: "block"` to change
that. Codex: "Treat tool hooks as a useful guardrail, not a complete
enforcement boundary", and "A `PreToolUse` error, timeout, or malformed
response can let the tool run." What holds is the cell, once the command is in
it. Where a command must never run outside a cell, the harness's own shell tool
is denied and the server is the way.

## The server, by harness

```text
rsandbox mcp [--at-once N] [--ready N] [GRANTS...]
```

The grants are the server's own command line, which the harness's
configuration holds. A tool call names a command, and can make a limit smaller:
`command` (an array of strings, the program first), `time` (seconds, at most
the server's own `--time`) and `cwd` (a directory of the cell). Nothing a model
writes can widen the cell. An argument that is not one of these three is
refused with the JSON-RPC error `-32602`.

`--at-once` is how many cells may run at the same time, 4 unless given.
`--ready` is how many are kept built for calls to come, 1 unless given: raise
it for a harness that makes several calls at once, and set it to `0` where
three sleeping processes and one to two megabytes are too much to keep. A cell
that waits also keeps what it was granted mounted: a disk that is unmounted on
the host stays in use until the next call, or until the server ends. Both
options come before the grants.

Every harness starts the same program, with the same arguments. What differs
is where each keeps its configuration and how long it lets a call run: most
end a call after a minute or less unless told otherwise, and ending the call
ends the cell. Give a cell that works longer a harness that waits for it.

| Harness | How it is told of the server | How long a call may run | Read |
| --- | --- | --- | --- |
| Claude Code | `claude mcp add rsandbox -- rsandbox mcp …`, kept in `~/.claude.json`; with `--scope project`, in `.mcp.json` of the project | `timeout` in the server's entry, in milliseconds; else `MCP_TOOL_TIMEOUT`. A call with no answer and no progress fails after 30 minutes over standard streams | [MCP](https://code.claude.com/docs/en/mcp), 2026-12-18 |
| Codex CLI | `codex mcp add rsandbox -- rsandbox mcp …`, or `[mcp_servers.rsandbox]` in `~/.codex/config.toml` | `tool_timeout_sec`, **60 by default**; `startup_timeout_sec`, 10 | [MCP](https://developers.openai.com/codex/mcp), 2026-12-18 |
| OpenAI Agents SDK (Python) | `MCPServerStdio(name=…, params={"command": "rsandbox", "args": […]}, client_session_timeout_seconds=…)` | `client_session_timeout_seconds`, **5 by default**; `require_approval` for each tool | [MCP](https://openai.github.io/openai-agents-python/mcp/), 2026-12-18 |
| Gemini CLI | `gemini mcp add rsandbox rsandbox mcp …`, or `mcpServers` in `~/.gemini/settings.json` or `.gemini/settings.json` | `timeout`, in milliseconds; 600,000 for a tool call by default. `trust` is false by default: each call is confirmed | [MCP servers](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md), 2026-12-18 |
| Google ADK (Python) | `McpToolset(connection_params=StdioConnectionParams(server_params=StdioServerParameters(command="rsandbox", args=["mcp", …])))` | `timeout` on `StdioConnectionParams`; the page advises one, that a program of the server's not hang | [MCP tools](https://adk.dev/tools-custom/mcp-tools/), 2026-12-18 |
| Qwen-Agent | A block `mcpServers` with `command` and `args`, as its README shows; it needs the extra `qwen-agent[mcp]` | The README says nothing of it | [The repository](https://github.com/QwenLM/Qwen-Agent), its README, 2026-12-18 |
| OpenHands | It has servers of the protocol in its settings | Not verified | Not verified: the page of its documentation moved, and only files of the repository were seen |
| Any other harness with a client of the protocol over standard streams | The program, with its grants | What the harness allows | [The specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio), 2026-12-17 |
| Amazon Bedrock, Microsoft Foundry, Google Vertex AI, and the hosted code execution of any vendor | — | — | Not verified. A tool that runs on the vendor's machines is beyond anyone's reach but the vendor's |

The grants the examples below give are a starting point for a cell that runs a
shell: a system to read, a `/tmp` of the cell's own, and a `PATH`. A project
is granted with `--rw /where/it/is=/work` and named `--cwd /work`.

### Claude Code

```console
$ claude mcp add rsandbox -- rsandbox mcp --ro /usr --ro /etc --tmpfs /tmp --env PATH=/usr/bin:/bin
```

To make the server the only way to run a command, deny the shell tool. "A bare
tool name like `Bash` removes the tool from Claude's context entirely, so
Claude never sees it" ([permissions](https://code.claude.com/docs/en/permissions),
2026-12-18). In `.claude/settings.json`:

```json
{
  "permissions": {
    "deny": ["Bash"]
  }
}
```

### Codex CLI

```toml
[mcp_servers.rsandbox]
command = "rsandbox"
args = ["mcp", "--ro", "/usr", "--ro", "/etc", "--tmpfs", "/tmp", "--env", "PATH=/usr/bin:/bin"]
tool_timeout_sec = 600
```

The command execution tools of Codex are turned off by
`[features] shell_tool = false`, as its reference describes: "Enable command
execution tools (stable; on by default)"
([configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference),
2026-12-18). That was read there and not tried with Codex here.

### OpenAI Agents SDK, Python

```python
from agents.mcp import MCPServerStdio

cell = MCPServerStdio(
    name="rsandbox",
    params={
        "command": "rsandbox",
        "args": ["mcp", "--ro", "/usr", "--ro", "/etc", "--tmpfs", "/tmp",
                 "--env", "PATH=/usr/bin:/bin"],
    },
    client_session_timeout_seconds=600,
)
```

### Gemini CLI

```json
{
  "mcpServers": {
    "rsandbox": {
      "command": "rsandbox",
      "args": ["mcp", "--ro", "/usr", "--ro", "/etc", "--tmpfs", "/tmp",
               "--env", "PATH=/usr/bin:/bin"],
      "timeout": 600000
    }
  }
}
```

### Google ADK, Python

```python
from google.adk.tools.mcp_tool import McpToolset
from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams
from mcp import StdioServerParameters

cell = McpToolset(
    connection_params=StdioConnectionParams(
        server_params=StdioServerParameters(
            command="rsandbox",
            args=["mcp", "--ro", "/usr", "--ro", "/etc", "--tmpfs", "/tmp",
                  "--env", "PATH=/usr/bin:/bin"],
        ),
        timeout=600,
    )
)
```

The page shows `tool_filter=[…]` to keep some of a server's tools from the
agent.

## The hooks, by harness

```text
rsandbox hook claude-code|codex [--approve] [GRANTS...]
```

The hook is started by the harness before each call of its shell tool, with the
call on the hook's standard input. It answers with the same call, its command
wrapped in `rsandbox run` with the grants the hook itself was given, run by the
shell the harness names in `SHELL`. The hook needs `--env PATH=…`: a program is
looked up in the cell's `PATH`, never in the harness's. A call's own timeout,
where the harness gives one, becomes the cell's limit, within the hook's.

A profile's rule that needs a person is answered in the only ways that let no
bare command through. Claude Code is asked, and shown the command as it would
run, the cell around it: approving runs that. Codex cannot be asked from a
hook — it says of `ask` that it is "parsed but not supported yet" — so there
the call is refused, with the sentence, until the hook is started with
`--approve`. A rule that denies refuses every call, on both. A refusal is
exit code `2` with the sentence on the standard error, which each page names
as a way to block a call.

### Claude Code

In `.claude/settings.json` ([hooks](https://code.claude.com/docs/en/hooks),
2026-12-17):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "rsandbox hook claude-code --ro /usr --ro /etc --tmpfs /tmp --env PATH=/usr/bin:/bin",
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

`onFailure: "block"` needs Claude Code v2.1.295 or later. Without it a hook
that fails lets the call through.

A hook with a `Bash` matcher also runs on shell commands Claude starts with
its Monitor tool, "but its `allow` and `updatedInput` have no effect on
them" (v2.1.314 or later): those commands are not wrapped. Where every
command must be in a cell, the server is the way, as it is wherever a hook
may fail to run.

### Codex CLI

In `~/.codex/hooks.json`, or `.codex/hooks.json` of a trusted project
([hooks](https://learn.chatgpt.com/docs/hooks), 2026-12-17):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^Bash$",
        "hooks": [
          {
            "type": "command",
            "command": "rsandbox hook codex --ro /usr --ro /etc --tmpfs /tmp --env PATH=/usr/bin:/bin"
          }
        ]
      }
    ]
  }
}
```

"Non-managed hooks must be reviewed and trusted before they run": a hook that
was changed is skipped until it is trusted again, and while it is skipped the
call goes ahead.

What the hook wraps is the cell's grants as they stand on its own command line,
and a harness keeps what it ran in its transcript. To keep a value out of that,
give the hook a profile by file: `--profile ~/.config/rsandbox/cell.json`.

To hold every call to [rules of
engagement](architecture.md#rules-of-engagement), add `--engagement FILE` to
the grants of the server or the hook, with the file where the agent cannot
write. Each call reads it again, so one that is over ends the work.

## The command line, for any harness whose tool is your own code

`rsandbox run [GRANTS...] -- COMMAND` starts a cell and ends as the command
ended. `--result FD` writes one line of JSON about the cell on a descriptor of
the caller's, and `--record FILE` keeps it with the lines of the cells before.
The exit codes are in the usage text. This is the way for a tool that is your
code on a machine of yours, whatever the model: [the README](../README.md) has
the grants, and [architecture.md](architecture.md) the cell.

## How the server behaves

- The server builds nothing in its own process. Every cell is `rsandbox run`,
  started as a child of the server with the server's grants, and `doctor` is
  started the same way.
- A launcher is tied to the server: it ends, with its cell, however the server
  went, including being killed.
- Four cells run at once by default (`--at-once`, up to 64), and 64 calls may
  wait. A call that cannot wait is answered at once, as an error, saying so.
- When the harness closes the server's input, every cell is ended, and the
  server ends once none is left. A request asked to stop
  (`notifications/cancelled`) ends its cell and is answered by nothing: the
  command is asked to stop, and killed when it has not ended half a second
  later.
- The answer to `run` is the line about the cell ([what it holds is in
  architecture.md](architecture.md)) with `stdout`, `stderr`, and how many
  bytes of each were cut: the end of each stream is kept, to 64 KiB. A call
  whose command did not exit with 0, or whose cell could not be built, has
  `isError: true`.
- Two protocols are spoken. A client of the revision of 2026-07-28, which
  carries its version in `_meta`, is served without a handshake; a client that
  opens with `initialize` is served as the earlier revisions are, and is told
  nothing of what the newest adds. The same server serves both.
- The server says nothing of the values of the environment it was given, in
  its instructions or its tools: a value is for the cell.

The server's cell may have a `--time`, which is the most any call may ask for,
and a `--record`, which keeps a line for every cell it runs. `--result` is the
server's own there, and is refused among the grants.

## What was not verified

- OpenHands: that it starts a server of the protocol from its settings was
  seen in the files of its repository, and its documentation was not read.
- Qwen-Agent: how long it lets a call run.
- That Codex turns its command tools off with `shell_tool = false`: read in
  its reference, and not tried.
- What a shell command of Claude Code's Monitor tool looks like when it
  reaches a hook: read that the hook runs on it and that its `allow` and
  `updatedInput` have no effect there, and not which `tool_name` it carries.
- Amazon Bedrock, Microsoft Foundry, Google Vertex AI, and the other hosted
  ways of running code: none was read. A call that runs on a machine that is
  not yours cannot be confined by rSandBox.
- None of the harnesses was run here: what the server does was tested with a
  client of its own, speaking each protocol; what each harness does with an
  answer is as its pages say.
