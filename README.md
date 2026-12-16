# DSH Custom Sandbox

Give an agent access to a project and its build cache while keeping private files out of reach. Set shared rules for a DSH profile and override them in individual workspaces.

## Install

In DSH, open **Plugins → Add plugin** and install `dsh-custom-sandbox` from npm, or select a release archive (`.tgz`). Enable **Custom sandbox**. Restart DSH if prompted. The plugin targets local tools in DSH `0.3.0-rc.2` and compatible releases. Disable the bundle to return to the built-in policy.

## Configure a project

Create `.dsh/dsh_custom_sandbox.toml` in the workspace root. For example, to keep Git metadata read-only, protect private keys, and allow an external build cache:

```toml
[sandbox.common.filesystem]
"~/.ssh" = "secret"

[sandbox.workspace-write.filesystem]
"." = "write"
"./.git" = "read"
"~/.cache/my-build" = "write"
":slash_tmp" = "deny"

[sandbox.workspace-write.network]
enabled = false
```

To share rules across projects, put `dsh_custom_sandbox.toml` directly in the active profile directory (`DSH_PROFILE_DIR`). Each profile has its own file. Both files use the same syntax and resolve relative paths from the workspace root. Save the file before starting the next tool call. Running commands retain the permissions they started with.

## Choose permissions

| Value | Effect |
| --- | --- |
| `write` | Read and modify files. |
| `read` | Read files without changing them. |
| `deny` | Block access. More specific exceptions can reopen a path. |
| `secret` | Block access even when another rule grants it. |

Use `.` for the workspace, `..` for its parent, and `~` for your home directory. `:slash_tmp` refers to the platform temporary directory. `:minimal` identifies basic shell startup resources. Use forward slashes in TOML paths, including on Windows.

Use `common` to share rules between `read-only` and `workspace-write`. By default, the workspace is readable in the former and writable in the latter. Both configuration files default to read-only. A mode-specific entry for the file can override that default.

When multiple rules match, the first difference in this list decides:

1. `secret` takes precedence over any other permission.
2. A mode-specific rule takes precedence over `common`.
3. Workspace rules take precedence over profile rules.
4. A child path takes precedence over its parent. For the same path, `deny` wins over `read`, then `write`.

## Network access

```toml
[sandbox.workspace-write.network]
enabled = "ask"
```

| `enabled` | `web_fetch` and `web_search` | Bash and PowerShell |
| --- | --- | --- |
| `true` or omitted everywhere | Keep DSH defaults | No additional network restriction |
| `"ask"` | Request DSH approval for each call | Block networking |
| `false` | Hide both tools and deny stale calls | Block networking |

Quote `"ask"` in TOML. An unanswered, rejected or cancelled request never grants access. Approval applies only to the displayed call, not the shell. A mode-specific value overrides `common`; within a section the workspace overrides the profile. Tool lists refresh between steps and at turn start. The execution check reads the current policy even if the model still sees an old tool list. This setting does not classify arbitrary third-party tools.

DSH handles permission escalation. `danger-full-access` runs outside these rules, including `secret`.

## Platform notes

The plugin applies to local agent file tools, search, Bash, PowerShell, and web tools. It leaves host operations alone. With no configuration file, commands use DSH's built-in runner. A remote execution host cannot enforce local path rules, so calls with custom restrictions require a local host.

- **Linux:** Install Bubblewrap for custom commands. On x86-64 systems with the GNU runtime, `:minimal` covers Bash, the dynamic loader, libc and libtinfo. External commands may need additional resources.
- **Windows:** The release includes an x64 AppContainer launcher. It grants temporary access to allowed paths and removes the grants on normal exit. `:minimal` includes the system Windows PowerShell directory. PowerShell may show the workspace as `Session:\`. AppContainer can restrict unlisted paths, developer tools and loopback connections more than the default runner. Commands that need the same temporary permissions run in sequence.
- **macOS:** The Seatbelt backend uses Bash and system libraries for `:minimal`. It has not yet been tested on macOS.
