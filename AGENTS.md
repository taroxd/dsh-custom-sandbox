# Maintenance guide

## Scope

Keep documentation and source comments in English. The plugin UI and runtime messages support English and Simplified Chinese. Keep user profiles, test fixtures, local installation details, personal paths, and generated archives out of version control.

## Architecture

- Read the active directory and module anchor from `profileContext`. Resolve both TOML files for each tool call. Profile rules belong directly in the profile directory, not in the DSH home directory.
- `src/policy.js` handles precedence and path resolution. `src/runtime.js` keeps a policy snapshot in async-local storage. DSH owns escalation; never add a separate confirmation step for changes within a mode.
- Keep the built-in filesystem and sandbox services mounted. Replacing either service can interrupt other components during a hot reload. The bundle inserts a single plugin and restores its method wrappers on disposal. Check provider signatures before upgrading DSH.
- Use `exec.definition` for tool output and preserve the distinction between local and remote targets. Search must filter paths before reading content, including before result retention or spill.
- On Linux, create child mounts before sealing masked parents. On Windows, split mixed-permission trees rather than relying on a deny entry to cancel an inherited package grant. Clean up temporary AppContainer profiles and permissions on exit.

## Build and review

Run `npm ci` and `npm test`. The Linux integration test uses Bubblewrap and synthetic temporary fixtures. Build the Windows helper with `npm run build:windows` using an x64 MinGW-w64 compiler before packaging. Verify `npm pack --dry-run` includes the helper, source, patch, icon and both locale files. Do not commit the generated executable.

Test cold start, repeated enable/disable, critical service identity, permitted and denied file calls, and full-access behavior in a disposable host before installing a release. Do not modify real user data in automated tests. Keep machine-specific probes outside the repository.
