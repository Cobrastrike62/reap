# Changelog

## Unreleased

- Put installation in the README, keep the full command reference in the usage guide, and give agent users a separate quickstart. Archive the original native agent handoff and early lab notes.
- Fix CI on three runners: use Ubuntu 24.04 for Python 3.9, launch the ARM64 test agent with the host's architecture, and compare file identity in the Windows wheel check so short and long paths both work.
- Upload a `reap-ready` ZIP after the Linux amd64 native job passes on pushes to `main`. The manual **Prepare release downloads** workflow still provides the wheel, source distribution and ready ZIP together.

## v1.13.0: Guided one-file agent

- Add the interactive `agent` setup and `agent create YOUR-IP` shortcut for Linux amd64, Linux ARM64 and Windows amd64 targets.
- Put the connection settings in one executable that runs without flags. Keep the listener identity on the operator and reuse it with `agent listen`, `agent list` and `agent show`.
- Include prebuilt templates in prepared installations, so creating the target file needs no compiler or separate target credential files.
- Add the agent quickstart, copyable instructions and clearer errors. Keep the Python agent and manual connection commands.
- Test native Linux and Windows execution, a Python-free target and package installation outside the source checkout. Preserve protocol authentication and command cleanup.

## v1.12.0: Native foreground agent

- Add a Go 1.26.9 agent for Linux amd64, Linux ARM64 and Windows amd64. Disable cgo, use baseline amd64 instructions and verify that Linux builds need no dynamic loader.
- Keep protocol version 1 and TLS/token authentication in both connection directions. Verify the certificate pin before sending the token, bound authentication attempts and enforce an absolute listener deadline.
- Return separate bounded output streams, real exit codes and diagnostics for timeouts or output caps. Replace invalid UTF-8. Clean up Linux process groups and assign suspended Windows commands to Job Objects.
- Add native kit selection with executable and architecture checks, private permissions and checksum manifests without secrets. Python kit creation stays the default for the manual command; installation builds and downloads no native binaries.
- Add Linux `probe_tcp_v1` through survey sessions for Python-free service identification. Keep Python fallback for older peers; malformed native exchanges close the channel. Windows probing remains unsupported.
- Add native protocol and cleanup tests, an isolated Alpine target with a compiled HTTP fixture, installed package checks and native CI jobs.

## v1.11: Evidence, saved surveys and the Python agent

- Keep distinct socket binds, families, protocols, processes and PIDs. Decode IPv6 procfs addresses in the target's byte order, record source coverage and leave UDP out of TCP correlation and forwarding.
- Join cron and service references with file and parent permissions, ownership, run-as accounts, confidence and suggested checks. Fix custom passwd-file classification and use the target's home directory when looking for SSH keys.
- Record missing tools, permission errors, incomplete responses, timeouts and limits reached. Stop interpreting an empty survey as a stock machine.
- Add `enum --save`, `--diff`, `--brief` and `show`. Keep snapshots separate from ranked findings, include snapshots in JSON and preserve full finding details in Markdown.
- Add opt-in `ports --probe` and `enum --probe` for bounded target-side HTTP, banner and TLS metadata on discovered TCP endpoints, including web services on alternate ports.
- Add a standalone Python 3.9+ foreground agent with bind and connect-back modes, required tokens, certificate pinning, serialized requests, timeouts and output caps. Agent sessions use the same enum, run and shell commands as other sessions.
- Separate passwords from hashes, tokens, keys and capabilities. Add per-mode `export hashes` files, a manifest and reasons for skipped records. Fix MongoDB SCRAM to use `serverKey` and Hashcat's username encoding and separators.
- Add Linux and Windows Python CI plus an Alpine/BusyBox job. Cover sockets, HTTP/TLS, agents, snapshots, permissions and export behavior.
- Document agent transfer, source archives, offline Git bundles and Kali/WSL updates. Explain how editable installs refresh dependencies and that the core package includes the agent's TLS dependency.

## v1.10: Database credential catalogs

- After a confirmed MySQL, PostgreSQL, MSSQL or MongoDB login, collect account hashes from the authentication catalog. Add the discovered usernames to later correlation.
- Record hash types and Hashcat modes. Handle MariaDB's two password columns and skip rows with no password hash. At this version, hashes were exported through `export creds`; v1.11 introduced `export hashes`.
- Read only the authentication catalog, with a cap of 500 rows. Skip collection if the driver or permissions are missing. Disable it with `REAP_NO_DBDUMP=1` or `no_dump=True`. Verified against MariaDB.

## v1.9: More privilege checks in enum

- Flag root-owned files writable by the current user, including access through group membership or a writable parent directory. Highlight writable `/etc/passwd`, `/etc/shadow` and `/etc/sudoers`. Persist findings during `run`.
- Flag sensitive group memberships, writable Docker sockets and container context.
- Add sudo NOPASSWD rules, nonstandard SUID files, capabilities and writable cron files to `enum`.
- Flag readable SSH private keys, with a stronger warning for keys owned by someone else. Add shared group and critical-file checks.

## v1.8: Enumeration triage

- Add per-section “worth a look” findings and a final summary ranked by urgency, while retaining the raw listings.
- Flag processes, cron jobs and services that use paths outside the base system, operator tools and command-line secrets. Flag writable service or cron targets, vulnerable sudo versions, extra UID-0 accounts, writable `PATH` directories, and database or web listeners. Include the kernel version for follow-up checks.
- On Windows, flag unquoted service paths, unusual logon accounts and executables in user or temporary directories.
- Add the `EnumFlag` model, deduplicate flags, leave world-writable files in raw output only, and omit `PATH` entries under the user's home directory, `/mnt` or `/media` from triage.

## v1.7: Listener discovery and the ports command

- Combine `ss`, `netstat` and Linux procfs data so missing shell tools do not hide listeners. Include UDP and loopback binds.
- Add `ports` with protocol, address, service and process details. Mark loopback-only listeners.
- Use the same discovery in system snapshots and preserve loopback addresses for auto-forwarding. Add a test for a listener on port 3000 with neither `ss` nor `netstat` installed.

## v1.6: File permissions and listeners

- Add `interesting_files` to survey writable `PATH` directories, root-owned files the current user can write, world-writable files and directories, and user-owned files in system locations. Persist writable `PATH` entries and writable root-owned files as high findings.
- Scope the sweep by default, prune virtual filesystem paths and cap results. Add `REAP_ENUM_FULLFS=1`, exclude home-directory `PATH` entries, and skip the sweep when already root.
- Split listening sockets and established connections into separate `enum` sections.

## v1.5: Enumeration and target commands

- Add `enum [filter]` for process, cron, service, network and OS details. Add `processes`, `cron_jobs`, `init_services`, `system_snapshot` and `windows_enum` collectors.
- Keep the raw survey on screen and persist actionable findings through `run`, including command-line credentials, writable execution targets and unquoted Windows service paths. Filter password-file references and pseudo-filesystem paths out of those checks.
- Add `!<cmd>` and `interact` for target commands. Keep a working directory across commands on each session. The prompt is line-based without a PTY. Suggest these commands when a console verb is unknown.

## v1.4: Forwarding over raw shells

- Use a Chisel reverse tunnel to reach internal TCP services through raw shells and web shells. Register the local endpoint so correlation can use it. SSH keeps its in-process forwarder.
- Detect the callback address with a `REAP_LHOST` override, locate Chisel via `REAP_CHISEL` or `PATH`, and use `wget` or `curl` on the target.
- Suppress background Paramiko protocol-banner tracebacks during credential checks.

## v1.3: Raw reverse and bind shells

- Add `RawShellSession` and `register listen` / `register bind`. Recover output and real exit codes with a per-command marker. Use `--shell cmd` for Windows.
- Support commands that return without interactive prompts. At this point forwarding required SSH; v1.4 extended it to raw shells.

## v1.2: SSH forwarding

- Add `forward`, `unforward` and `forwards`. Tunnel a service through the active SSH session to operator loopback and register the endpoint for correlation. Forwarding reaches target loopback and hosts reachable from the target.
- Have `run` automatically forward eligible loopback services, with `REAP_NO_AUTOFORWARD=1` to opt out. Tear down forwards on exit.

## v1.1: Correlation, collectors and packaging

- Test connection-string credentials against the referenced host and retain distinct endpoints. Keep localhost credentials on the foothold. Prioritize discovered usernames before capping the candidate list.
- Retry slow fingerprints, guard against truncated results and refresh the stored OS on a new fingerprint. Reject missing or malformed web-shell exit markers with code 127 and support Windows `shell=cmd`.
- Add MSSQL, FTP and SMB credential tests, test NTLM hashes with SMB and WinRM, reuse discovered passwords as SSH key passphrases, and close DB clients on failure.
- Add Linux collectors for sudo and permissions, cloud credentials, neighboring hosts, database dumps, Kerberos files and attachable terminal sessions.
- Add Laravel and Symfony key findings, RS256 JWT signing keys, Windows user and group discovery, and Windows registry and credential collection. Windows sources include Winlogon, saved client settings, PowerShell history, unattended installs and Group Policy Preferences.
- Add credential, target and JSON exports; regex search, finding notes, a host list, Nmap import, redacted reports and web-shell driver support.
- Deduplicate correlation attempts, skip confirmed pairs, probe reachability once and add spray controls. Create the loot DB with mode `0600`; the DB still holds plaintext.
- Share one filesystem scan among secret collectors and parse each SSH key once per credential.
- Add MSSQL to `.[db]` and introduce `.[win]` and `.[full]` extras. Add installer flags `--pipx`, `--full`, `--win` and `--trusted-host`. Keep the local virtual environment as the default.
