# Reap usage

Start here after [installing Reap](README.md#install-reap). Use Reap on systems you are authorized to assess and where you already have access. All commands on this page go at the `reap>` prompt unless marked as terminal commands.

[Connect](#connect-with-an-existing-access-method) · [Inspect and save results](#inspect-and-save-results) · [Advanced use](#advanced-use) · [Troubleshooting](#troubleshooting) · [Update or move Reap](#update-or-move-reap)

## Connect with an existing access method

Open Reap on Kali using the [startup command](README.md#install-reap). The `--db` option names the database for this lab. If omitted, Reap uses `reap.db` in the directory where you start it. Open the same file to see previous results; reconnect to hosts after restarting Reap.

**In Reap**, choose the command that matches the access you already have:

| Access you have | Command in Reap |
|---|---|
| SSH password | `register ssh HOST USER PASSWORD` |
| SSH key | `register ssh HOST USER --key /path/to/key` |
| Windows Remote Management | `register winrm HOST USER PASSWORD` |
| URL that already runs commands | `register webshell URL` |
| Reverse shell setup | `register listen PORT`, then start the connection from the target |
| Target already listening for a bind shell | `register bind HOST PORT` |
| Shell in another tool | Follow the [one-file agent walkthrough](AGENT_QUICKSTART.md) |

Replace the capitalized values with your lab details. Put quotes around passwords or paths that contain spaces. SSH defaults to port 22; WinRM defaults to 5985. Use `--port N` to change the port, `--key-pass PASSPHRASE` for a protected SSH key, and `--ssl` for WinRM over HTTPS.

For an existing web shell, the defaults are a `POST` request, parameter `cmd`, and a Linux shell. Example: `register webshell 'http://lab.example/cmd' --method GET --param x`. Add `--shell cmd` for a Windows command shell. The web shell adapter does not verify HTTPS certificates. Raw bind and reverse shells also accept `--shell cmd`.

`register handoff HOST USER --key /path/to/key` connects over SSH after you've upgraded a shell in pwncat. To use the existing shell directly, use the agent instead.

| Session command | What it does |
|---|---|
| `sessions` / `use ID` | List open sessions or switch the active one. |
| `hosts` | List hosts recorded in the database, including earlier sessions. |
| `fingerprint [ID]` | Check the target's OS and available tools again. |
| `!whoami` / `shell whoami` | Run one command on the active target. |
| `interact` | Run a series of target commands. `cd` persists; type `exit` to return to Reap. |
| `help COMMAND` / `exit` | Show help or close Reap and its connections. |

`interact` sends one command at a time. Programs that need a full terminal, such as `vi` or an interactive password prompt, need your original shell.

## Inspect and save results

Once connected, use `enum --brief` to see leads and check coverage. Use `run` when you want to collect findings and test discovered credentials against services in this database. Registering another host or importing a scan can add services to that set, so keep separate databases for separate scopes.

| Command | What it does |
|---|---|
| `enum [FILTER] [--brief]` | Look around the active target. For example, `enum cron` limits the survey to checks whose names contain `cron`. `--brief` hides raw listings. |
| `show E1` | Expand a lead from the latest survey. The `E` numbers reset on the next survey. |
| `enum --save` | Save the survey as a snapshot. A plain `enum` only displays it. |
| `enum --diff --save` | Compare with the last saved snapshot for this host and scope, then save the current survey. Omit `--save` to compare without saving. |
| `show snapshot ID` | Open a saved survey, including coverage and raw listings. |
| `ports [ID]` | List local TCP and UDP sockets visible on Linux. Use `enum` for Windows inventory. |
| `ports --probe` / `enum --probe` | Identify services on discovered Linux TCP ports. The Linux agent needs no target Python; other Linux connections need Python on the target for this option. |
| `modules` / `run [ID]` | See which checks match the active target, or run the checks and save their findings. |
| `correlate` | Recheck stored credentials against known services without collecting again. |
| `findings` / `creds` | See ranked findings or credentials and where Reap verified them. |
| `show ID` / `search REGEX` / `note ID TEXT` | Expand, find, or annotate stored findings. |

Coverage shows checks that were skipped, incomplete, or unavailable. A missing result can mean the session could not see it. `enum linked` focuses on evidence that joins a command source, such as a scheduled job, to the file it runs and the session's access to that file. Observed evidence can guide a manual check; it does not by itself prove exploitability.

For `--diff`, use the same filter and `--probe` setting as the saved baseline. `--brief` only changes what prints. Service identification probes a limited set of already discovered listeners and does not follow redirects. It can show evidence such as an HTTP title, a banner, or certificate details. It does not verify the service's identity. Windows service probing is unavailable.

Reap prints the snapshot ID after `enum --save`. If you didn’t keep the ID, run `export json lab.json` and look under `enum_snapshots` in that file. Then use `show snapshot ID`.

### Reports and exports

| Command | Output |
|---|---|
| `report lab-report.md redact` | Markdown findings and timeline. `redact` masks the credential secret column; review free-text evidence and notes before sharing. |
| `export json lab.json` | Structured hosts, services, credentials, findings, timeline, and saved snapshots. |
| `export creds lab` | `lab-users.txt`, `lab-pass.txt`, and `lab-userpass.txt`. Password lists exclude hashes, tokens, keys, and passwords with line breaks. |
| `export hashes lab-hashes` | Files by Hashcat mode, plus a manifest listing the records and any skipped formats. Reap does not run Hashcat. |
| `export targets lab-targets.txt` | Known service addresses, ports, and protocols. |

The database and exports can contain secrets. Keep them private. Use a report filename without spaces; the other export commands accept quoted paths.

## Advanced use

### Saved agent setups

For the basic workflow, use the [agent walkthrough](AGENT_QUICKSTART.md). In Reap, `agent create 10.10.14.2` skips the questions and creates a file for a typical Linux PC or server. Replace the address with one the target can reach.

| Option or command | When to use it |
|---|---|
| `--target windows` / `--target linux-arm64` | Add to `agent create` for Windows PCs or Linux ARM systems. |
| `--output PATH` / `--port N` | Choose a new filename or a different port. The default port is 7443. |
| `agent list` / `agent show [NAME]` | Find saved names or print the copy and run instructions again. |
| `agent listen [NAME]` | Wait for a saved agent. Without a name, Reap uses the latest setup. |
| `agent help` | Show agent commands. |

Reap won't overwrite an existing executable. To use it again, start the matching listener and rerun the target file. To change the address or port, create a new file and copy it to the target. The saved settings stay on Kali under `~/.local/share/reap/agents/` by default. See [manual agent connections](native-agent/README.md#manual-connections) if you need a target-side listener or the older Python kit.

### Reach a service through the target

`forward HOST REMOTE_PORT [LOCAL_PORT]` makes an internal TCP service available on Kali. For example, `forward 127.0.0.1 3306 23306` makes the target's loopback database available at `127.0.0.1:23306` on Kali. Omit the last port to have Reap pick one. Use `forwards` to list open forwards and `unforward 23306` to close this one.

Reap forwards through SSH directly. For other connections it may use Chisel, which needs `chisel` on Kali and `curl` or `wget` on a compatible target. If Reap picks the wrong callback address, set `REAP_LHOST` before starting Reap. Set `REAP_CHISEL` if the binary is outside your `PATH`. A successful forward also registers the local endpoint for correlation.

### Control what Reap checks

- `import /path/to/scan.xml` adds services from an existing Nmap XML file. Import only authorized targets; `correlate` can test credentials against imported services.
- With the optional database backends installed, a verified database login can let Reap collect account hashes from the authentication catalog. This does not read application tables. The session needs permission to read that catalog.
- Set the following variables in **your Kali terminal** before starting Reap when you want to change its defaults:

| Setting | Effect |
|---|---|
| `export REAP_NO_AUTOFORWARD=1` | Stop `run` from opening automatic forwards. |
| `export REAP_NO_DBDUMP=1` | Skip reading database account hashes after a verified login. |
| `export REAP_ENUM_FULLFS=1` | Widen the file permission sweep on Linux. This can take longer. |
| `export REAP_HEAVY=1` | Allow optional external checks such as LinPEAS where the required tools are present. |

From the source directory, `python reap_run.py 'webshell:http://lab.example/cmd' lab.reap.db` runs collection, correlation, and reporting without the console. Use the installed Reap Python environment. The script also supports SSH and writes `reap-report.md` in the current directory.

### Installation options

To run `reap` from any directory, install pipx in your Kali terminal with `sudo apt install -y pipx`, then run `pipx ensurepath`. Open a new terminal, go to the Reap folder, and run `bash install.sh --pipx`. This installs the command for your user. Keep the source folder in place; both installation methods run from it.

Add `--db` to `install.sh` for optional database login backends, `--win` for SMB and Windows domain extras, or `--full` for both. These options are separate from the `--db PATH` you pass to Reap when opening a lab. `--with-pwncat` installs pwncat in its own environment. `bash install.sh --help` lists all options, including `--trusted-host` for a trusted proxy that intercepts TLS.

## Troubleshooting

| What you see | What to check |
|---|---|
| `reap: command not found`, or the old version starts | Check the [install steps](README.md#install-reap). `type -a reap` in your terminal shows aliases and paths. An old alias or virtual environment can take priority. |
| The `reap-ready` download is missing | Open a more recent completed Tests run on `main` that produced it, or ask the maintainer for the prepared ZIP. You do not need Go. |
| Agent files are missing, damaged, or for a different version | Install the matching prepared build from the [install steps](README.md#install-reap). A plain source checkout may not include the target files. |
| Agent file already exists | Use `agent show` to recover the existing setup's instructions. Add `--output NEW_PATH` to `agent create` if you want a separate file. |
| Agent does not connect | Use `agent show [NAME]` for the matching listener command. Start it, then run the target file within 60 seconds. Check that the address and TCP port are reachable from the target. Under WSL, make sure traffic reaches Kali. |
| Linux says `Permission denied` | Run `chmod +x` on the file. If that fails to help, move it to a location where the target allows programs to run. |
| Linux says `Exec format error` | Run `uname -m` on the target. Choose Linux PC for `x86_64` or Linux ARM for `aarch64` and make a new file. |
| Old findings are missing | Start Reap with the original `--db` path. A relative path is resolved from your current directory. |
| A port or file is missing from a survey | Read coverage. Tools, permissions, and the session's network namespace limit what Reap can see. |

## Update or move Reap

Close Reap before copying a database. Back up the database, reports, and any saved agent setups you need to keep. These can contain credentials, so use a private backup directory. For example, to back up the lab database from the install walkthrough, run this in **your Kali terminal**:

```bash
backup="$HOME/reap-backups/$(date +%Y%m%d-%H%M%S)"
install -d -m 700 "$backup"
cp -a "$HOME/reap/lab.reap.db" "$backup/"
```

Copy `~/.local/share/reap/agents/` separately if you want to reuse old target files; it is separate from the database. Back up your checkout as well if it contains edits, reports, or engagement files. Use your actual paths if you changed the defaults.

- **Prepared installation:** Extract the newer package into a separate folder. For example, put the folder containing `install.sh` at `~/reap-new` and use the commands below to open the database from your old installation.
- **Git checkout:** After backing up, run `git status --short` in the checkout. With no conflicting local edits, run `git pull --ff-only`, then rerun the installer with the same options. A source update alone may leave old agent executables in place; use the matching prepared package to update the agent.
- **Another Kali machine:** Install Reap in `~/reap` on the new machine, copy `lab.reap.db` into that folder, and start `.venv/bin/reap --db lab.reap.db` from there. Copy any saved agent setups to `~/.local/share/reap/agents/` separately. If the target must connect to a different IP, generate a new agent file.
- **Git history:** To carry local commits too, run `git bundle create reap.bundle main` and `git bundle verify reap.bundle` in the source checkout. Transfer the bundle and run `git clone -b main /path/to/reap.bundle ~/reap` into a new directory. Replace `main` in both commands to transfer a different branch. A bundle contains committed history, so check what it contains before sharing it. It does not include ignored executables or uncommitted work.

For the side-by-side update example, run this in your Kali terminal:

```bash
cd "$HOME/reap-new"
bash install.sh
.venv/bin/reap --db "$HOME/reap/lab.reap.db"
```

Use the absolute path to your existing database when starting from a different folder. Reap updates the database format when it opens an older store.
