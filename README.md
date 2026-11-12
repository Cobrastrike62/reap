# Reap

<div align="center">

<img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+" />
<img src="https://img.shields.io/badge/Agent-Go-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go agent" />
<img src="https://img.shields.io/badge/Side-Offense-E5534B?style=for-the-badge" alt="Offense" />
<img src="https://img.shields.io/badge/Status-Active-555?style=for-the-badge" alt="Status: active" />
<img src="https://img.shields.io/github/last-commit/Cobrastrike62/reap?style=for-the-badge&color=00FF41" alt="Last commit" />
<img src="https://img.shields.io/github/license/Cobrastrike62/reap?style=for-the-badge&color=555" alt="License" />

</div>

Reap helps you inspect a lab or engagement host you can already access. It shows processes, listening services, and other findings, and can save results for later. Use it on systems you’re authorized to assess.

## Install Reap

Run Reap from Kali or another Linux machine with Python 3.9 or newer. Kali under WSL works too. The installer downloads Python dependencies.

On Kali, install Python's virtual environment support first:

```bash
sudo apt update
sudo apt install -y python3-venv
```

**Choose how to get Reap:**

- **You want to copy one agent file to a target:** Sign in to GitHub and open a successful [Tests run for a push to `main`](https://github.com/Cobrastrike62/reap/actions/workflows/tests.yml?query=branch%3Amain). Under **Artifacts**, download **reap-ready**. Unzip the download, then unzip the `reap-…-ready.zip` inside it. Move the folder containing `install.sh` to your Kali home directory and name it `reap`. You don’t need Go. If the download is unavailable, see [where to get a ready package](USAGE.md#troubleshooting).
- **You already connect over SSH, WinRM, or another supported method:** Clone the source as shown below. A Git checkout has Reap’s commands but doesn’t include the prebuilt one-file agents.

For a fresh source checkout:

```bash
sudo apt install -y git
git clone https://github.com/Cobrastrike62/reap.git "$HOME/reap"
```

**Install and open Reap.** Run these in your Kali terminal after either download:

```bash
cd "$HOME/reap"
bash install.sh
.venv/bin/reap --db lab.reap.db
```

The last command opens the `reap>` prompt and creates a database for this lab. Keep the `reap` folder in place. To reopen the same lab later, run:

```bash
cd "$HOME/reap"
.venv/bin/reap --db lab.reap.db
```

Already installed? See [how to update or move Reap](USAGE.md#update-or-move-reap). To install a `reap` command you can run from anywhere, use the [pipx option](USAGE.md#installation-options).

## Connect to a host

Run connection commands at the **`reap>` prompt**. Choose the method that matches the access you have:

- **SSH:** For a lab host at `192.0.2.10` with user `lab`, use `register ssh 192.0.2.10 lab --key ~/.ssh/id_ed25519`. Replace the address, user, and key path. For password access, put the password after the username instead, in quotes if needed.
- **One-file agent:** Type `agent`. Reap asks for the address the target can reach and the target type. Follow the [agent quickstart](AGENT_QUICKSTART.md) to copy the file and connect.
- **WinRM, webshell, or an existing shell connection:** Use the [connection reference](USAGE.md#connect-with-an-existing-access-method).

Run `sessions` to see what’s connected and which session is active.

## Get your first results

At `reap>`, run:

```text
enum --save
```

`enum --save` inspects the active host and saves a snapshot. On Linux, `ports` also shows listening ports. If you choose to collect findings and test recovered credentials against known services in this lab, run:

```text
run
findings
report lab-report.md redact
```

The database and report are saved on your machine. `redact` masks the report’s credential values. Check free-text findings and notes for secrets before sharing. Type `exit` when finished.

## Where to look next

- [Results, exports, and command reference](USAGE.md#inspect-and-save-results)
- [Installation or connection problems](USAGE.md#troubleshooting)
- [Build and package the agent](native-agent/README.md) (maintainers)
- [What changed](CHANGELOG.md)

Reap is released under the [MIT license](LICENSE).
