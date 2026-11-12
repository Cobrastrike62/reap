# Connect a target with one file

[Install Reap with the prepared download](README.md#install-reap) on Kali first. You need a working shell and a way to copy one file to the target. You do not need to install anything on the target.

## 1. Make the file on Kali

Open Reap in your **Kali terminal** using the install steps above. At the **`reap>` prompt**, type:

```text
agent
```

Enter **your Kali address** that the target can reach, such as your lab VPN IP. Choose Linux PC or server (x86-64), Windows PC or server (x64), or Linux ARM (ARM64). Reap prints the path to the file and the commands to run.

## 2. Copy the file to the target

Using the access you already have, copy only the file Reap printed. By default it is `reap-agent` on Linux or `reap-agent.exe` on Windows. Keep the filename and treat the file as private: it contains its connection settings.

## 3. Start the listener in Reap on Kali

At the **`reap>` prompt**, type:

```text
agent listen
```

This waits for your latest agent. If you made several, use the named `agent listen` command that Reap printed. You have 60 seconds to run the file on the target. If time runs out, start the listener again.

## 4. Run the file on the target

In the **Linux target shell**, go to the folder where you copied the file and run:

```bash
chmod +x ./reap-agent
./reap-agent
```

In **Windows PowerShell on the target**, go to that folder and run:

```powershell
.\reap-agent.exe
```

If your Windows shell is Command Prompt, run `reap-agent.exe` from that same folder.

Leave the file running. When Reap reports `Connected`, type `!whoami` at the **`reap>` prompt** to check which account the target session uses. Then try `enum --brief` to look around.

When you're finished, type `exit` in Reap or press Ctrl+C on the target to close the connection. Remove the copied file from the target. It does not install a service.

See [usage](USAGE.md#inspect-and-save-results) for what to run next, [saved setups](USAGE.md#saved-agent-setups) to reconnect, or [troubleshooting](USAGE.md#troubleshooting) if the agent won't connect.
