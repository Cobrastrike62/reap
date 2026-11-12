# Native agent maintenance

To install Reap, start with [Install Reap](../README.md#install-reap). To connect an agent, use the [agent quickstart](../AGENT_QUICKSTART.md). The rest of this page is for building packages, verifying the agent, and maintaining scripts that use manual connections.

## Build and check a prepared package

The agent builds for Linux amd64, Linux ARM64 and Windows amd64. A regular Git checkout contains the sources; a prepared package also includes the executable templates and a checksum manifest under `reap/data/native/`. Go is needed only to build those templates.

For the ready ZIP, look for the `reap-ready` artifact on a [Tests](https://github.com/Cobrastrike62/reap/actions/workflows/tests.yml) run for a push to `main`. The Linux amd64 native job uploads it after the tests and the install checks for both downloads pass. For the wheel, source distribution and ready ZIP together, run [Prepare release downloads](https://github.com/Cobrastrike62/reap/actions/workflows/prepared-release.yml) and download its `reap-prepared-release` artifact. These are GitHub Actions artifacts. Neither workflow publishes a GitHub Release.

To build locally, use the Go 1.26.9 toolchain and run the following from the repository root in your Python environment:

```bash
python -m pip install -e . pytest build
(cd native-agent && go test ./... && go vet ./...)
python native-agent/build.py --package
python -m pytest -q
python -m build
python native-agent/package_release.py
python tests/verify_prepared_release.py dist
```

`build.py --package` builds the three templates, checks their executable formats and stages them. Use `--go /path/to/go` to select a specific toolchain. Use `--package-only` to stage an existing build from `native-agent/dist/` without Go; all targets, versions and SHA-256 digests must match. When building from Go sources without Git metadata, pass `--source-revision REVISION` to record their revision.

Builds use `CGO_ENABLED=0`, baseline `GOAMD64=v1`, `GOTOOLCHAIN=local` and `-trimpath`. The script checks that Linux binaries have no ELF dynamic loading or interpreter headers. The manifest records the build version, toolchain, revision, dirty state and each target's digest. Digests detect changed bytes against a trusted manifest; they do not authenticate the publisher.

The verifier installs the wheel and, when present, the extracted ready ZIP outside the checkout. It checks that each template can produce one target executable without Go on `PATH`. Use a clean output directory when checking a release: the verifier expects one Reap wheel. Prepared downloads include templates, never generated target executables or private listener profiles.

### Runtime coverage

The Tests workflow runs native tests on Linux amd64, Linux ARM64 and Windows amd64. Building a target executable is separate from executing it. The [Python-free target test](https://github.com/Cobrastrike62/reap/blob/main/tests/native_python_free.py) runs the generated Linux file in an isolated Alpine environment with no target Python, Go, compiler, glibc or OpenSSL CLI. A compiled HTTP fixture checks fingerprinting, procfs socket discovery, service identification and saved enumeration. Reap and its test runner stay on the operator side.

## Runtime contract

- **One file on the target.** Reap appends a UTF-8 JSON record, `REAPCFG1` and a four-byte unsigned big-endian JSON length. The record is limited to 65,536 bytes and contains the callback address, port, token and public certificate fingerprint. It holds no TLS private key. Treat the executable as private because it contains the token. Reap will not overwrite an existing output and uses owner-only permissions on POSIX.
- **One foreground session.** The agent runs as the existing user and exits on session close or interruption. There is no PTY, persistence or automatic reconnect. Linux uses `/bin/sh` and Windows uses `cmd.exe`. Collectors still need the shell tools they invoke.
- **Compatible authentication.** The agent keeps protocol version 1: four-byte big-endian length, then up to 8 MiB of UTF-8 JSON. TLS 1.2 or later is required. The client checks the leaf certificate's SHA-256 pin before sending the token. The listener bounds attempts within one 60-second window. Reap keeps the listener key under `~/.local/share/reap/agents/` by default; `XDG_DATA_HOME` or `REAP_AGENT_HOME` can change the location.
- **Bounded commands.** Requests are serialized and replies keep stdout, stderr and exit status separate. A command captures at most 512 KiB per stream. Timeouts and capture limits return `124` and `125` respectively. Linux cleans up process groups; children that deliberately leave the group are outside that guarantee. Windows assigns suspended commands to a Job Object before they can run.
- **Optional Linux probes.** `probe_tcp_v1` covers only supplied TCP endpoints already discovered on the target. Reap selects up to 12 by default, the agent accepts at most 24, and the probe budget is 55 seconds with a shared 64 KiB read allowance per endpoint. Redirects are recorded without following them. Observed TLS metadata does not verify application identity. Older sessions retain the Python fallback; failed native exchanges close the channel. Windows service probing is unsupported.

A generated file rejects manual connection flags. Make a new file to change its address. `--help` and `--version` remain available.

## Manual connections

Use these modes for older scripts or when the target must listen. In the operator's Reap console, create a private kit:

```text
agent prepare ./manual-kit --type native --platform linux --arch amd64
```

For Windows, use `--platform windows --arch amd64` and replace `./reap-agent` with `.\reap-agent.exe` in PowerShell. For Linux ARM64, use `--arch arm64`. On Linux, run `chmod +x ./reap-agent` after copying if the file lost its execute permission.

A source checkout without templates can use a matching local build via `--binary PATH`. To make a legacy Python kit, omit the platform, architecture and type options; run the resulting `reap_agent.py` with Python 3.9+ on the target and use the same connection flags.

For **connect-back**, copy `reap-agent`, `token.txt` and `fingerprint.txt` to a private target directory. In the operator's Reap console:

```text
register agent-listen 7443 --bundle ./manual-kit --bind 0.0.0.0
```

On the target, from the directory with the files, replace `OPERATOR_IP` with the reachable operator address:

```bash
./reap-agent --connect OPERATOR_IP --port 7443 --token-file ./token.txt --fingerprint-file ./fingerprint.txt
```

For a **target-side listener**, copy `reap-agent`, `token.txt`, `cert.pem` and `key.pem` to a private target directory and run:

```bash
./reap-agent --bind 0.0.0.0 --port 7443 --token-file ./token.txt --cert ./cert.pem --key ./key.pem
```

Then connect from the operator's Reap console, replacing `TARGET_IP`:

```text
register agent TARGET_IP 7443 --bundle ./manual-kit
```
