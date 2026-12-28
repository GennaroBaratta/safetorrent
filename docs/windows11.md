# Windows 11 operator guide

Experimental branch. Complete the [acceptance runs](#acceptance-runs) on an isolated
machine before relying on this flow. A verified publisher can still ship unsafe code.
Read the [threat model](windows-model.md).

## Installation

Use a dedicated Windows 11 x64 lab account, a normal interactive desktop and a local
NTFS checkout outside synchronized folders. Install Git, Windows CPython 3.11 or
later on PATH, Windows PowerShell 5.1 and WSL 2. Verify `python.exe --version`
from the chosen WSL distro. The Windows process uses `-I`. Keep its interpreter,
the checkout and the policy under trusted local control. Scripts launched from
Linux UNC paths can be blocked by Windows policy. Use the NTFS checkout in that
case. Do not weaken execution policy.

In PowerShell, from a private folder, use a checkout with LF line endings.

~~~powershell
git -c core.autocrlf=false clone --branch feat/windows-native-verification https://github.com/GennaroBaratta/safetorrent.git
Set-Location safetorrent
git config core.autocrlf false
wsl --list --verbose
wsl --install -d Ubuntu-24.04 --name SafeTorrentLab
~~~

Install only on a machine approved for a new distribution. WSL installation,
nested virtualization and optional features can require administrator access
and a planned restart. This application does not enable them or restart Windows.
Use a distro with systemd, nested virtualization, `/dev/kvm` and enough storage
for the VM, its sealed disk, quarantine, Linux receipt and Windows staging.
Ensure virtualization is enabled in firmware and WSL supports nested virtualization.
Keep the development distro unchanged.

In the lab distro, back up `/etc/wsl.conf`. Edit the existing sections in
place, keeping unrelated keys, mount options and any existing UID/GID mappings.
If an option already sets a different mask, replace only that option. Example for
a new configuration follows.

~~~ini
[boot]
systemd=true

[automount]
options = "metadata,umask=077,fmask=077"
~~~

Close work in the lab distro and restart **only that distro** from PowerShell
with `wsl --terminate SafeTorrentLab`. Reopen it from the checkout with
`wsl -d SafeTorrentLab`. In Linux, run these commands from the NTFS checkout.

~~~bash
./safetorrent setup
# Reopen the lab shell and repeat setup if it reports a group change.
./safetorrent vpn-import /path/to/your-lab-wireguard.conf
./safetorrent update
./safetorrent gate
./safetorrent windows-check
~~~

Without an imported profile, Windows setup seals the provisioned base VM.
Downloads stay blocked. The guest DNS firewall requires a live tunnel for
signature and package updates. Check the update and gate results before
starting the acceptance runs. The VPN must run inside the guest and use a
different public exit from the host. A Windows VPN application alone cannot
satisfy these checks. Use a dedicated Linux WireGuard file from a trusted
provider with a P2P location and an IPv4 endpoint. Keep it outside the checkout.
Lima's private directories can stay mode 0700. The CLI and the gates check
the system disk, seal and configuration as the VM account.

Use a lab VPN profile. See [upstream configuration](../config.example).
The upstream setup uses Linux sudo to install QEMU, Lima, nftables and Bubblewrap,
create the restricted VM account, install the firewall and configure limited
sudo access. The mount check requires permission to run as `safetorrent-vm`.
It checks each DrvFs mount and the staging paths using harmless temporary files.
A readable or traversable drive root, an inaccessible test location, nonstandard
DrvFs alias, unknown identity or inconclusive probe blocks the operation.
Do not use a read-only or inaccessible auxiliary drive for this test.

Use a dedicated, unsynchronized `DOWNLOAD_DIR`, for example `/mnt/c/SafeTorrentExports`,
in `~/.config/safetorrent/config`. Avoid junctions, cloud placeholders and network
shares. The staging parent is `%LOCALAPPDATA%\SafeTorrent-private` on the system
profile volume, or `SafeTorrent-private` at the root of the destination volume.
The user must be able to create it with a private ACL. An incompatible existing
ACL causes refusal. Keep this location and the Linux configuration outside sync
clients. The application cannot discover every third-party sync rule.

The Windows verifier uses an ordinary account. It needs Defender active with
real-time protection, permission to request custom scans and read the Operational
log, and working Windows trust services. If local policy denies those operations,
ask the machine administrator to check the policy. There is no elevation broker,
antivirus exception, persistent Windows service or antivirus configuration change.

## Verify and export

Use the usual `get`, optionally with `--no-release`. Keep the upstream VPN, guest
scanner and firewall gates. An official version digest may also be supplied to
`get --sha256`. The native policy is maintained separately on the host.

~~~bash
./safetorrent list
./safetorrent report abcdef0123
./safetorrent verify abcdef0123
./safetorrent release abcdef0123 --program
~~~

Replace the example ID with the complete item ID. `verify` prints a schema 1 JSON
record. Review the pairing of `original` and `path`, size, SHA-256, guest verdict,
host blocks, Defender scan ID, signature, issuer, certificate, timestamp signer,
origin, allowed actions and changed paths. The provisional
`windows_signature_required` finding remains visible as raw evidence. The effective
blocks are in `reasons`. The random operation ID and UTC time identify this run.
A file ID is derived from the verified final relative path and digest. A report
cannot authorize a later action. Earlier guest refusals and missing prerequisites
can stop the CLI with a nonzero exit before a report is available.

For software, independently obtain the full publisher subject from a verified
channel or the official digest for this version. Set `~/.config/safetorrent/windows-trust.json`
in WSL with permissions 0600. The keys are the complete download ID and the
exact final relative paths from the inventory. This example pins one release of
Python and is not a general endorsement of that version.

~~~json
{
  "abcdef0123": {
    "python-3.13.7-amd64.exe": {
      "publisher": "CN=Python Software Foundation, O=Python Software Foundation, L=Beaverton, S=Oregon, C=US",
      "sha256": "b12e2e82461ac8e51fc43289050bc8eb937a32d84ce4d242e2c88258c37cf2bb"
    }
  }
}
~~~

Do not copy the expected identity from an untrusted file or torrent. Either field
can be omitted when the other is independently established. Both must match when
present. Use lowercase SHA-256. A digest cannot override a publisher mismatch.
Check each EXE, MSI and DLL individually. The verifier checks external package
members. A signed installer does not attest to software it might later download
or unpack. A DLL needs an installer in the same set. Unsupported containers and
disguised executables hold the set. This fork conservatively holds ordinary
archives too, including encrypted, split and unsupported archives. Common ZIP
document formats still undergo content checks.

Use `release <id>` for documents. An automatic request can export eligible
documents only. Programs require `--program` and fresh confirmation of the
listed digests at a Windows prompt. Overly large confirmation sets are held.
The usual 24-hour host hold applies. `--no-wait` skips only that delay. Restoring
the sealed disk, refreshing definitions and rescanning still happen. Windows
repeats these checks on `--again`. The destination must be free. Move an earlier
export yourself before requesting another copy. Existing files are never replaced.
Unlike macOS, Windows rejects `release --force` and requires CLEAN for release.
Keep macOS Gatekeeper and quarantine workflows as documented upstream.

Open `./safetorrent gui` and select **Verify in Windows**. Review the evidence.
Only eligible actions appear. A new Windows dialog confirms a software export
or trial. A retry or stale browser report conveys no consent. Use **Show in
Explorer** only after successful release. Neither scanning nor exporting opens
the installer.

## What the evidence means

* Defender definitions must be at most 72 hours old, never future dated, and
  accepted by Defender. A unique event 1000 must identify the exact file and
  a custom scan. Event 1001 must finish that scan. The adapter waits briefly
  for delayed events and rechecks the window before a manual action. Scan
  failures, conflicting records or missing evidence hold the operation.
  Detection and remediation events in that interval conservatively block even
  when their attribution is uncertain. They are reported as window evidence.
  Check protection and retry when other scans finish. No scan is cancelled.
  Windows controls cloud protection, automatic sample submission and exclusions.
  A completed custom scan does not prove inspection of every embedded byte.
* The verifier uses WinVerifyTrust Generic Verify V2 with no UI and chain
  revocation checking. Only zero succeeds. It closes the provider state, compares
  the provider signer to the reported signer, checks the code-signing EKU and
  records timestamp certificate presence. Windows assesses timestamps. The
  report does not independently establish a signing date. Catalog precedence
  is reported as unsupported. No certificate is installed. Offline or unknown
  revocation never passes. Trust services may need the network for chain and
  revocation information.
* External reputation and AI settings retain the upstream behavior. No new sample
  upload service is added. VPN connectivity, definition updates and any enabled
  reputation services may still need external access for lab torrents.
* The Linux receiver runs in Bubblewrap without Windows interop. The Windows
  process copies unnamed bytes to a private per-operation staging directory,
  verifies the tree and checks hashes and `Zone.Identifier` with `ZoneId=3`.
  It sets `NotContentIndexed`. A same-volume rename under an exclusive lock
  refuses collisions. File handles deny writes. Windows requires child handles
  to close immediately before a folder rename. The folder handle and workspace
  lock remain held and the complete tree is checked again after the move.
  Only then does the app request `mark-released`.

## Separate Sandbox trial

Use an interactive Windows 11 Pro, Enterprise or Education desktop on 24H2+
with the feature, hypervisor and `wsb` CLI available. No local execution fallback
or less restrictive configuration is provided.

~~~bash
./safetorrent verify abcdef0123
./safetorrent sandbox abcdef0123 --file-id <verified-file-id>
~~~

Replace both placeholders. Only a verified standalone EXE is eligible. No
uncertain origin gets a trial. The hold controls export only. A trial requires
its own consent. Follow the prompt to put the harmless sentinel in the clipboard.
The app requests a new ID, a protected client, one read-only mapping and disabled
networking, clipboard, printer, microphone, camera and virtual GPU. It uses
`ExistingLogin`. Guest checks cover adapters and routes, clipboard, device
redirection, a failed write, a fresh internal directory and SHA-256. The CLI
cannot attest to all effective settings. Confirm only after independently
checking them in the session. If any setting is unobservable, decline. Dialogs
expire after two minutes. The guest process has a five-minute limit.

The app records the instance, redacted configuration, confirmation, times,
probe and command result in a private `.trial` record. The probe expects 37.
The CLI supplies an exit code, without guest stdout or stderr. A return code
is neither a behavior report nor a change in verdict. Close or decline the
operation to cancel. A finally block stops only the recorded instance. A stale
instance journal is checked before a subsequent trial. If automatic recovery
fails, compare the exact journal ID with `wsb list --raw` before using
`wsb stop --id <confirmed-owned-id>`. Never stop unrelated sessions.

## Acceptance runs

Use a reviewed checkout and an otherwise empty dedicated lab VM. Do not attach
a personal runner to pull requests. In PowerShell from the checkout run:

~~~powershell
.\e2e\windows.ps1 -Mode Fast
.\e2e\windows.ps1 -Mode Fixtures
.\e2e\windows.ps1 -Mode Receipt -Distro SafeTorrentLab
.\e2e\windows.ps1 -Mode Native
.\e2e\windows.ps1 -Mode Preflight -Distro SafeTorrentLab
.\e2e\windows.ps1 -Mode E2E -Distro SafeTorrentLab
.\e2e\windows.ps1 -Mode Sandbox -Distro SafeTorrentLab
.\e2e\windows.ps1 -Mode StartHold -Distro SafeTorrentLab
# At least 24 actual hours later use the ID printed by StartHold.
.\e2e\windows.ps1 -Mode ResumeHold -Distro SafeTorrentLab -RunId <32-hex-run-id>
~~~

The files under `.qa/` are ignored by Git. Fixtures uses the pinned
[release manifest](../e2e/windows-fixtures.json). Receipt uses synthetic tar
streams in real Bubblewrap. Native uses a simulated CLEAN guest and real Windows
checks. It publishes only a temporary text document. W10 under Native checks the
fixture only. E2E uses the guest fixture builder, a loopback web seed, isolated
HOME, a unique destination and real second scans with `--no-wait`.
StartHold is a checkpoint, never a completed hold test. Do not change the clock.
The Sandbox mode requires two attended trials and an independent Windows process
start watcher. A failed watcher prevents acceptance. Check for distinct sessions,
a clean second guest, an unchanged quarantine and no matching host launch.
EICAR is deliberately outside these automatic runs. Only an authorized lab
operator should perform that optional test with the official benign test file,
without executing it, changing protection or forwarding a guest detection to Windows.
Record any real-time remediation separately from on-demand results.

Run `python3 -m unittest discover -s tests -v` in the supported macOS environment.
On Linux, use `python3 -m unittest discover -s tests -p 'test_windows*.py' -v`
and `python3 -m unittest discover -s tests -p test_gui_release.py -v`.
The full upstream suite assumes macOS utilities and platform-specific test doubles.

## Recovery and removal

After an interruption keep the same destination and rerun the operation.
A matching pending journal, file identity, digests and intact marks allow
reconciliation after a rename. Other collisions fail. Inspect the destination
if a post-move check or rollback failed. Never delete an unrelated file.
Before retrying, verify no other operation is active. The next native operation
cleans abandoned private stages under its lock. Check the Linux configuration
directory for any interrupted `windows-XXXXXXXX` receipt before removing it.

To remove the fork, close the GUI, finish or cancel its operations and stop only
its VM with `safetorrent stop`. Preserve quarantine and exports you need.
Remove only this checkout's command symlink, the policy and the reviewed
fork-owned private history, staging and lab files. Restore only the mount
options you changed from your backup. If the distro is shared, leave preexisting
accounts, firewall, VPN, distro and packages in place. The fork adds no Windows
service or trust roots. Do not uninstall Defender or disable protection.

## Platform references

[Defender status](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus),
[custom scans](https://learn.microsoft.com/en-us/powershell/module/defender/start-mpscan)
and [events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
describe the scan interface. See [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust),
[trust flags](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data)
and [catalog precedence](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature).
Consult [WSL configuration](https://learn.microsoft.com/en-us/windows/wsl/wsl-config),
[Zone.Identifier](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8),
[Sandbox installation](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-install),
[configuration](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file)
and [CLI](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-cli)
for the host prerequisites and limitations.
