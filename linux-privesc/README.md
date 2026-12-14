# linux-privesc

Single-file Bash enumerator for **post-foothold Linux privilege escalation**. Runs on the
compromised box, as the foothold user. The mirror image of [initial-enum](../initial-enum/)
(pre-foothold, from the attacker box) — this one runs locally, after you already have a
shell. **Detection only** — it enumerates escalation paths, it never runs an exploit.

## Usage

```
./Linux_PrivEsc.sh [-p <password>] [-h]
```

`-p <password>` (or the `PE_PASS` environment variable) feeds password-gated checks —
`sudo -l` and database credential-reuse tests. Prefer `PE_PASS` over `-p` on a shared box:
`-p` is visible to other local users via `ps aux` and lands in shell history.

### Getting it onto the target

Don't copy-paste into a remote shell — that mangles line endings and breaks Bash. Transfer
the files intact:

```
zip bundle.zip Linux_PrivEsc.sh les.sh pspy64
scp bundle.zip user@target:/tmp/
cd /tmp && unzip bundle.zip && chmod +x *.sh pspy64 && ./Linux_PrivEsc.sh
```

## What it checks

62 checks, run top-to-bottom, no phases or caching — fast enough to re-run freely. Grouped
into: core techniques (SUID/SGID, capabilities, sudo, cron, kernel CVEs via `les.sh`,
credential hunting, container escape, PwnKit, Dirty Sock, …), group membership (docker,
lxd, …), niche checks (tmux socket, NFS, SSH CA, PRNG, …), third-party services (Consul,
Redis, Vault, Kubernetes), quick wins, CVE checks (Dirty Pipe, Baron Samedit, …), and a set
of gap checks (git/package-manager hooks, systemd user services, writable Makefiles,
readable shadow/password backups, Kerberos keytabs/ticket caches, …).

**Worth understanding first: check #44, local/internal port enumeration.** CTF style boxes love a
box running something bound only to `127.0.0.1` (an admin panel, a DB, Redis) that's
invisible to your external nmap and only reachable once you have a shell — the intended
path is to port-forward/proxy to it. This check parses both TCP and UDP listeners and
splits them into localhost-only (the proxy targets, flagged for visibility) vs.
all-interface (already visible externally).

## Companions (optional, vendored here)

- [les.sh](les.sh) — [linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)
  by mzet-, GPL. Offline kernel-CVE matching for check #6.
- [pspy64](pspy64) — [pspy](https://github.com/DominicBreuker/pspy) by DominicBreuker, MIT.
  Process monitor for root cron/process detection, check #4.

Both are third-party tools, not ours to edit — check their upstream repos for the current
release. Missing either one degrades only its own check to `CMD_ERROR`; everything else
still runs. Other well-known enumerators (LinEnum, lse, linpeas, linuxprivchecker) are
deliberately not vendored here — grab them fresh from their own actively-maintained repos
if you want a second opinion alongside this tool's output.

## Output

Tees everything to `./Linux_Privesc_check_output.txt` in the current directory. Run from a
writable spot (`/tmp`, `/dev/shm` — the latter is also the stealthier choice). Ctrl+C skips
the current check; a second Ctrl+C within 2 seconds aborts the run.

Each finding is one of `VULNERABLE` / `INVESTIGATE` / `NOT_VULN` / `CMD_ERROR`, rolled up
in the end-of-run summary. `INVESTIGATE` means "a lead, verify by hand" — e.g. a listening
localhost-only service is a lead, not a confirmed escalation.

## Safety

No exploit execution — ever. CVE checks are version-detection only ("exploit available",
not "exploit run"). Credential checks stay to known-default/passwordless probes, never
brute force. `les.sh` runs fully offline. `sudo -l` enumerates permissions; it never
auto-runs a sudo-allowed GTFOBins payload. Run only on a host you're authorized to test —
no root required, and the only "active" behavior is reading files, listing
processes/ports, and read-only service probes against `127.0.0.1`.
