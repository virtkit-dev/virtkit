# Fleet prototype: operation and implementation

This reference records the experimental implementation: available commands, configuration,
limits and recovery behavior. Read [the design](fleet-design.md) for ownership rules, intended
guarantees and proposed changes. The [exit criteria](fleet-design.md#prototype-exit-criteria)
are requirements to demonstrate, not a claim that the prototype has passed them.

## Status

The prototype provides, all experimentally:

- `vk workloads`: the host's running VMs;
- `vk-hub local`: a web UI to view and act on those VMs, with printed sign-in links;
- enrollment, node sessions, inventory and heartbeats;
- on the node, desired state and a command journal kept across restarts, the runner's
  concurrency set within the hub's ceiling, and drain and quarantine of a gitlab-runner the
  node runs itself (`[node] runner = "managed"`);
- on the hub, that desired state (a ceiling, stopping acquisition) and those commands, sent
  to each node and shown beside what it reports (`vk-hub nodes ceiling`, `stop`, `resume`,
  `drain`, `undrain`, `quarantine`, `release`), and the audit log (`vk-hub audit`);
- on the hub, the `vk` releases it holds (`vk-hub release`) and updates naming one (`vk-hub
  nodes update`), each release served only to a node updating to it;
- on the node, those updates, run on trial and rolled back to the previous binary when the
  release does not pass, and releases checked against signing keys of the node's own (`vk
  release-key`);
- on the hub, rollouts of a release by wave, with a canary per hardware profile (`vk-hub
  rollout`);
- on the hub, CI tools definitions (`vk-hub tools`) and builds of one issued to nodes (`vk-hub
  nodes tools`), each definition served only to a node building it;
- on the node, those builds, made with `vk build` apart from its build cache and installed as
  `<state_dir>/tools/current`, the directory `[executor] tools_dir` names;
- on the hub, install media streamed to a registry it manages, approved for jobs and described
  (`vk-hub media`);
- resets, which clear what a node's past jobs left (`vk-hub nodes reset`);
- on the hub, settings for its nodes, fleet-wide and per node (`vk-hub settings`, the web UI's
  Settings tab), taken by each node where its own config file is silent, and a target release
  nodes are kept on (`vk-hub release target`);
- on the node, placed GitLab jobs (protocol version 3, [below](#placed-jobs-on-the-node)):
  reservations decided from the admission ledger, and jobs run stage by stage in microVMs,
  their masked output streamed to the hub;
- `vk-hub workloads`: each node's VMs;
- live nodes, node detail and operations pages, steering and resetting from a node's page,
  pausing, resuming, aborting and deleting rollouts from the operations page, a live job
  history, and an audit log, with sign-in links from `vk-hub ui login`;
- on the hub, the side of [GitLab dispatch](gitlab-dispatch.md) it owns: GitLab relays and
  the servers and projects they bring (`vk-hub relays`, `vk-hub gitlabs`), API keys (`vk-hub
  keys`), pools (`vk-hub nodes pools`), the client API, reservations and job placement over
  protocol version 3, and job output (`vk-hub jobs`); see [Placed jobs](#placed-jobs);
- on the hub, egress rules by project and ref (`vk-hub egress`), held to placed jobs and, by
  their Fallback, to the jobs of nodes' own gitlab-runners under `[jobs] egress_rules`; see
  [Egress rules](#egress-rules).

Restart and redeploy are not built.

| Capability | Current prototype | Proposed gate |
|---|---|---|
| Hub recovery | Reissues its stored desired state above a newer node generation; adopts the node's applied state when it holds none | [Preserve node restrictions and resolve the recovery conflict explicitly](fleet-design.md#proposed-recovery-after-a-hub-restore) |
| Update validation | `vk check`, an optional local validation command, then hub reconnection | [A pinned boot/exec/network/cleanup workload required for unattended rollouts](fleet-design.md#updates) |
| Canary promotion | One canary per hardware profile, promoted once its update is done, the release reported running and the node back ready or drained in its current session | [Representative workload success and an observation window](fleet-design.md#updates) |
| Release trust | Signatures required by default only when keys are configured | [Pinned keys required for remote updates; explicit development opt-out](fleet-design.md#updates) |
| Reset | Matches known executables and job paths in process arguments | [Explicit job process ownership, verified empty before scratch removal](fleet-design.md#resets) |
| Stopping acquisition | `SIGQUIT` to a managed runner | [The runner also paused through the GitLab API](fleet-design.md#runner-concurrency) |
| Runner binary | Whatever `[node] gitlab_runner` names, or `gitlab-runner` on `PATH` | [Pinned on the node, as `vk` releases are](fleet-design.md#updates) |

## Enrollment

Enroll a node with a token issued on the hub host:

```sh
vk-hub token create | ssh ci-7 vk node join https://hub.example.com --token -
```

`vk-hub token create [--ttl 1h]` issues a single-use token, valid for at most 30 days, through
the hub's admin socket rather than over the network, and prints it alone on stdout. `vk node
join <hub> --token TOKEN|-|--token-file FILE [--ca FILE]` generates the node's ed25519
identity and signs the token with it, so the hub pins only a key the caller holds. The hub
answers with the node's ID and its release keys, which `join` keeps in
`<state_dir>/node/enrollment.json` ([Release signing](#release-signing)). The hub URL
is `https`, or `http` only to a loopback hub. `--ca` verifies the hub against that bundle
alone, not the system's roots. Enrollment speaks TLS 1.3 only, ignores `HTTP(S)_PROXY` and
follows no redirect. `join` refuses while `vk check` fails on KVM, the VMM or the guest
kernel, and on a host already enrolled unless given `--replace`, which enrolls it again as a new
node: once the token is read and the checks pass, the old `<state_dir>/node/` is moved aside to
`node.replaced-<time>` beside it, not deleted, and `join` prints the old node ID to remove from
its hub. If the enrollment then fails, the error names where the old identity is, to move back.
A running node holds the state dir, and `join` says so: stop it, or pass `--service`, which
stops it first and starts it again if the join fails with its old enrollment still in place.

Run as root, `join --user NAME` sets the host up for the user the node will run as, then
enrolls as that user. Once the token is read, the checks pass and no node holds the state dir,
it creates the user when `/etc/passwd` has none (`useradd --system --create-home`, shell
`nologin`), adds it to the group `/dev/kvm` belongs to, creates the state dir and hands it and
what is in it to the user (`chown`, groups left as they are, never following a symlink,
crossing a mount point or changing a file also linked from outside the tree: those are named
and left as they are, and `join` refuses if one is not the user's), and checks that the user
can reach the state dir, run `vk` and read the config. The enrollment itself runs as the user
— its uid, groups and home — with the token passed on stdin. `--service` stops a running
`vk-node.service` before any of this, and once enrolled installs and starts it as `vk node
service install [--user NAME]` does. If the join fails, the unit is started again only while
its enrollment is still in place and it runs as `NAME`. So one command moves a runner host to
a hub, and a new one onto it:

```sh
sudo vk node join https://hub.example.com:8443 --token - --user gitlab-runner --service [--replace]
```

A node whose enrollment answer was lost enrolls again with a new token and the same key, and
gets its node ID back. The identity survives `vk` updates. `vk-hub nodes remove <id>` revokes
it and ends its session. The host can then join again only as a new node, with `vk node join
--replace` and a new token. Issuing a token, enrolling, re-enrolling and removing a node are
recorded in the audit log.

### Running the node

`vk node service install [--no-start] [--stop-timeout DURATION] [--user NAME] [--ignore-ci-user]`
runs `vk node run` under systemd as `vk-node.service`, enabled and started. Run as root, it
writes a system unit to `/etc/systemd/system/` (`WantedBy=multi-user.target`, pulling in
`network-online.target`) that runs the node as root, or as `--user NAME`: the unit always names
its `User=`, so systemd sets `HOME` for a managed runner's default config. The user must be in
`/etc/passwd`: `vk` reads no other user database, so a user only LDAP or SSSD knows installs a
user unit instead, running the command as that user. Run as any other user, it writes a user
unit to `$XDG_CONFIG_HOME/systemd/user/` when the user owns that directory (else
`.config/systemd/user/` under the home directory `/etc/passwd` gives, not `HOME`: `su` and
`sudo -u` may carry either over from the invoking user;
`WantedBy=default.target`), and enables lingering for that user so the node runs without a
login session, or prints the `sudo loginctl enable-linger <user>` an administrator must run
when the user may not; `--user` is refused there. It refuses on a host not enrolled, and on one
whose `<state_dir>/node/` belongs to another user than the node would run as — that user
enrolled the host, and running the node as another means removing it from the hub, deleting
`node/` and joining again as that user. It also refuses while another `vk node` holds the state
dir (a foreground `vk node run`, or a unit of the administrator's own) and the unit is to be
started, while `vk-node.service` is starting or stopping, when a
`vk-node.service` it did not write is in the way, and when the other systemd manager already
runs a node as the same user: a system unit naming that `User=`, or the user's own unit.

On a CI host where the node runs as `gitlab-runner` with `/etc/virtkit/config.toml`, root
enrolls it as that user and installs the unit. The packaged `gitlab-runner.service` runs as
root, so it must first run as `gitlab-runner` too (see below), owning its config, which it
reads and writes:

```sh
sudo systemctl edit gitlab-runner     # [Service] User=gitlab-runner
sudo chown -R gitlab-runner: /etc/gitlab-runner
sudo systemctl restart gitlab-runner
sudo -u gitlab-runner vk node join https://hub.example.com --token -
sudo vk node service install --user gitlab-runner
```

`sudo vk node join … --user gitlab-runner --service` does both, and sets the user up first.

Set `[node] runner = "none"` for a host running only hub-placed jobs, `"managed"` when the node
supervises its gitlab-runner, or `"external"` for any other runner host
([Drain and runner lifecycle](#drain-and-runner-lifecycle)). An unset mode is `external` if the
host has an unmasked `gitlab-runner.service` with its program present, regardless of its config,
or a `gitlab-runner` on systemd's `PATH`; otherwise it is `none`
([one kind of host](#placed-jobs-on-the-node)). Detectable runner hosts keep their mode. Set it
explicitly for a runner the node cannot see, such as one in a container: otherwise the mode is
`none`. `vk node join`, `vk node service install` and `vk node run` refuse `none` when they find
a runner with the vk executor. On a node or where the mode is set, `vk check` reports the mode
and why it applies.

The unit's own `--user gitlab-runner` stays harmless for the vk custom executor, but a
shell-executor runner on the same host then fails: it switches to that user with `su`, which
takes root.

The node must run as the user the host's CI jobs run as: it reads the admission ledger
(`<state_dir>/admit/`, entries `0600`) and job dirs (`<state_dir>/jobs/`) the runner's vk
executor writes. gitlab-runner runs a custom executor as itself, so a gitlab-runner service
running as root writes them as root, whatever its `--user`. `vk node join --user NAME` and
`vk node service install` refuse when they find another user's sign: a job's entry in `admit/`
or `jobs/` owned by another user (the directories, the ledger's `.lock` and `reservation-*`
entries excepted; a former node user's placed jobs still running count as its jobs); or, with
an external runner, a `gitlab-runner.service` not masked (its drop-ins included) whose `User=`
is another — root when it sets none — and whose config, from its `--config` or
`/etc/gitlab-runner/config.toml` for root, has a custom executor running `vk`.

The refusal names the users and the evidence, and explains both remedies: run the node as
the CI user, or run gitlab-runner as the node's user (`User=` in a drop-in from
`systemctl edit gitlab-runner`, with `/etc/gitlab-runner` owned by that user) and transfer
the old user's state to the node's user. `--ignore-ci-user` proceeds with a warning.

`join` checks before transferring state ownership, which would hide the evidence without
fixing the cause. It skips this check for a managed runner, which runs as the node's user.
`vk node run` warns once at startup. When a concurrency or drain pass fails with a
permission error, it logs the user mismatch instead, once until the message changes.
Concurrency failures also reach the hub as `concurrency_error`.

With `--user`, the account must be able to reach the state dir, read the config and execute
`vk`. If the command read no config, it refuses a user config under `~/.config/virtkit/`,
which the node would read instead. Installation warns if the user cannot write the binary's
directory: the node refuses updates there. Permissions are checked using mode bits, not
ACLs. With `[node] runner = "managed"` and no `[node] gitlab_runner`, `gitlab-runner` must be
on systemd's own `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`), which
lacks `~/.local/bin`; otherwise set `gitlab_runner` to its absolute path.

The unit runs the `vk` the command was run from, resolved through symlinks — the installed
binary an update replaces, so a release from `<state_dir>/node/releases/` is refused — with
`--config` naming the config file the command read, if any, so the service uses the state dir
`join` enrolled. It sets `KillMode=mixed` and `TimeoutStopSec` from `--stop-timeout` (`90s`,
`10m`, `1h` or seconds; `1h` by default, GitLab's default job timeout; `0` for no limit). A
shutdown or reboot waits for the same: up to `--stop-timeout` with a managed runner. To stop
sooner, `systemctl kill --kill-whom=main vk-node` sends the node the second signal, which
abandons the jobs; a plain `systemctl kill` signals the runner too. `OOMPolicy=continue` keeps
the node up when the kernel kills one job's VM for memory. The unit is not sandboxed: its
processes are the runner, its executors and their VMs, which need `/dev/kvm`, taps, the state
dir and the installed `vk`'s directory; the VM is the isolation boundary. `Restart=on-failure`
with `RestartSec=10s` starts the node again after a crash, a release on trial killed by its
`SIGALRM`, an exit 75 or any other failure; a refusal for good exits 1 like a local failure, so
the start limit — ten starts in ten minutes — is what ends a node that fails on every start,
after leaving room for a trial's attempts and its rollback. Under the unit, a node that exits
takes its runner and the jobs running with it: systemd ends the unit's processes before
starting it again. Runner adoption covers a node run without such a supervisor. Reinstalling
rewrites the unit, clears a start-limit failure, and restarts a running node, waiting for a
managed runner's jobs. If the systemd manager is unreachable, installation fails and names
the unit it wrote. `vk node service uninstall` stops, disables and removes the unit (the
system unit when run as root), preserving enrollment.

## Hub and node

`vk-hub serve [--config hub.toml]` serves nodes. `hub.toml` sets `addr` (default
`127.0.0.1:8443`), `tls_cert` and `tls_key`, `data_dir` (default `$XDG_DATA_HOME/virtkit/hub`,
else `~/.local/share/virtkit/hub`), `release_repository` (see [Releases](#releases)), and the
web UI's keys (see [Web UI](#web-ui)), and `job_lost_after_secs`, `job_history`,
`kept_failure_output`, `kept_output`, `kept_output_total`, `image_affinity_max_load` and
`image_affinity_max_extra_load` (see [Placed jobs](#placed-jobs)), `max_job_token_secs`
(see [the registry hub design](registry-hub.md)), and `[update]` (see
[Updating the hub](#updating-the-hub)). Every key is optional and an
unknown one is an error. Without TLS the hub serves only on loopback. TLS is 1.3 only, on both
the hub and the node. `vk-hub token`, `vk-hub nodes`, `vk-hub release`, `vk-hub tools`,
`vk-hub media`, `vk-hub workloads`, `vk-hub audit`, `vk-hub ui`, `vk-hub keys`, `vk-hub jobs` and
`vk-hub capacity-policy` reach the
running hub through `<data_dir>/admin.sock`, open to the hub's user and root.

`vk node run` holds a WebSocket session at `/v1/node` in the foreground. The node signs the
hub's challenge, its node ID and incarnation (new on every `vk node run`), both version ranges,
the version the hub picked, which the node checks against both ranges before signing, and,
over TLS, 32 bytes of exporter output under the label `EXPERIMENTAL-vk-fleet-node-auth` (a
plaintext loopback session signs a `plaintext` marker instead). A signed payload starts with a
label of its own, and every variable-length part carries a big-endian `u64` length prefix.
Keys, signatures, nonces and IDs are strict lowercase hex, except a release key's signature,
which is base64. A proxy in front of the hub must pass TLS through: terminating it breaks the
binding, and the hub refuses the signature.

From 0.83.0, hubs and nodes of different releases interoperate: protocol version 1 and
enrollment at `/v1/` are frozen, though the fleet remains experimental. Version 2 adds
steering — desired state, commands, their acks, and the node's state on its report. A hub
serves a version-1 node for monitoring only (see [Steering](#steering)); a node whose hub
speaks only version 1 runs on its local policy alone. Version 2 also defines updates: the
`update` operation, which names a release by sha256 and size and may carry a release key's
base64 signature; the `maintenance` and `validating` states; the update's progress on the
report; and a release download, `GET /v1/releases/<sha256>`, signed by the node under the
label `vk-fleet release-download v1` over its ID, the release's 32-byte sha256, the time (`u64`)
and the channel, sent in the `vk-node`, `vk-time` and `vk-signature` headers. The hub issues
updates and serves releases (see [Releases](#releases)), and a node applies them (see
[Update trial and rollback](#update-trial-and-rollback)). Version 3 adds reservations and
placed jobs (see [Placed jobs](#placed-jobs)). Version 4 adds CI tools builds: the `tools`
operation, which names a tools definition by sha256 and size; the build's progress on the
report; and the definition's download, `GET /v1/tools/<sha256>`, signed as a release download is
but under the label `vk-fleet tools-download v1` (see [CI tools](#ci-tools)). Version 5 adds
the `none` runner mode on the report ([Drain and runner lifecycle](#drain-and-runner-lifecycle));
in a session below it a node with no runner reports `external`, which an older hub reads and
steers the more cautious way. Version 6 adds a running job's egress report, the `egress` job
message; below it a node sends the report with the job's result alone. The hub speaks versions
1 to 6, and so does `vk node`, from ranges of their own; `vk_hub_proto::PROTOCOL` stays 1 to 2.
A session negotiates version 3 or later only with a node that implements it.

The hub admits at most 256 connections that have not authenticated, each step of which (TLS,
request headers, an enrollment body, a handshake message) has 10 seconds. One past that is
closed at once. At most 256 handshakes run at once; past that the upgrade is answered HTTP
503, and the node redials. A message is at most 1 MiB either way.

The hub asks for a heartbeat every 5 seconds; the node clamps what it is asked to 1–300
seconds. A node silent for 3 heartbeats has its session dropped and is listed unreachable; the
node gives up on a hub silent for 3 of the intervals it asked for. The node re-reads its
inventory every 60 seconds and sends it when it changed. Its report carries its VMs and, from
version 2, its state (see [Node state and commands](#node-state-and-commands)); it goes out at
the start of every session from version 2, with the next heartbeat after the VMs change, and
whenever the node's state changes.

The inventory carries the hostname; CPUs, CPU model, RAM, memory nodes and the `vk check`
results that gate enrollment; the job-dir and checkout filesystems, each with its device, size,
whether it is tmpfs and the speed `[node] jobs_speed` or `checkouts_speed` declares; the `vk`
and guest kernel versions and a hash of the effective configuration; and the gitlab-runner
configuration read, its `concurrent` and its runner names. The heartbeat carries admission
(memory committed and budget, jobs running and waiting), the runner concurrency last asked
for, memory available, free bytes and inodes per filesystem, each VM's memory, and the host's
1-minute load average (absent when unreadable or omitted by an older node). The hub ignores
`[node] labels` reported by nodes before 0.112. Since 0.112, nodes ignore this setting and
warn at startup to remove it.

The hub stores heartbeats and reports at most once per half heartbeat, holding back the latest
and storing it at the next ping. Heartbeats are written without an fsync, one a minute made
durable; an inventory is made durable at most once a heartbeat. Each of an inventory's lists
(filesystems, memory nodes, checks, runner names) is cut to 64 entries. `vk-hub nodes` lists
ID, NAME, REACH, STATE, ACQUIRE, CEILING, CONC, SYNC, POOLS (`-` in none; past four, the first
three and a count), LAST SEEN, VK, CPUS, RAM, ADMITTED, VCPUS (committed of the budget), VMS,
ADDRESS (the IP its latest session came from, as the hub saw it) and USER (the account
`vk node run` runs as, from its inventory); under the table, a node that takes hub settings
says how many of its settings come from the hub and from its config file, and each of the hub's
it refused.

The node redials a lost session with a backoff doubling from 1 to 60 seconds, plus up to a
quarter of jitter, reset by a session that lasted a minute. Superseded three times in a row, it
warns that another host may hold a copy of its state dir and redials every minute. A hub
refusal of `not_enrolled`, `bad_signature` or `revoked` ends `vk node run`, once a managed
runner has finished its jobs. A first SIGTERM or SIGINT closes the session, waiting at most 5
seconds for the hub, and quits a managed runner, waiting for its jobs; a second exits at once,
or with a managed runner sends it SIGTERM, abandoning the jobs, and exits once it has gone; a
third exits at once. `vk node run` exits 75 while another `vk node` holds
`<state_dir>/node/lock`, and refuses to start unless `<state_dir>/node/` belongs to its user and
is closed to everyone else.

## Steering

`vk-hub nodes ceiling <id> <n|none>` caps a node's runner concurrency or, on a node that takes
placed jobs instead, the jobs the hub places on it (see [Placed jobs](#placed-jobs)), and
`vk-hub nodes stop` and `resume` stop and resume its acquisition: the node's desired state, kept
on the hub with a generation that moves on every change, to one past both the hub's last and the
one the node last reported applying. A ceiling of 0 is refused: gitlab-runner has none, and
stopping acquisition is what it would mean. `vk-hub nodes drain`, `undrain`, `quarantine`,
`release` and `reset` issue a command, valid for a day. On the admin socket they are audited as
`uid <n>`, the caller's; an operator's node page in the web UI runs the same operations, audited
as its session's principal (see [Web UI](#web-ui)).

A session sends desired state once the node's report shows an older generation, once per
generation, and each command without a final outcome once per session; nothing goes before the
node's first report. A change made while the node is connected goes out at once, and one made
while it is not on its next session. Each ack is answered `recorded`, even for a command the
hub does not know, which the node would otherwise repeat for ever; a new outcome is recorded
and audited. A final outcome is never replaced, so a late `accepted` cannot reopen a finished
command. A command the node never took is not sent past its expiry. Settled commands are kept
30 days, and go with their node when it is removed.

A node reports the desired state it applied, not only its generation. When the hub's desired
state is older than the node's, or was built on the defaults before the node reported, one of
these happens, audited either way:

- The hub holds desired state of its own for the node, older — restored from a backup taken
  after the node was first steered, say. It is re-issued as the generation after the node's.
  This orders messages; it does not reconcile intent (see
  [recovery after a hub restore](fleet-design.md#proposed-recovery-after-a-hub-restore)).
- The hub holds none — restored from a backup taken before the node was steered, or taken
  back to 0.84.0 or earlier and forward again, since such a hub rewrites the node's row
  without it. The hub adopts what the node applied as its own desired state, at the node's
  generation, and sends nothing: the node keeps its ceiling and its stopped acquisition. An
  operator change made before the node reports what it applied is applied onto the node's
  state: the fields the operator set, even to a default, replace the node's, the others stay as
  the node has them, and the result is issued past the node's generation unless the node
  already applied it.

Steering takes protocol version 2. A node whose latest session ran version 1 — a `vk` of
0.83.0 or 0.84.0 — is monitored only: the hub refuses to change its desired state or issue it
a command, saying to update its `vk`, and `vk-hub nodes` shows it as `monitor only (v1)`. A
node that has not connected yet is steered on trust; if it then connects at version 1, it is
sent nothing, and its commands expire unanswered.

`vk-hub settings set <key> <value> [--node ID]` and `vk-hub settings unset <key> [--node ID]`
set the [hub settings](fleet-design.md#hub-settings) a node takes where its config file leaves a
key unset, fleet-wide or for one node, whose own wins key by key; `vk-hub settings` lists both
layers and the keys the hub may set. A value is checked as the node checks it — `executor.vm.mem
8G`, `executor.vm.cpus 4`, `executor.schedule.mem_budget 50%`, `executor.schedule.from_history
true` — and refused if it would be. `registry` takes the ID of a registry the hub manages, as
`vk-hub registries` lists it, once it has a URL bound (`vk-hub registries set-url <id> <url>
[--ca <file>]`, the CA given to nodes that do not trust its certificate otherwise). Each change
is audited, and moves the generation of every node it changes, sent to the nodes that announce
`hub_settings` only; a node's layer goes when it is removed. `tools` is the hub's own, never sent:
the [CI tools](#ci-tools) it keeps the node on.

`vk-hub nodes` shows what the hub asked beside what the node reports. STATE is the node's own,
with how many commands are pending. ACQUIRE and CEILING are the hub's, with the node's in
brackets where they differ, and `quitting` while a stopped runner finishes its jobs. CONC is
the concurrency the node set. SYNC compares the state the node applied with the hub's: `ok`,
`behind (2<3)` or `ahead (4>3)`, `differs` when the node applied another state under the same
generation, `unknown` before the node's report, and `-` while the hub has asked nothing. Under
the table, a line says each thing a node cannot carry out (`cannot comply: …`) and why it
cannot set its concurrency.

`vk-hub audit [--node ID] [--limit 50]` prints the latest audit lines, oldest first — time,
node, actor, event: operator actions, with the generation or command each made, and what nodes
report of them — a new state, a newly applied generation, each command's outcome, each phase of
an update as the node reaches it, what a node cannot carry out. Each line is written in the
transaction of the change it records. The log keeps the latest 100,000 lines.

## Node state and commands

`vk node run` keeps what its hub asks in `<state_dir>/node/state.json`, `0600`, rewritten whole
and renamed into place: the desired-state generation it last applied, its own state (`ready`,
`draining`, `drained`, `maintenance`, `validating` or `quarantined`), a journal of the commands
it received, and the update or reset under way. A
generation no newer than the applied one is ignored, so each is applied at most once. A
command is journaled by its ID, together with the change it makes, before anything acts on it;
one delivered again is answered from its entry rather than run again, and one received past its
expiry is answered `expired`. An entry is kept until the hub has recorded its outcome and its
command has expired, and past 4096 recorded entries the oldest go first.

The node answers every delivery of a command with its ack, and at the start of every session
repeats each ack whose outcome the hub has not recorded. The state names the hub and node ID it
was kept for: a node enrolled anew, or with another hub, forgets the applied generation and the
journal but keeps its own state. In a session at version 1 the node sends no ack and its report
carries its VMs alone; what it persisted still applies.

A drain is `accepted`, and its ack moves to `done` once the node is drained, or to `failed` if
an `undrain` or a `quarantine` ends it first; a drain of a drained node is `done` at once. An
update and a reset are `accepted` too, and end `done` or `failed` ([Update trial and
rollback](#update-trial-and-rollback), [Resets](#resets)). Any other command the node can carry
out is `done` when received. A reset needs a node that can stop everything taking jobs on the
host — a runner it runs itself, or no runner at all (`[node] runner = "none"`) — and the node
refuses it with an external runner. Drain, quarantine and a stop of acquisition in the desired
state apply in every mode to the jobs the hub places on the node; with an external runner the
node also reports that its runner may still take jobs (`unsupported`), and still sets the
runner's concurrency ([Drain and runner lifecycle](#drain-and-runner-lifecycle)). Each change
is written, and its directory fsynced, before the ack goes out: the hub does not send a command
again once it has its ack.

## Concurrency control

`vk node run` sets the runner's concurrency itself, with `vk tune`'s decision and the hub's
ceiling from the applied desired state as a third term: every half minute, and whenever its
desired state or anything else it reports changes, only the half-minute pass raising it, by
the estimate's one step when there is a memory budget. As with `vk tune`, the number goes to
`<state_dir>/schedule/desired-concurrency` for `vk-runnerctl`, and a runner config the node's
user owns (`[node] runner_config`, by default `~/.gitlab-runner/config.toml` for a managed
runner) has its `concurrent` set directly. The report carries the
estimate, both ceilings and the effective number; a concurrency that cannot be set is
reported with the reason (`concurrency_error`), and logged when it starts.

On a node, `vk node run` is the one writer: `vk tune` does nothing while `vk node run` holds
`<state_dir>/node/lock`, and otherwise applies the ceiling the node last persisted, so a timer
left running from before the host joined gives the same answer. A `vk tune` pass holds that
lock shared, and a starting `vk node run` waits up to ten seconds for it.

## Drain and runner lifecycle

With `[node] runner = "managed"`, `vk node run` runs `gitlab-runner run --config
<runner_config>` itself (`[node] gitlab_runner` names the binary, `gitlab-runner` on `PATH` by
default), in a process group of its own and with every signal at its default disposition, so
one the node inherited as ignored cannot keep the runner from stopping. It restarts a runner
that dies with a backoff doubling from 1 to 60 seconds, reset by a run that lasted a minute.
It stops acquisition with `SIGQUIT` while the hub has asked for that and while the node is
draining, drained or quarantined, and starts no runner until it may take jobs again.
gitlab-runner has no way back from `SIGQUIT`: a runner told to stop is reported `quitting`,
and acquisition as still running, until it has exited, and a resume that comes meanwhile
starts a new runner once the old one has gone. A runner outlives a node killed outright; its
pid and start time are kept in `<state_dir>/node/runner.pid`, and the next `vk node run`
follows the runner it finds there rather than start a second.

A drain completes on what the node can observe. gitlab-runner, sent `SIGQUIT`, exits only
once its jobs are over, cleanup stage included; the admission ledger holds and awaits
nothing; and no job is left: no job the hub placed is without its result, and no job
supervisor is still alive — a job dir alone proves nothing, since a failed cleanup leaves one
behind, but its supervisor's pid, checked against the job dir, says whether its VM is still
up. The report carries which of the three hold (`drain`) while the node drains, its job count
including placed jobs without a supervisor yet or still being cleaned up after. These are the
node's own state dir's ledger and job dirs, so the executor its runner runs must use the same
vk configuration; the node warns at start when the runner's config names another. `undrain`
returns a drained or draining node to `ready`; a quarantine stops acquisition from any state
and only `release` lifts it, returning the node to `drained` if that is where it was
quarantined and to `ready` otherwise. A quarantined node refuses `drain` and `undrain`. All of
it is persisted on the node, and a restart or a lost hub leaves it where it was.

Draining, drained or quarantined, or with acquisition stopped, the node also refuses the hub's
offers and starts without a reservation ([Placed jobs on the node](#placed-jobs-on-the-node)),
so the hub stops placing work on it. A start on a reservation granted before the drain is
still accepted, as the hub may already hold its GitLab job, and the drain waits for that job.

With `[node] runner = "none"`, the host runs no gitlab-runner and takes only hub-placed jobs
([one kind of host](#placed-jobs-on-the-node)). It reports stopped acquisition as `stop`
immediately. A drain completes once every placed job has its result, the admission ledger holds
and awaits nothing, and no job supervisor is alive. There is no runner to wait for or count in
the report's drain progress. A reset waits for every placed job's result, then proceeds past
supervisors left running by failed cleanup. Resets and updates without `--force` work as with a
managed runner. `vk node run` refuses to start if it finds a gitlab-runner with the vk executor:
mixing placed jobs with runner jobs would let a reset clear the runner's job dirs.

With `[node] runner = "external"`, the node does not run gitlab-runner. On a host that runs
none, the placed jobs are all there is to stop, but the node still refuses a reset and needs
`--force` for an update: set `"none"` there. On a host whose own gitlab-runner the node found,
drain and quarantine are accepted all the same, and the report says that the runner may still
take jobs (`unsupported`, shown as `cannot comply`) for as long as acquisition is stopped. The
drain does not wait for the runner to exit; it completes once the admission ledger holds nothing
and no job supervisor is left, at a moment the external runner runs no vk job. A runner that
keeps the ledger busy keeps the node `draining` until it is undrained or the runner is stopped
by other means; a job the runner takes after `drained` is not noticed. A reset, which clears job
dirs a running job may use, stays refused. An update needs `--force` ([Update trial and
rollback](#update-trial-and-rollback)): a forced update from `ready` goes straight to
maintenance, waiting for neither the runner's jobs nor placed jobs; on a node already draining
it waits for that drain.

## Releases

`vk-hub release add <file> --version <v>` copies a `vk` binary into `<data_dir>/releases/`,
named by its sha256, and prints the sha256; `release list` and `release remove` show and delete
them, unless a node is still updating to the release. Adding the same bytes and version again
returns the existing release and restores its binary if missing or the wrong size, so a retry
after a lost response succeeds. The hub runs no binary on being handed it: it holds the
database, its TLS key and every node's pinned key, so it only reads the file, checking that it
is an x86-64 ELF of at most 1 GiB that holds the stated version as a string of its own. The
version is the operator's to state; running the binary is left to the node — but for a
`vk-hub` release the hub is told to update itself to, which `[update] allow` must let it (see
[Updating the hub](#updating-the-hub)). `vk-hub nodes
update <id> --release <sha256>` issues the update, which names the release by digest and size;
a prefix of at least 8 hex digits names a release too. `--force` allows updating without
draining when `vk node` cannot drain the external runner. Like any command, it is refused
for a node monitored only.
`release add --signature <file>` stores a release key's signature with the release, and the
update carries it (see [Release signing](#release-signing)); the hub checks only that it is an
ed25519 signature in base64, and `release list` shows which releases are signed. Adding the same
bytes again requires the same signature, including its absence: remove the release to change
its signature.

`vk-hub release fetch [<version>|latest] [--program vk|vk-registry]` downloads a published
release instead, from `release_repository` in `hub.toml`:
`https://github.com/virtkit-dev/virtkit` by default, another `https://<host>/<owner>/<repo>` — a
repository on a GitHub Enterprise Server, whose API is `/api/v3` on that host — or `"none"`,
which turns fetching off. The hub resolves the release through GitHub's REST API, downloads the
program's asset (`vk` by default, or `vk-registry`: the static linux x86-64 binary) over https,
refusing any redirect off it, and holds it only once it hashes to the sha256 the release
publishes beside it in `vk.sha256` (or `vk-registry.sha256`), the tag is the version asked for,
and the binary passes the checks above; it is held unsigned, as `vk-hub release add` without
`--signature` holds one. This is the code `vk update` replaces a binary with (`vk-selfupdate`),
short of running the binary, which the hub never does. The asset may be at most 512 MiB, each
read must arrive within 30 seconds, the fetch's requests within 30 minutes in all, and one fetch
runs at a time. The `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` environment of `vk-hub serve`
applies. `--check` prints which version the latest release is, and downloads nothing; asked
again within 30 seconds, it gives the last answer, or the last failure, as GitHub allows an
unauthenticated caller 60 requests an hour. The fetch, and a failure with its reason, are
audited, and the release added is audited as a `release add` is.

What a fetch proves is that the hub holds the bytes the repository published as that version,
intact: not who built them. A repository or account compromised to publish another binary
with a matching `vk.sha256` passes, as `vk update` does. Releases are attested by a
reproducible rebuild in CI, which the hub does not check, and official releases carry no
release key signature yet, so a node with `require_signed` refuses a fetched release, as it
refuses any unsigned one (see [Release signing](#release-signing)).

An update's release is downloaded from the node listener, `GET /v1/releases/<sha256>`, with the
node's ID, the time and its signature over both, the release and the connection's TLS exporter
— the session auth's binding — in the request's headers. The hub serves it only to an enrolled
node whose pinned key verifies, within five minutes of the hub's clock, and which has an update
to that release still to finish: the hub is not a download site, and no grant sits in a command
or the node's journal to be replayed. The body is streamed from the file, one download per
connection. A download cut short resumes with `Range: bytes=<start>-[<end>]`: that span is
answered 206, a start past the end 416, and any other `Range` gets the whole file, 200. Once
authenticated, a download no longer counts against the connections the listener allows before
authentication, and may hold its connection for 30 minutes past the 30 seconds any connection
gets. At most 64 downloads run at once; past that the request is answered HTTP 503, to be
retried. A peer retries a download that could not connect, was cut off, stalled for a minute,
or was answered 5xx or 429, with backoff from 1 to 15 seconds, each up to a quarter longer, until
two minutes pass with no byte arriving, each attempt signed afresh and resuming from the byte it
stopped at; a hub that ignores the `Range` sends the whole file again. A 416 naming the size
already received ends the download, the sha256 deciding; any other answer fails it.

## Maintenance transitions

An update or a reset ([Resets](#resets)) is taken from `ready`, `draining` or `drained` and
drains the node first (a drain already under way is joined, and the node returns to `drained`
after); `maintenance` covers the download and the switch, `validating` the release's trial, and
the node then returns to the state it came from — or enters a quarantine that arrived
meanwhile, which is in force from the moment it is received since maintenance takes no jobs.
While the node still drains, `undrain` or `quarantine` call the update or reset off; once
maintenance has begun, the job runs to its end: a `drain` makes it end `drained`, a `release`
withdraws a quarantine received meanwhile, and an `undrain`, another update or a reset is
refused. A quarantined node refuses an update and a reset. What `validating` runs is
`vk check`'s gate and `[node] validate`, an argv of the operator's that must exit 0 within
`validate_timeout_secs` (600 by default) — booting a small image with `$VK_BINARY`, the
release on trial, is the intended use. The report carries the update's phase (`draining`,
`downloading`, `validating`, then `done`, `rolled_back` or `failed`, with the reason), and the
inventory the sha256 of the `vk` the node runs.

## Update trial and rollback

An update names its release by sha256 and size, and may give a time limit, `within_secs`,
counted from the end of the drain; a drain still under way when the command expires calls the
update off. After the drain, the node downloads the release into
`<state_dir>/node/releases/<sha256>` — a private file renamed into place once it hashes to the
sha256 and is no longer than the size — runs its `--version` (`vk-selfupdate`'s smoke test,
killed past 30 seconds), keeps the running binary beside it under its own sha256, and executes
the release in its own place with a trial recorded in its state, flushed to disk: the
installed binary's path and its device and inode, the attempts, and a deadline —
`validate_timeout_secs` plus ten minutes on, or the command's limit if that comes first.

The installed binary is the file the last `vk node run` not started from a release executed,
as the kernel names it — a symlink is followed, and its target is what an update replaces, so
a `vk` reached through a link into a versioned directory has that directory's file replaced.
The path is recorded in the node's state, never read off a release running from the releases
directory, and an update is refused while it is unknown, gone, inside the node's own
directory, or in a directory the node's user cannot write.

The installed binary is not touched during the trial, so whatever starts `vk node run` next —
a supervisor restarting a release that crashed or was ended, or a person — starts the previous
binary, which counts the attempt and hands over to the release again while it still hashes to
what was downloaded, and past three attempts, past the deadline, or when it no longer hashes
ends the update as rolled back and runs on itself. A release that dies before it can count
anything is counted all the same. The binary that executes a release on trial arms `alarm(2)`
for a minute past the deadline across the exec, and the release arms it again before anything
else runs, so the kernel ends a release that hangs — even one that is no `vk` at all — and the
previous binary, restarted, finds the deadline past; a release that does not hang rolls back
at the deadline itself. The alarm is disarmed once the trial is confirmed. Without a
supervisor that restarts `vk node run`, such as the unit `vk node service install` writes, a
release that crashed or was ended leaves the node down until someone starts it.

On trial the release validates, waits for a session with the hub, and only then copies itself
beside the installed binary — checking what it copied against the sha256 — and renames it into
place, ending the update done; it then executes the installed binary, so the node never goes
on running from its releases directory. A failure or the deadline ends it as rolled back: the
release executes the installed binary, or failing that the copy kept of it, whichever still
hashes to what the release replaced; with neither, it quarantines the node, for an operator,
rather than run on as ready. An installed binary that is no longer the file the trial started
from — replaced by hand or a package manager meanwhile — is not overwritten: the update fails,
and the node runs what is installed. A crash during the download leaves the node in
`maintenance`, which the next start takes up again; one between recording the trial and
executing the release is the first attempt counted; one during the install is finished by
the next start. The update's ack is `done`, or `failed` with the reason — `rolled back: …`
when the release ran. After an update the release and the binary before it are kept in
`releases/`, and after a rollback the binary running; everything else there is removed.

A release that validates but cannot reach the hub by the deadline is rolled back. The
previous binary downloaded the release from the hub just before the switch, so the trial
treats lost connectivity as a release failure: keeping it could leave the node unreachable
by its hub. If the hub went down meanwhile, the update must be retried.

An update is refused on a node whose runner is external unless issued with `--force`; one with
a managed runner or none drains first. vk node cannot drain an external runner, so jobs running
across the switch run their later stages with the new `vk` — the one thing draining exists to
prevent. A forced update from `ready` goes straight
to maintenance without waiting for the jobs the hub placed on the node either; on a node
already draining it waits for that drain. It is refused, too, for an older version than the
node runs unless the node's own `[node] allow_downgrade = true` allows it, and even then for
one older than 0.85.0, the first release that takes part in a trial; versions are compared as
`MAJOR.MINOR.PATCH`, and an older one that is not of that form is refused. Whatever its
configuration, a node refuses a release older than 0.142.0, which would find none of a
sharded store's blobs, when its builtin `vk` cache, a `[registry]` or `[build]
cache_registry` path, the shared cache store, or a cache of the chunks its jobs or Windows
builds pulled is sharded, or is behind a link that leads nowhere, as to a disk not mounted;
stores a command line names are not known to it. It checks again
just before the switch, against its config as it reads then, and the previous binary,
restarted during a trial, rolls back such a release rather than run or install it.

## Release signing

Signatures are made offline: `vk release-key generate --key <file>` writes an ed25519 key
(`0600`, published whole and never over an existing file) and prints its public half in
base64, and `vk release-key sign --key <file> --version <v> <binary>` prints the signature of
the binary's sha256 and version under the label `vk-fleet release v1`; with `--program
vk-registry` it signs a `vk-registry` release instead, under `vk-fleet registry-release v1`,
for `vk-hub release add --program vk-registry --signature`; with `--program vk-gitlab`, a relay's
under `vk-fleet gitlab-release v1`, and with `--program vk-hub`, the hub's own under
`vk-fleet hub-release v1`. The tool is in `vk`, which every
node and workstation has and which already links ring, rather than in `vk-hub`: keep the key
off the hub so a compromised hub cannot sign releases.

A node trusts the keys pinned when it enrolled: `[nodes] release_keys` in the hub's `hub.toml`
(at most 16, checked when the hub starts) come with the enrollment answer, and `vk node join`
keeps them in `enrollment.json`. A node's own `[node] release_keys`, when it lists any,
replaces them. Changing the
hub's keys reaches only nodes that enroll afterwards; a node enrolled before keeps its keys
until it enrolls again. `require_signed` defaults to true when there is any key, pinned or
set, requiring a signature by one of them. The node checks it on receipt, before any drain,
and again before the release first runs, using the keys `vk node run` started with. With keys,
the node rejects invalid signatures even when signatures are optional. Its report carries the
keys in force, whether they were pinned at enrollment or set locally, and whether a signature
is required. The keys are pinned in the node's state or configuration, not in the `vk`
binary. Official releases are not
signed this way yet: that is a step for the release workflow, with the key in CI's secrets.

## Updating the hub

With `[update] allow = true` in `hub.toml`, an operator updates the hub to a `vk-hub` release it
holds (`vk-hub release add|fetch --program vk-hub`) from `/updates` or with `vk-hub update
--release <sha256 prefix>`; `vk-hub update` alone prints the hub's version and how its last
update went. `[update] release_keys` lists the keys a release must be signed by
(`require_signed` defaults to true with any), and an older release is refused unless
`[update] allow_downgrade`; a release that does not read the listeners handed to it — one from
before this — is refused whatever it says, as it could only be rolled back. `vk-hub local` does
not update itself.

An update and long operations refuse each other: `vk-hub release add|fetch`, `vk-hub tools
add`, `vk-hub media add`, and web UI uploads or fetches. Exec would cut these operations and any waiting CLI.
They remain blocked until the update executes the release or fails; the CLI explains why
and can be run again then.

The hub copies the release into `<data_dir>/update/releases/`, checks its digest, signature and
`--version`, and keeps its own binary beside it. Then it settles its jobs: the client API
answers new jobs and reservations 503 with `Retry-After: 5`, which relays retry, and the hub
waits up to a minute for the jobs queued to start on a node, then places none and waits up to 30
seconds for the starts sent to be answered — a job no node has accepted has its spec in memory
only, and a restart would lose it. Should one be left, the update fails and the hub goes on as
before. A reservation waiting in memory for capacity is not kept: its client gets 410 for it
from the release, and reserves again. It then stops handling the nodes' job messages and
placing, between two of them, stops accepting connections — the listening sockets stay open, so
new connections wait in their backlogs — asks the connections open to end after their request,
or their first for one that has made none yet, ends live pages' streams, which the browser opens
again, and cuts what is still open after 5 seconds: the nodes', registries' and relays'
sessions, which redial, and long polls, which are retried. It writes its database durably with
its allocator state recorded, so the next open needs no repair, records the trial in
`<data_dir>/update/state.json`, and executes the release in its place, the same process, with
the node, web UI and admin sockets (`VK_LISTEN_FDS`), the web UI's OIDC sign-ins under way and
the questions it asked before an action in a sealed memory file it inherits
(`VK_HUB_LOGINS_FD`; never on disk, as each holds a PKCE verifier or a session's CSRF token)
and `alarm(2)` armed. The release takes the sockets, finishes those sign-ins at their callback,
takes those questions, so that their answers count, opens the database, recovers its jobs and
serves; once it has served for 10 seconds, it records that it passed and installs itself over
the installed binary by rename. The audit log has who asked and how the update ended. The
listener backlog (1024) bounds what waits meanwhile: beyond it, connections are refused or
retried by the kernel.

The binary is replaced only once the release has passed. A release that fails or hangs before
then is ended — by itself or by the alarm — and whatever starts `vk-hub serve` starts the
previous binary, which hands over to the release again, three times in all, then takes the hub
back and records the update rolled back; those starts bind the listeners afresh, so the hub is
down between them. The hub therefore needs a supervisor, and its binary a directory its user
can write, as in this unit:

```ini
[Service]
User=vk-hub
ExecStart=/opt/vk-hub/bin/vk-hub serve --config /etc/vk-hub/hub.toml
Restart=always
RestartSec=2
```

A lock in `<data_dir>/update/` prevents a second `vk-hub serve` from using the same data
directory. It is acquired before reading update state and passed to the release with the
listeners. On restart, an update interrupted before handover is recorded failed; a release
the previous binary cannot execute is recorded rolled back.

## Rollouts

`vk-hub rollout create --release <sha256> [--nodes all|<id>,…] [--batch N]
[--canary-per-profile] [--max-failures N] [--node-timeout 30m] [--drain-timeout 4h]
[--force]` puts the chosen nodes into waves — with canaries, wave 0 is one node of each
hardware profile, and then batches of N in profile and hostname order — and a hub task issues
each wave's updates once the wave before has finished. It prints the rollout's ID alone on
stdout. A hardware profile is the CPU model, the RAM rounded to the nearest power of two in
GiB, and the speed classes declared for the job and checkout filesystems: what makes hosts
behave differently under one `vk`, and nothing a heartbeat moves.

As each wave starts, the hub can swap pending nodes between waves so idle nodes can
update while busier ones finish their jobs. Swaps preserve wave sizes. With canaries
enabled, the hub picks the least busy node in each hardware profile for wave 0.

The hub ranks `ready` or `drained` nodes with a current report first, then connected
nodes yet to report, then offline nodes. Nodes in other states or with an update of
their own rank last. Within each group, fewer CI jobs come first. The hub adds the
running and waiting jobs in the last heartbeat's admission ledger and compares that
sum with the number of CI VMs in the last workload report. It uses the higher count.
An unknown count ranks last in its group. Only a node in the first group can move
up by swapping with a busier node. On a tie,
nothing changes.

While the rollout runs, the hub favors updated nodes for new jobs so the others
can drain sooner. See [job placement order](#placed-jobs).

A node's update succeeds when its command is `done`, it reports the release's sha256 (its
version, for a node that reports none), and it is back to work: `ready`, or `drained` — the
state it was in when the update was issued, unless an operator drained or undrained it
meanwhile. The hub waits for an offline node to reconnect and report in its current session.
The update has two windows. The drain has `--drain-timeout`, measured from issue. This is the
command's expiry, so a node that never takes the command refuses it as expired, and one still
draining then calls the update off. The update proper has `--node-timeout`, from the node's
report that its drain is over: the command carries it, and the node makes it its trial's
deadline, rolling back past it. The hub counts the node failed two minutes after either
window ends — it learns of the node's progress from reports, and its clock may lead the
node's — so an update the rollout has given up on is never kept. A hub that has just started
judges no window for two minutes, while its nodes reconnect: its database predates its
downtime. A node also fails when its command fails or is refused, when it is removed, or when
it ends its update quarantined.

A failure pauses the rollout; `rollout resume` carries on past the failed node, and a failure
past `--max-failures` aborts it instead; a node whose update ends after an abort is recorded
but not counted. A node is skipped from the start, so canaries are picked among the others,
when it is monitored only (its latest session at protocol version 1), already runs the
release, is quarantined, has not reported its state yet, or — unless `--force` — has an
external runner that `vk node` cannot drain. When its wave comes, a node is skipped for any of
these, when it has been removed, when it is draining or in maintenance of its own, when an
update an operator issued it before the rollout reached it is still under way, or when it has
moved since the rollout was planned to a version at or past the release's, so the rollout never
takes back a node updated by hand meanwhile; a node already on such a version when the rollout
was planned is still sent the release, which its own downgrade check judges. After a node reconnects,
the hub waits for its version report before issuing an update. For a pending update with a
recorded issue-time version, the hub also checks the version before delivery. It sends the
update if the version is unchanged or below the release version. A later answer from the
node overrides a refusal by the hub. Before each
wave, the hub rechecks successful updates. It waits for offline nodes to reconnect and report.
A different release, quarantine or removal from the hub counts as a failure. The least busy
pending node of the same profile replaces a skipped canary.
`rollout status [<id>]`, `pause`, `resume` and `abort` steer it; pausing or aborting issues
nothing more, and updates under way finish and are still recorded. `rollout delete <id>`
forgets an ended rollout, done or aborted, once no update it issued is under way; its audit
lines stay. One rollout runs at a time. A release is kept while its rollout is unfinished or
it is the target. `vk-hub nodes update` refuses a node a running or paused rollout has yet to
update. The
rollout and its nodes' states are one row in the hub's database, written in one transaction
with the commands it issues and the audit lines that describe each step; a pass that changes
nothing writes nothing; the hub task advances every rollout from the database at start,
whenever a node reports, and every five seconds, so a restarted hub carries on where it
stopped. A rollout that cannot advance holds none of the others back.

### Automatic updates

`vk-hub release target <sha256>` makes a `vk` release the hub's target: its version must be
`MAJOR.MINOR.PATCH`, and with `[nodes] release_keys` in `hub.toml` it must carry a signature by
one of them. Setting it starts a rollout of it, with `rollout create`'s defaults — batches of
one, no canaries, no failure absorbed, 30 minutes per node and four hours to drain — over the
nodes running an older version, in the same write as the target. Setting a target is refused
while a rollout is running or paused, and while an automatic update to the target it would
replace is under way. To shape that rollout, run `rollout create` first and set the
target once it is over: nodes on the target are not behind it. Versions are ordered as
`MAJOR.MINOR.PATCH`, as a node orders them before it updates.

Afterwards the hub's rollout task, on each pass, updates one node behind the target at a time:
one that reports an older version — joined since, skipped by the rollout, or taken back by hand
— and is ready and connected, as it reported in its current session, and has no update under
way, once no rollout is running, paused or
still finishing an update it issued. The hub picks the node with the fewest jobs,
breaking ties by hostname and then node ID. The update is an ordinary
one, issued as `auto-update` with the same windows and judged as a rollout judges its nodes:
done once the node runs the release and is back. A node running a newer version is left alone;
one running a version that is not `MAJOR.MINOR.PATCH`, such as a pre-release or a development
build, which it would not order against the target either, is never updated automatically and
is shown as such until a release is installed on it by hand; one whose runner is external is skipped, never
forced; one only monitored is skipped; and one whose reported release keys would refuse the
target's signature is skipped and flagged. A node whose update to the target failed — on its
own or in the rollout the target started, refused or expired included — is not tried again
until `vk-hub release target --retry <node>|all`. Once the rollout the target started is
aborted — past its one failure or by an operator — no node is updated automatically until a
`--retry` resumes them; that rollout cannot be deleted until the hub has taken in how it ended,
a few seconds later. Each step is audited.

`vk-hub release target` alone prints the target and where each node stands against it
(`current`, `newer`, `behind`, `updating`, `failed`, `flagged`, `manual` or `held`, with why),
and `vk-hub nodes` notes each node that is not current. `--clear` ends the automatic updates; an
update under way finishes, and a rollout the target started goes on until aborted. The target
lives in the hub's database, so a restarted hub carries on.

The web UI's *Updates* tab shows the target above the nodes' versions: its release, who set it
and when, a link to its rollout, and why automatic updates are held. It lists nodes not on the
target with their status, flagging those whose release keys refuse it and those not updated
automatically. Operators can set a `MAJOR.MINOR.PATCH` `vk` target after confirmation, clear
it, resume held updates and retry failed nodes. These operations use the command line's checks and are audited as the session's
principal.

### Updating everything

`vk-hub fleet-update plan` shows the newest `MAJOR.MINOR.PATCH` version the hub holds, each
member's version and connection status, and which members need an update. Each program that
needs updating must have exactly one build at that version. The preview lists blockers,
including `[hub] allow`, signing keys, relay protocols below 3, monitored-only or quarantined
nodes, nodes whose version is not `MAJOR.MINOR.PATCH` (they refuse any other), external
runners, the hub's `[update]` policy, and updates or rollouts already in progress.

`vk-hub fleet-update start --version <X>` takes a fresh preview. Before committing the
plan, the hub rechecks the newest version, selected builds, enrolled members and their
versions. The saved plan includes offline members and excludes later enrollments. Each
group must return on `X` or newer before the next starts. If a member falls behind before
its turn and the plan has no release for it, the plan pauses.

- The hub records an attempt ID before requesting its own update through `vk-hub update`'s
  mechanism. After a restart it can retry the same ID. The updated hub must pass its trial,
  install the release and run exactly `X`. After rollback, a plan-aware hub pauses the plan on
  its next step.
- GitLab relays, then registries, receive the same commands as `relays update` and `registries
  update`, one peer at a time. The hub commits each command with the plan. After completion,
  the hub needs a heartbeat from the peer's current session dated after command completion.
  Resume preserves that cutoff, even for a command that completes after the plan gave up on
  it. Peers already current need a heartbeat after their phase
  started. At exactly `X`, a registry that started behind must report the assigned release's
  digest if it reports a digest at all. A relay must have no newly unhealthy runners.
- The node phase uses a rollout with one canary per hardware profile, then one node at a
  time. A canary skipped when its turn comes is replaced by the next node of its profile. A
  node on `X` or newer is never sent the release. A skipped node must be back on `X` or newer
  before the plan can finish.
- Before delivering an update, the hub waits for the current session's inventory. It sends
  the update if the version is below `X`, or unchanged since the command was issued. Otherwise
  it refuses delivery. A command with no issue-time version, from an older hub or issued before
  the peer reported one, is sent only below `X`. A relay that returns on a protocol too old to acknowledge
  an unanswered update has that update marked lost.
- After a peer reconnects, verification waits for its current session's inventory and report.
  Monitored-only nodes need only inventory. Relays and registries also need a heartbeat from
  that session. The hub discards inventory, reports and command acknowledgments from
  superseded peer sessions.

Before advancing, the hub rechecks every member of the current phase. Removal pauses the plan.
A member that goes offline, falls behind `X`, fails its build check or becomes unhealthy must
qualify again. For a pending relay or registry, or a node already on `X` or newer, the wait
starts when its turn begins. The limit is a day while offline or ten minutes while connected
on `X` or newer and unhealthy. For an updated node or one awaiting dispatch in the current wave, the hub times the
continuous wait for a current-session report, and for an updated node to be ready or
drained again. The limit is ten minutes while connected or, for an updated node, a day while
offline. For an updated node, reconnecting does not restart
the clock. A refused or failed command pauses the plan. A relay or
registry command also pauses it if unfinished after half an hour or if the peer is still
unhealthy ten minutes after completion. No member is judged late in the first two minutes
after the hub starts, while its peers reconnect.

`vk-hub fleet-update` shows the plan holding updates, or else the latest, member by member;
past the reply size limit it keeps failed members, then updating, then pending ones, and counts the rest.
`fleet-update list` shows one line per plan up to the reply size limit.
`fleet-update pause`, `resume` and `abort` also steer the plan's node rollout. By default they select the same plan. Resume
adopts unfinished commands and retries failed members. Failed nodes get a new rollout
after the current one ends. Abort stops dispatch, expires the relay and registry commands not
yet taken, and leaves installed updates in place.
Once pause or abort returns, a pending hub update can start only if the plan runs again.

Running and paused plans hold updates. After abort, the plan keeps the hold while an update
it issued may still run, even after a timeout. It retains the node rollout until it records
the outcome of each in-flight node update. A delivered relay or registry command keeps the
hold while it awaits an answer. If the peer sends no heartbeat, inventory, report or answer
for more than half an hour, the plan releases that command's hold even if the peer stays
connected or reconnects.
An unaccepted command then expires. A command a plan still waits for is kept however long
ago it expired. For manual `relays update` and `registries update`, an
accepted command still blocks another update of that peer until it finishes or a later
report shows it is no longer running.
The hold blocks new update commands, rollouts, setting, clearing or retrying the target,
removal of pinned releases and the start of another plan, and defers automatic node updates.
An outstanding update blocks the start. After more than half an hour without a heartbeat,
inventory, report or command answer from the peer, the hub disregards accepted updates and unanswered updates sent to a relay
or registry. For relay and registry
commands accepted before the hub counted reports, the first report establishes whether the
update is still running. The audit log records plan steps and outcomes under `fleet update <id>`.
A running or paused plan retains its node rollout.

The hub shows a newer plan format as paused and blocks new update commands, rollouts and
target changes. It protects the rollout ID and release digests it can read from every such
plan, since it cannot tell which of them still hold.
Only a hub that supports the format can advance, pause, resume or abort the plan.

Abort the plan before manually downgrading to a hub without fleet-update support. Such a
hub ignores the plan and allows manual updates, rollouts, target changes and automatic
node updates. When a compatible hub opens the database again, it resumes any running plan
using the members' current state.

The *Updates* tab shows live progress by phase while a fleet update runs, is paused or
finishes work after an abort. Otherwise it previews the newest held `MAJOR.MINOR.PATCH`
version. If any member is behind or has an unknown version, the preview shows counts by
phase. Unknown versions count separately and block Start.

Operators start an update with *Update everything to X*. When Start is disabled, the page
lists the blockers. Start and Abort require confirmation. If the target version, selected
release digests, membership or reported versions change after the preview, the hub rejects
Start before asking for confirmation. Pause, Resume and Abort act on the displayed update.

## CI tools

`vk-hub serve` holds a definition of its own, built into the binary from `vk-hub/ci-tools/`: a
static `git` (with `git-remote-http`, `git-remote-https` linking to it, `git submodule`'s
scripts and helper, and `git-upload-pack` and `git-receive-pack` linking to `git`) and
`git-lfs`. It has no `gitlab-runner`: jobs the hub places run none, and only a node running a
gitlab-runner of its own needs one in its jobs, so a fleet with such nodes adds a definition that
also builds it. At each start the hub adds its own unless that tree is held already, under any
label; its label names the versions of the tools it builds, `git-<v>-lfs-<v>`, and its sha256
tells two pins of the same versions apart. It is packed as `vk-hub tools add vk-hub/ci-tools`
packs that directory, so the two are the same definition. A definition added by an earlier hub
stays until `tools remove`. If it cannot be held, the hub logs why and serves on.

The definition is reproducible as the build image is: a `nixos/nix` stage by manifest-list
digest builds a flake pinned by its `flake.lock` (nixpkgs by commit, the build image's), `git`
from source by `pkgsStatic` (musl, statically linked; shell `/bin/sh`; no templates; its scripts
found on `PATH`), and upstream's static `git-lfs` release checked against its sha256; a `FROM
scratch AS tools` stage holds them flat. The Dockerfile names each tool's version, which labels the definition,
and fails the build when the lock builds another. Its build stage declares the only hosts it
reaches: `cache.nixos.org` for the static toolchain, git's sources and nixpkgs, `github.com`
for `git-lfs` (and nixpkgs where the cache lacks it), and `release-assets.githubusercontent.com`,
where GitHub hands the release download; `git` and its libraries compile on the node, minutes of the build's hour.
`./update-ci-tools.sh` re-pins the digest, the lock (`--latest` for the head of
`nixos-unstable` rather than the build image's commit), the releases and the versions.

`vk-hub tools add <dir> --version <label>` packs a build context into a definition stored in
`<data_dir>/tools/` under its sha256 and prints that digest. `tools list` lists definitions;
`tools remove` deletes one unless a node still has to build it. The context needs a
`Dockerfile` at its root with a `tools` stage that holds the tools at its root: static `git`,
`git-remote-http`, `git-remote-https`, `git-lfs`, and `gitlab-runner` where nodes run their own,
typically a `FROM scratch AS tools` stage copying them from a build stage. The hub never builds or runs it. It packs it
reproducibly, so the same tree is the same definition: entries in byte order of their paths,
each directory before its contents, owner 0, mtime 0, mode `0755` for a directory and for a file
with any execute bit, `0644` for any other file. It takes only regular files and directories,
64 MiB at most once packed, and reads the tree as its own user without following anything under
the directory named: a symlink there is refused, not packed, since the hub's user can read the
hub's TLS key and database. Adding the same tree with the same label returns the stored
definition and restores its tar if missing; a different label is refused. The tar is published by
rename before its row is written, and the add and its sha256 are audited.

The hub keeps every node on the tools its `tools` setting names, fleet-wide or for the node:
`builtin`, the default, for the definition built into the running hub, which moves with the hub's
version; `none` to leave the node's tools to the operator; or a definition the hub holds, by its
sha256 or a prefix of at least 8 hex digits, kept as the full sha256. A definition a setting
names, in any layer, cannot be removed, nor can the built-in one. The hub asks every node for
those tools that is connected, speaks protocol version 4, has reported its inventory, is not
quarantined, reports other tools current, and has no tools build, update or reset still to
finish — all at once, as an ordinary tools command issued by `auto-deploy`, since a build drains
nothing; a target release's automatic update waits for a node's build to end. A build that ends
well is followed until the node's inventory reports the tools, which counts as failed five
minutes on. A failed, refused or untaken build is audited and noted against the node, and asked
for again after 5 minutes, then 30 minutes, 2 hours and 6 hours, each give or take a fifth so
that nodes that failed together do not retry together: five attempts in all, a retry that falls
due waiting, as a first build does, for the node to be reachable and free. After the fifth, it is
not asked for again until an operator asks for those tools on the node, which counts the
attempts afresh, as does the setting naming others. With the hub's built-in definition, a node
therefore gets git with no step from anyone.

`vk-hub nodes tools <id>` asks a node for the tools its setting names now, also after a failed
build; `--tools` names a definition by sha256, a prefix of at least 8 hex digits or `builtin`, and
is refused for other tools than the setting's unless it is `none`, and for tools the node is
building already. A build of the setting's tools is followed as an automatic one. `--all` asks
every node but those whose latest session ran below protocol version 4, those the setting keeps
on other tools or leaves alone, those whose inventory reports these tools current, and those
building them already, and says which it skipped and why. The request is a
command, valid for a day and audited like any other. It needs protocol version 4: the hub
refuses it for a node whose latest session ran below that, and sends none in such a session; a
node that has not connected yet is asked on trust, and the command waits for a session that can
carry it. Nothing drains and the node's state does not move. Builds are issued node by node, not
by rollout: a failed build leaves the node on the tools it had. `vk-hub nodes` notes a node
without its setting's tools — building, installed and not yet reported, which attempt failed and
why and when the next is due or that none is, or not asked yet and why — and its page shows the
same under CI tools, where an operator builds a failed build's tools now.

The definition is downloaded from the node listener at `GET /v1/tools/<sha256>`, with the node's
ID, the time and its signature in the headers a release download carries, over the label `vk-fleet
tools-download v1`: a release download's signature does not fetch a definition, nor the reverse.
The hub serves it only to an enrolled node whose pinned key verifies, within five minutes of the
hub's clock, and which has a build of that definition still to finish, under the same limits as
a release download.

**On the node**, one build runs at a time in the background while the session continues.
The node downloads the definition into `<state_dir>/tools/` with mode `0600`, retaining it
only after checking its sha256 and the command's size limit. It unpacks only regular files
and directories at plain relative paths into a private scratch directory beside it, then runs
`vk build --file Dockerfile --context <it> --target tools --out <scratch>/tools.ext4 --no-journal
--cache-registry none --build-jobs 1 --build-net declared`. This child of the running `vk` receives
the node's
`--config`, with `XDG_CACHE_HOME` and `XDG_DATA_HOME` pointing into the scratch directory.
It neither reads nor writes the node's instruction cache, local or shared through
`vk-registry`. The scratch directory and everything the build stores there are removed
whether the build succeeds or fails. Stages run one at a time, sized by `[build]` settings
or their own `# vk:` lines. A stage's `RUN` steps reach only the hosts the stage declares
(`# vk: allow-name=… allow-ip=…` above its `FROM`), within the node's `[egress.build]` where it
sets one, which the build is given as `--build-allow-*` (a cap allowing nothing gives it no
network at all); a stage that declares nothing has no network. The hub keeps no list of its own:
the definition says what it needs. The build has an hour.
Its microVMs belong to the child: neither the node's VM list nor its admission ledger counts
them, so they run alongside jobs without reserved resources. Stopping the node ends the
build; the next `vk node run` restarts it from the beginning.

The stage's root is read out of the exported ext4 in-process, with no `debugfs`: each regular file,
`0755`, and each symlink naming a regular file beside it (`git-remote-https` → `git-remote-http`); a
directory such as `lost+found` is left out, and any other link refuses the build. `git` must be
there, an x86-64 ELF executable with no program interpreter: statically linked, since a job's image
may lack the libc a dynamic one wants. `gitlab-runner` need not be: the jobs a hub places archive
and extract caches and artifacts in `vk-agent` and have the node transfer them, so they run none. A
node whose `vk node` manages a gitlab-runner (`[node] runner = "managed"`) still needs one in its
definition, or `vk check --feature gitlab` fails. The tools are run on the host — `--version`, an
empty environment, ten seconds, the first line kept — only on a node that takes unsigned releases
(no release keys, pinned or set, or `require_signed = false`), whose hub can run anything
there already; a node that requires signed releases runs them nowhere but in job VMs, and
reports no versions.

The tools are installed as `<state_dir>/tools/<sha256>/`, `0755` with their files `0755`, with
`<sha256>.json` beside it naming the label and versions, the sha256 and size of each file and the
target of each link, and what the build contacted and was refused, and
`<state_dir>/tools/current` is
pointed at them by renaming a new relative link over it. A job resolves `[executor] tools_dir` as
it boots and keeps the directory it resolved, so jobs started from then on get the new tools and
running ones keep theirs. The tools current before are kept, for the jobs started on them; older
ones are removed, with their manifests, unless a job dir's `tools.root` still names them. A
definition installed already — the previous one, asked for again — is switched to without a
build, if its tools are still what the manifest records; otherwise they are built anew, and the
directory they replace is kept aside while a job dir names tools of that name. A failed build
changes nothing: the tools current stay so, and the failure the hub is
told names the hosts the build was refused. A tools build is refused while
an update or a reset is under way, and an update or a reset while it builds; a release on trial
executes another binary, which would leave a build behind. A quarantine or a drain does not stop
it.

The node does not change configuration. Where its config sets no `[executor] tools_dir`, each
job resolves it to `<state_dir>/tools/current` once that link exists, so the first build done
gives the jobs started after it the tools; before, they get none. A config that sets one keeps
it: set `[executor] tools_dir = "<state_dir>/tools/current"` (`/var/lib/virtkit/tools/current`
by default) to use the hub's, once `vk-hub nodes` shows the first build is done — until then
the link does not exist, and jobs configured to use it fail to boot. The link is followed from `<state_dir>/tools/`, owned by the node user and outside any
guest-writable tree, so it passes `tools_dir`'s rules. If tools are installed but `tools_dir`
names another directory, `vk node run` warns at startup and after each build,
`vk check --feature gitlab` reports it, and inventory marks the tools as not in use.
This includes a path directly to `<state_dir>/tools/<sha256>`, which stays pinned when
`current` switches.

**Checked before use.** A job boot that resolves `tools_dir` to tools the node installed for its
hub — `<state_dir>/tools/<sha256>`, through `current` or not — checks them against their manifest
first: every entry it records, of the same kind, a file `0755` with the same sha256, a link with
the same target, and no other entry. Tools that fail fail the job before its VM boots, saying
which entries changed: a job is never given them, nor others in their place. The check reads
every file each time: for 30 MB, about 0.2 s of one core on a CPU without SHA instructions, several
times less with them. A cache keyed on file metadata would save it, but adds a record to keep
in step and trusts what can change without the metadata changing; the inventory's check, every
minute, costs the same. It finds a change at rest, not one made between the check and
the VM opening the directory, and the manifest is the node user's to rewrite as much as the
tools: the hub's comparison across nodes is the check a node cannot rewrite. Tools installed by a
`vk` that recorded no checksums are given unchecked. A `tools_dir` the operator names elsewhere is
given as it is.

The node's report carries the build's phase (`downloading`, `building`, `installing`, then `done`
or `failed`, with the reason and the last 40 lines of a failed build's output), and its inventory
the tools current: the definition, its label, the first line each tool printed for `--version`,
whether `[executor] tools_dir` names them, each file's sha256 and size and each link's target as
recorded, what the build contacted and was refused (up to 64 hosts of each), and whether the tools
are still as recorded — `intact`, `modified` with the entries that are not, or `unrecorded` — as
checked each time the inventory is gathered, every minute. These are optional fields of protocol
version 4: a hub that does not know them ignores them, and a hub reads a node that sends none as
one that checks nothing.

The hub keeps them with the node's inventory and compares the files of every node reporting the
same definition: a reproducible build gives each the same. It notes under `vk-hub nodes`, and
audits as the node reports them, tools that changed since the node installed them — its jobs are
not given them — and tools whose files differ from those other nodes built from the same
definition, naming the nodes and entries; which side is right is not told. The hub's `tools`
setting has a node whose tools changed, or were installed with nothing recorded, build them anew,
as it would a node lacking them. `vk-hub nodes` notes all of it under its table, and the audit
log has each phase as the node reports it.

**In the web UI**, `/updates` lists the definitions held, the hub's built-in one marked, each
with how many nodes the settings keep on it and how many have it, flagged when their files
differ, and links each to its page, `/tools/<sha256>`, which any viewer reads: its label,
digest, build context and who added it; the settings that name it, fleet-wide or per node, apart
from the nodes it ends up kept on; for each stage of its Dockerfile, the hosts and addresses it
declares (a stage that declares none reaches no network; a Dockerfile that cannot be read says
so); every node kept on it, having it or building it, with its check (`intact`, `changed` with
the entries, `unchecked` for tools installed with nothing recorded), its automatic build, its
latest build's phase, which files it installed and what its build contacted and was refused, as
reported; and the files the nodes installed, a table for each set of files nodes reported, the
entries in which the sets differ flagged, none taken for the right one. A node's page has a CI
tools section: the tools its setting keeps it on and from which layer, the tools it has, their
check, versions and what their build reached, how their files compare with other nodes' from
the same definition, the files themselves, and its automatic build: building and which attempt,
built and waiting for the node's report, or failed, why, and when the next attempt is due, that
it waits and why, or that none is made. `/settings` shows a `tools` value by the label of the
definition it names, linked to its page, and sets it fleet-wide or per node like any other
setting.

An operator downloads any definition held, from `/updates` or its page, as
`GET /tools/<sha256>.tar`, the tar nodes build, named `ci-tools-<label>-<sha256 prefix>.tar`; a
viewer cannot, since a build context may hold any file. An operator also adds one from
`/updates` (*Add CI tools*, under [the web UI](#web-ui)), and removes one from its page, which
asks first, posting to `/tools/<sha256>/remove`; it is refused as `tools remove` refuses it — built
in, named by a setting, or still to be built by a node — and the page offers it only for one
neither built in nor named. On a node page whose failed automatic build waits, the node being
reachable and free, *Build now* asks the node for those tools at once, as
`vk-hub nodes tools <id>` does, and counts the attempts afresh; it names the definition it
showed, so one the setting no longer names is refused. Both post with the origin, CSRF and role
checks of the other forms and run as the session's principal.

Whoever registers a definition can put any binary into every job VM of the nodes that build it: a
job's PATH gets each tool its image lacks, and in the jobs of a gitlab-runner the node manages, the
definition's gitlab-runner handles the artifacts, caches and token. Registering and issuing tools is
the admin socket's and the web UI operators' — the hub's user or root, audited as `uid <n>`,
or an operator's session, audited as its principal. The
definition itself is code each node builds in microVMs, with network, as any `vk build` is.

Not built: rolling tools out by wave and canary, as [rollouts](#rollouts) do releases; pinning a
definition with a signature the node checks, as releases are; and running the version probe in a
VM, which a node that requires signed releases would need to report versions.

## Install media

`vk-hub media add <file>` uploads an install medium ([design](fleet-design.md#install-media)):
the hub reads the file, as its own user, and streams it to a registry it manages, which stores
it as `vk registry put --keep --dir win-media` would: tagged `files/sha256:<sha256>` and
`files/win-media:<name>`, kept for good unless the registry configures a retention window for
their prefix, its manifest annotated with what is said of it
(`org.virtkit.media.*`, and its first source as `org.opencontainers.image.source`). `--under
<path>` puts both under `<path>/`, for nodes whose `[build] cache_registry` names that path,
such as `registry.example.com/build-cache`: a Windows build looks for media by digest under its
cache registry's repository. Without a remote cache registry, a scoped placed job fetches
media with the hub's media token from the registry's root alone, so omit `--under` for these
nodes. `--registry <id>` picks the registry; by default it is the one
the fleet-wide `registry` setting names, or the only one connected with a URL bound that takes
hub tokens and file puts. `--name` changes the name it is tagged under (the file's, made a tag).
The medium is approved for jobs fleet-wide unless `--no-approve`. The sha256 alone goes to
stdout.

What is said of it: `--kind windows|drivers|other`, `--source <url>` (repeated), `--obtained
<YYYY-MM-DD>`, `--product`, `--edition`, `--medium-version`, `--build`, `--language`, `--arch`,
`--license unknown|evaluation|volume|retail|oem|open-source|other`, `--license-terms`,
`--renewal`, `--expires <YYYY-MM-DD>` and `--notes`. Kind, architecture and language, and for
virtio-win product and version, are read from the ISO 9660 volume label where the flags leave
them out. `vk-hub media edit <sha256> …` takes the same flags; an empty value clears a text
field, and `--no-sources` clears the sources. `media list` and `media show <sha256>` show
them, with where each registry holds the medium; `media approve` and `media unapprove` add it
to the fleet-wide `executor.windows_media` or take it out; `media remove` forgets it and
withdraws its approval, leaving the registries' copies. A medium is named by its sha256 or at least its first 8 hex
digits. Uploading bytes the hub knows adds where they are and leaves what was said of them.

`vk-hub media rename <sha256> <name>` renames a medium, its name made a tag as an upload's is,
and retags each registry holding it under another name. In `[<path>/]files/win-media`, the
hub reads the medium's manifest back by its recorded digest and checks it hashes to it, puts
it under the new tag, then drops the old tag if it still names that manifest. Which tags exist
is asked of the registry's own store (`POST /vk/manifests/exists`), never an upstream it
relays to. A new tag found naming another manifest is refused for that registry; an old tag
found naming another manifest is left. OCI does not require conditional manifest PUTs.
Both checks are best effort: another client's push between the check and PUT can be
overwritten, and one between the check and DELETE can be dropped. The manifest is the same,
annotations and retention included; its layer's `org.opencontainers.image.title` keeps the
old name, which OCI clients naming downloads by title still use. Each registry gets its own token, sub
`hub:media`, read and write on the prefix `[<path>/]files/win-media` (`win-media` without
`--under`, which also covers a top-level `win-media` repository), for four and a half minutes
at most, audited as an upload's; it must be connected and have its URL bound, as for an
upload. Registries are retagged at once, over one connection each, each request within 30
seconds and each registry within three and a half minutes; the CLI waits four and a half. One
rename runs at a time, beside an upload, and holds back an update of the hub. The hub records
the new name even when a registry fails, retaining that location's previously recorded name.
Registry tags may have partly changed before the failure. The error names the registry and
reason; renaming again to the same name retries it. The rename is
audited as the operator's, with the registries not retagged; from the web UI, it is refused if
the medium changed since its page was shown, and goes on if the browser leaves.

The registry must be connected, take hub tokens (`[hub] tokens = true`) and have its URL bound
(`vk-hub registries set-url`), `https` or plain `http` on loopback; one too old for file puts,
or whose last heartbeat reported too little free space for the medium and 1 GiB more, is
refused before the upload starts. So is one approving its medium when `executor.windows_media`
lists its 256 digests already (`--no-approve` records it). The hub keeps 256 media, each at up
to 32 places, registries and paths; past those, the registry stores an upload the hub then
cannot record. The registry may still refuse an upload as it arrives, when two already run or
its store has no room, and the CLI says why and when to try again. The hub mints itself a token for the upload, sub `hub:media`,
write on the prefixes `[<path>/]files/sha256` and `[<path>/]files/win-media` (without
`--under`, `sha256` and `win-media`, as any grant reaches `files/`), for 12 hours at most (and
no longer than `max_job_token_secs`), in the hub's audit log under the registry. The upload,
each edit, approval and removal are audited as the operator's. One upload runs at a time; it
holds back an update of the hub, as other long operations do. It is abandoned when the
registry takes no byte for two minutes, does not answer within ten once it has them all, or
it has not ended within the token's lifetime; the CLI waits up to 12 hours and five minutes.
A file that grows past the size it had when the upload started is refused, not cut; an empty
one is refused. When the registry stored a medium the hub then could not record, the error
names where it is held; uploading it again records it, as it does after an answer lost.

## Resets

`vk-hub nodes reset <id> [--keep-images]`, or the reset button on an operator's node page — which
asks again, on a form of its own, before the reset is issued — drains the node like an update
does, from `ready`, `draining` or `drained` and only with a managed runner or none (`[node]
runner = "none"`), except that the drain is over once the runner has exited — with none, once
every placed job has its result — and no job is waiting for admission or being admitted: a job
supervisor a failed cleanup left running, and the admission it holds, are what a reset is for,
not something it waits on. A job admitted with no supervisor yet is a `prepare` under way, which
the reset does not stop; it waits for that one to exit or hand its job to a supervisor, and
fails, the node left `drained`, if it has done neither within ten minutes. In `maintenance` the
node stops the processes past jobs left: those of its user whose binary is a `vk` (the running
one, the installed one, a release under the node dir, or any file so named), a
`cloud-hypervisor` or a `virtiofsd`, and whose arguments name a path inside one of its job dirs,
whole or as a `--flag=` value — a shell or a `tail` of a job's log is not one of them. Each is
held by a pidfd opened before its `/proc` entry is read and kept only if still alive after, sent
`SIGTERM` through it, and `SIGKILL` if it has not exited ten seconds later; one still alive five
seconds after that fails the reset before cleanup. So does a failure to list `/proc` or read
a required process entry, unless the process has exited or belongs to another user.
When pidfds are unavailable (before Linux 5.3 or under a filter), the node checks the PID's
start time again before signalling. This catches PID reuse unless the new process started
in the same clock tick or took the PID between the check and the signal.
The node then returns each job dir's network lease, removes the job dirs under
`<state_dir>/jobs` and anything else there but its dot-entries, a symlink removed as itself and
never followed, sweeps the host checkouts no job uses and the dead builds' staging dirs (see
*Dead builds* below), and, unless `--keep-images` is given or "Keep cached images" is ticked, evicts
the materialized images under `<state_dir>/{registry,docker,build}` as `vk gc --idle-secs 0` does:
an image still in use stays, and later jobs pull or build the evicted ones again. The build cache's
registry store is never touched. `validating` then runs what an update's trial does — `vk check`'s
gate, `[node] validate`, and a session with the hub within ten minutes — and the node returns to the
state it was in; a node that fails stays `drained`, with the reset `failed` and the reason,
rather than take jobs on a host that does not pass. A reset clears the last update's progress
from the node's report, and a reset and an update exclude each other; a `vk node run` stopped
during either takes it up again at its next start. The command's audit lines name it
`reset, images included`, or `reset, images kept`; before 0.93.1, a reset that kept the images was
audited as plain `reset`.

## Placed jobs on the node

A node speaks protocol versions 1 to 6, but accepts placed jobs only from version 3, under the
[GitLab dispatch](gitlab-dispatch.md) contract. After the steering messages, it sends `held`
as its first job message, listing every reservation and job it holds. The hub needs this
list before placing work.

**One kind of host.** A host runs its own gitlab-runner with the vk executor or takes the jobs
the hub places, never both. `vk node run` looks for a runner of its own when it starts: `[node]
runner = "managed"`, gitlab-runner's systemd unit (as [the CI user check](#running-the-node)
reads it) running a config that runs the vk custom executor, or such a config named by `[node]
runner_config`. A runner it cannot find that way — a unit running as a user of its own without
`--config`, or a user unit — is named by its config in `[node] runner_config`. Finding one, it
logs it once, reports what it found in its report's `placed.runner`, and refuses with `runner`
every new offer and every start without a reservation; a hub that places jobs offers it nothing
and shows why on the node's page and under `vk-hub nodes`. A reservation it held before is
renewed and started on as usual. The check reads unit files and configs, not whether a runner
runs: to move a host over to placed jobs, drain it, remove or mask `gitlab-runner.service`,
unset `[node] runner_config`, set `[node] runner = "none"`, then restart `vk node`; left unset,
the mode is `none` only once no `gitlab-runner` unit or binary is left on the host. A node with
`runner = "none"` refuses to start on a host where it finds one ([Running the
node](#running-the-node)); `vk-hub nodes` notes it `no gitlab-runner, placed jobs only`. The
other way, drain it before installing a runner, so that no placed job runs beside the runner's
until `vk node` restarts and finds it, and set `[node] runner` to `"external"` or `"managed"`:
with `"none"` it refuses to start. A node older than this check reports nothing of it, and the
hub places work on it as before.

**Reservations.** An offer is decided at once against the same admission ledger
(`<state_dir>/admit/`) as executor jobs: memory against `[executor.schedule] mem_budget`, job-dir
disk under `disk_admission`, vCPUs against `[executor.vm] max_cpus` (else `cpus`) per job and
against the node's vCPU budget (`cpu_overcommit`) in all. An offer that would jump waiting
executor jobs or placed jobs waiting beyond their reservation is refused too, as `memory`
(`cpus` without a memory budget, `disk` without either). A granted offer is a ledger entry
`reservation-<id>` the node holds locked, with no job behind it; with no admission on, nothing
is held and every offer that passes the per-job vCPU check is granted. Leases are cut to 600
seconds and run on the node's monotonic clock; an offer of a reservation already held renews it.
A node not `ready`, or with acquisition stopped, refuses offers and starts without a
reservation; so does, as `ceiling`, a node whose placed jobs not finished and reservations held
reach the hub's ceiling, as the node last applied it, and as `concurrency` one whose same count
reaches its own `[executor.schedule] max_concurrency` when that is the smaller. The node reports
that limit as `placed.limit`, and its `image_cache_idle_secs` as `placed.image_cache_idle_secs`.
A quarantined node releases every reservation. Reservations live in memory: a restarted node
holds none, and the hub releases what it thought held.

**Starting a job.** Before answering `accepted`, the node journals the start under
`<state_dir>/node/jobs/<job id>/` (`0700`), with the spec and its secrets in `start.json`
(`0600`). Repeated starts are answered from the journal. The reservation's ledger entry is
renamed to the GitLab job ID and passed to the driver by descriptor, preserving its queue
position and claim. Executor admission then waits only for additional resources and returns
any excess. While it waits, its entry keeps its claim and queue position, so the node refuses
offers that would take its room. It counts the job's guest and its services, while the hub
places and counts the job at its envelope alone: a job whose services take it past its envelope
waits on the node for the difference, at most `wait_timeout_secs`, and one whose guest and
services together pass the node's whole memory or vCPU budget is refused, so a runner whose jobs
run services needs an envelope that covers them. A start without a held reservation is admitted
immediately or refused (`no_reservation` if it named one). The node assigns the lowest free
`CI_CONCURRENT_ID` among its jobs and `CI_CONCURRENT_PROJECT_ID` within the project.

**The driver.** `vk node job <dir>` (hidden) runs each job in a process of its own session,
so a `vk node run` started outside `vk node service` can restart under it; stopping the
service (`KillMode=mixed`) ends the drivers and their VMs with it. The driver computes from
the journal, and runs the executor's own commands with, the environment gitlab-runner gives a
custom executor — every variable as `CUSTOM_ENV_<key>`, a
`JOB_RESPONSE_FILE` without the token, `CI_JOB_SERVICES` built from the spec's services,
`MICROVM_USER` from the image's user, `MICROVM_MEM`/`MICROVM_CPUS` from a `# vk: mem=… cpus=…`
line in a step's script when no variable sets them — so image selection, the host checkout,
services, egress, atop, sizing and history are the executor's, unchanged: `vk gitlab prepare`,
then each guest stage through `vk gitlab run`, then `vk gitlab cleanup`, whose output stays in
the job's `driver.log`. `vk gitlab run` writes the script's exit code to
`BUILD_EXIT_CODE_FILE`, as gitlab-runner's custom executor protocol has it, for a local runner
too.

**Dead builds.** A job killed while it builds or pulls its image — the service stopped, the job
cancelled, the node taken out of its pool — runs no cleanup and leaves the image's staging dir,
`<state_dir>/{registry,build,docker}/…/<name>.tmp`, on the jobs' filesystem, whose free space the hub
places by. Each staging dir is locked by the build that fills it until it is renamed to the
image's name, with an `flock` on the dir and the pull lock of the image it becomes, and the
kernel drops both however that build ends; on a filesystem without `flock` the pull lock alone
holds. The node removes those neither lock holds and in which neither the dir nor an entry
directly in it changed for a minute: when `vk node run` starts, every ten minutes after, at each
`vk gitlab cleanup`, on a reset, and on `vk gc`. It logs, per tier, how many it removed and the
space they held (`vk gc` gives them a row of its summary); it follows no symlink, enters no
mount, and leaves what another user owns, naming such dirs on a reset and the node's first
sweep, and among what `vk gc` kept. The locks are local to the
host, so a `state_dir` must not be shared between hosts. A build or pull stopped with `SIGTERM`
(a cancelled job) while that signal is at its default action removes its staging dir itself
before it exits.

**Idle images.** At startup, every ten minutes and on each `vk gitlab cleanup`, the node
sweeps dead builds' staging dirs and evicts unreferenced built and pulled images under
`<state_dir>/{registry,docker,build}` after `image_cache_idle_secs` (30 minutes by default),
as `vk gc` does. This frees old images even when every job hits the cache.
A job, its VM and its services hold references to their images for as long as
they run; the idle window starts when the last reference is released. One line per tier
reports the number of evicted images and the space they held. At startup and every ten minutes,
the node also sweeps its user's [Windows build cache](windows.md) for entries idle for
`[executor] windows_cache_idle_secs` (7 days by default).

**Images under disk pressure.** An offer short of disk has the node evict the pulled and built
images no job holds on the job dirs' filesystem, least recently used first and regardless of
`image_cache_idle_secs`, until the offer would fit, then decide it again: the node refuses with
`disk` only when eviction cannot free enough. Unreferenced registry chunks go first, and an
image used in the last 10 minutes (or `image_cache_idle_secs`, if shorter) stays. Eviction is
all or nothing: what it cannot cover, it does not start on, and after an eviction that freed
nothing the node tries again only for a shortfall within what it could have freed, or a minute
later. The node evicts with its state lock released, but its session answers one hub message
at a time: the offer's reply and all other traffic on the session, heartbeats included, wait
for the eviction, which waits at most 30 seconds for another eviction under the same state dir
before giving up on this one. An offer names no image, so it can evict the one its job will
pull; a job started without a live reservation evicts the same way, keeping the images its
last run on the node booted. One line reports the images and chunk files evicted and the space
freed. A job admitted on the node evicts the same way while it waits for disk, keeping the
images its last run booted, its services' included. Only a job's own images are kept: past the
grace, one job's admission can evict the images of a job admitted before it that has yet to
resolve them.

**Caches under disk pressure.** Every 30 seconds, the node checks the free space of each
filesystem that holds images, host checkouts or the node user's Windows build cache. The job
directories can be on another filesystem. The default for `[gc] min_free` is 10% of the
filesystem, capped at 20 GiB. Below that free space target, the node removes unused images
first, then host checkouts, then Windows builds. To free space on the affected filesystem,
the node can also remove idle Windows layers on another filesystem that depend on a base
or chunk store on the affected filesystem.

The node keeps entries in use. For each cache, a first pass removes the entries that have
reached the configured idle time. While free space stays below `min_free`, the node halves the
idle time and makes another pass, down to 10 minutes. If the configured idle time is 10 minutes
or less, the node makes only one pass. If the filesystem is still short of space, the node
logs the shortage once and waits 2 minutes after each sweep before trying that filesystem
again. The node still accepts jobs during the wait, so jobs can fill the disk.
Set `min_free = "none"` to disable early cache eviction.

**Stages.** gitlab-runner's order and words: `prepare_executor`, `prepare_script`,
`get_sources` (`GET_SOURCES_ATTEMPTS`), `restore_cache` (`RESTORE_CACHE_ATTEMPTS`),
`download_artifacts` (`ARTIFACT_DOWNLOAD_ATTEMPTS`), each `step_<name>` (under
`RUNNER_SCRIPT_TIMEOUT` when set),
`after_script` (with `CI_JOB_STATUS`, under `RUNNER_AFTER_SCRIPT_TIMEOUT`, the step's own
timeout or five minutes, its failure ignored unless `AFTER_SCRIPT_IGNORE_ERRORS` is false),
`archive_cache` or `archive_cache_on_failure`, `upload_artifacts_on_success` or
`_on_failure`, `cleanup_file_variables`. The guest stages are scripts written as
gitlab-runner's bash shell writes them (`shells/bash.go`, `shells/abstract.go`): every variable
exported, file variables written under `<project dir>.tmp`, `GITLAB_ENV` sourced, each command
echoed then run in an `eval`ed subshell under `errexit` and `pipefail`, `CI_DEBUG_TRACE` as
`xtrace`, POSIX quoting where the guest has no bash. With `[executor] host_checkout` the
sources are the executor's host checkout and `get_sources` runs only the
`pre_get_sources_script` and `post_get_sources_script` hooks, in the guest; without it the
guest clones as gitlab-runner does — `GIT_STRATEGY`, `GIT_DEPTH`, refspecs, `GIT_CHECKOUT`,
`GIT_CLEAN_FLAGS`, `GIT_FETCH_EXTRA_FLAGS`, submodules, LFS — with the job token from a
credential helper, never in a URL or a config. Caches and artifacts are the node's: archived
and unpacked in the guest by `vk-agent archive|extract` over the exec channel, moved by the
node (caches: the node's `[registry]`, with its own credential, as in the contract;
artifacts: GitLab, with the job's and its dependencies' tokens). Each stage is a trace section
when GitLab folds them. The trace ends `Job succeeded` or `ERROR: Job failed: <why>`.

**Output.** The trace is masked as gitlab-runner masks it — masked variables, the job and
dependency tokens and registry passwords, `features.token_mask_prefixes` and gitlab-runner's
default prefixes, sensitive URL parameters — then timestamped as gitlab-runner stamps it
unless the job sets `FF_TIMESTAMPS: "false"`, and cut at `trace.limit_bytes` (4 MiB when 0)
with its notice, into the journal's `output`. A stamp is when the node read the line (its
start, for a line that spans reads), however late the daemon reads it from the hub:
`<RFC 3339 UTC, microseconds> <stream><O|E><' '|'+'>`, stream `00` for the node's own lines
and `vk gitlab prepare`, `01` for `vk gitlab run`, `E` for stderr, `+` for a line continuing
the stream's last one; stamped, each command's stdout and stderr are masked and stamped apart.
The node sends chunks of at most 256 KiB, up to 4 MiB beyond the hub's last ack. After
reconnecting, it waits for each job's ack before resending from that offset. Output is kept
until the hub records the result.

**Cancellation and results.** `cancel` is written to the journal for the driver, which checks
it every fraction of a second: graceful stops the running stage, runs `after_script` when the
steps had started, archives and uploads nothing, and ends the job `canceled`; immediate stops
whatever runs, skips `after_script` and the file-variable cleanup, and cleans up. The job's
timeout ends it the same way, `timeout`. The result is written last, after `vk gitlab
cleanup`, and sent once the hub has acked all of the output, again every 15 seconds until the
hub records it; then the job's directory goes. A job whose driver is gone without a result —
the host stopped under it — ends `interrupted` once the node has run `vk gitlab cleanup` for
it. `vk gitlab cleanup` has five minutes, wherever it runs, before it is stopped. Failure
classes: a step's exit `script` with its exit code; the clone, a dependency download or an
artifact upload `external_dependency`; the executor or the node `system`; an unsupported job
`configuration`. Cache failures are warnings, as with gitlab-runner.

**Not yet.** The `zipzstd` and `tarzstd` artifact formats fail their upload; submodules need
the in-guest checkout; image and service pull failures read as `system`, not `image_pull`;
the spec's registry credentials and image platform, entrypoint and command are not used —
the executor's own image rules apply; a service answers to its first alias only; the
in-guest checkout does not retry through gitlab-runner's worktree clearing; caches need a
remote `[registry]`. `tests/node-job-e2e.sh` runs journaled jobs through `vk node job` in
real microVMs; the session is tested against an in-process hub speaking the version-3
messages, and `tests/gitlab-e2e.sh` runs it against `vk-hub` and GitLab CE end to end.

## Workloads

For the fields reported and their ownership, see the [workload design](fleet-design.md#workloads).

Workload discovery reads existing records:

- the host's VM registry under `<data>/vms/`, checking each state directory's lock and
  pruning stale entries when it can lock their directories;
- the user's VM name index, matched against running VMs' recorded state directories;
- running dev environments' identities, as read by `vk dev list`;
- executor job dirs with a live supervisor, and the `job.json` that `prepare` writes with
  the job's ID, project, name, image, size and page on GitLab;
- the admission ledger's reservations.

A job prepared by an older `vk` has no record and is reported by its job ID alone.

A job the hub placed links its page, `<GitLab>/<project path>/-/jobs/<job ID>`: the project
path and job ID from the runner's account of the job (`JOB_RESPONSE_FILE`), the GitLab from the
URL the runner took it from, which the node's driver passes to `prepare` as `VK_JOB_SERVER_URL`.
A job of the host's own gitlab-runner gets no link: everything that would name its GitLab,
`CI_SERVER_URL` and `CI_JOB_URL`, is a variable the job can set, so a job could point its
link anywhere. It is shown as text.

The name index can include stopped VMs. A stopped dev environment's state dir and any
environment's workspace are left alone, so an idle share stays unmounted when someone lists
the VMs. As in `vk list`, a momentary attempt to lock the state directory can briefly
delay a run starting there. A free lock, a known exit or a replacement run's startup
record rules out the old entry. For older entries without a recorded process start
time, a child may still hold the lock. If the pid now belongs to a newer process,
the workload is reported without that pid.

Compose services are not listed on their own: whether a declared service is up takes a
question to its run's control socket, and what a running one holds is counted in its
primary's figure.

`vk workloads`, plumbing, prints the list as one line of JSON and, with `--watch`, a new line
each time it changes, looking again every `--interval-secs` (2 by default) until stdin closes.
A node's list rides on the report.

One bound, `bound_workloads` in `vk-hub-proto`, applies on the node and again on the hub: at
most 256 entries and 256 KiB, CI jobs first, then the newest of the rest, stopping at the
first that does not fit. Display strings are stripped of control and invisible characters and cut
to 256 characters. An unsafe SSH alias or guest workspace is dropped, as is an invalid VM name.
An entry whose ID is not 16 lowercase hex digits is dropped. A job's page
that is not a plain web URL is dropped too: it must be `https://` or `http://`, with a host,
no userinfo, printable ASCII without quotes, angle brackets, backslashes or backticks, and at
most 256 bytes. Every entry left out is counted, and the hub shows the count.

Each node reports VM memory in the heartbeat, keyed by the ID derived from the VM's
state directory. As in `vk list` and `vk dev list`, the total includes the managing
process, guests, compose services, switch and forwards. It sums `Pss_Anon` and
`Pss_Shmem` from `smaps_rollup`, excluding reclaimable mapped file cache. The `smaps`
fallback can count fork-shared anonymous pages more than once. If neither source is
readable, `VmRSS` includes mapped files too. Measurement walks the page tables of
every process, so it is measured as a VM appears and every `[node] workload_mem_secs`
(`--mem-secs` for `vk workloads`; 30 by default). Between measurements, and while a new
reading stays within a sixteenth of the last, the last figures repeat.

The hub keeps each node's latest list, not its history, in a table apart from the node's row,
written without an fsync since the node resends it every session; the row keeps the count. It
shows the list on the node's page, with when each VM started rather than an uptime, and the
count in the nodes table. `vk-hub workloads [--node ID|HOSTNAME]` lists them; `--node` takes
an ID or a hostname only one node has. A node not connected is marked "not connected; as last
seen at" its last time. When every node's lists together would pass the admin socket's 16 MiB
reply, each is replaced by its count and a pointer to `vk-hub workloads --node <id>`.

A dev environment's entry also names its SSH alias, when it has an SSH setup, and the guest
directory its workspace is at. Nothing acts on a node's workloads; local mode acts on its own
(see [Local mode](#local-mode)).

## Placed jobs

The hub implements its side of [GitLab dispatch](gitlab-dispatch.md).

**API keys.** `vk-hub keys create --name <name> [--pool <pool> …]
[--scope jobs|capacity|metrics] [--max-mem <size>] [--max-cpus <n>] [--max-disk <size>] [--ttl
90d]` prints a key, `vkk_` and 64 hex digits, once; the hub keeps its sha256 only. A key lives at
most 365 days and works until it expires or is revoked. Its name is unique among the keys that
work. Scope `jobs` is the client API but job submission, which only an enrolled relay makes;
`capacity` is `POST /v1/capacity` alone; `metrics` is `GET /v1/metrics` alone ([Metrics](#metrics)).
A key of scope `metrics` alone needs no pool; any other needs at least one. Its pools — `*` for any — and
largest envelope bound every placement it names: anything outside them is 403 `forbidden`. `keys
list` shows each key's name, first 8 characters, scopes, pools, largest envelope, when and by
whom it was created, and whether it works; `keys revoke <name>` revokes the working key of that
name, or, with none working, removes those of that name that no longer do. The hub holds at most
256 keys. No API key submits a GitLab job: only a relay does (below). A hub that bound keys to
GitLab instances, before relays, converts them once at its first start: per instance it still
knows, every project a bound key listed and every project its job history names is approved, and
the bound keys are revoked and removed with their client instances, all audited as `hub`.
Operators also create, revoke and remove keys, and add and remove GitLab instances, on the web
UI's `/keys` and `/gitlab` (see [Web UI](#web-ui)). Creating, revoking and removing are audited;
a key is audited as `key <name>`, and its jobs and reservations are its own: another key's are
404. Revoking a key strands its jobs under way: their client can no longer follow or settle them
with it.

### Metrics

`GET /v1/metrics` on the node listener serves the fleet's metrics in Prometheus' text format
0.0.4, to a request carrying `Authorization: Bearer <key>` with an API key of scope `metrics`. A
missing or unknown key is 401; any other key, or a relay, is 403. Create one with `vk-hub keys
create --name prometheus --scope metrics`, or on the web UI's `/keys`, and scrape the hub as its
nodes reach it:

```yaml
scrape_configs:
  - job_name: vk-hub
    scheme: https
    metrics_path: /v1/metrics
    tls_config: { ca_file: /etc/prometheus/vk-hub-ca.pem }  # if tls_cert is not publicly trusted
    authorization: { credentials_file: /etc/prometheus/vk-hub.key }
    static_configs: [{ targets: ["hub.example.com:8443"] }]
```

A node's series carry its ID as `node`; `vk_node_info{node,hostname}` names it and
`vk_node_pool{node,pool}` lists its pools (one with an empty `pool` for a node in none), to join
on `node` — `… and on(node) vk_node_pool{pool="ci"}` for one pool's nodes. Every enrolled node
has `vk_node_up` (connected and heard from), `vk_node_eligible` (its state and acquisition let
it take placed jobs, connected or not), `vk_node_usage_reporting`, and from its inventory
`vk_node_cpus`, `vk_node_memory_total_bytes` and `vk_node_network_speed_bytes_per_second{interface}`. While its usage counters are current — its latest
came within three heartbeat intervals — it also has the counters of its latest heartbeat, as its
kernel counts them since it booted (a reboot resets them, as Prometheus expects of a counter):
`vk_node_cpu_seconds_total{mode}` (user, nice, system, idle, iowait, irq, softirq, steal; guest
time is in user and nice; a mode's time that goes back, as `iowait` may, stays at its highest
until the next boot), `vk_node_pressure_stall_seconds_total{resource,level}`,
`vk_node_disk_{read,written}_bytes_total`, `vk_node_disk_{reads,writes}_completed_total` and
`vk_node_disk_io_time_seconds_total` by `device` (`major:minor`), and
`vk_node_network_{receive,transmit}_{bytes,packets,drops,errors}_total` by `interface`; and its
gauges `vk_node_memory_available_bytes`, `vk_node_admission_memory_{committed,budget}_bytes`,
`vk_node_admission_vcpus_{committed,budget}` and `vk_node_jobs_{running,waiting}`.

Placement waits are counted since the hub started, which `vk_hub_start_time_seconds` gives, as
the Fleet *Dashboard* counts them, by `lane`, `scope` (`any`, `pools`, `none` or `other`),
`pools` (comma-separated) and `work` (`job` or `request`). The first 32 combinations of lane,
scope and pools keep series of their own; later ones share `lane="other"`:
`vk_placement_wait_seconds_total{reason}` (`memory`, `vcpus`, `disk`, `no_node`, `limit`, `turn`,
`starting` once offered to a node, or `other`), `vk_placement_waits_ended_total{outcome}`
(`placed` or `timed_out`) and `vk_placement_wait_duration_seconds`, a histogram of completed
waits with the *Dashboard*'s classes as buckets. Only hubs with usage history export these
metrics. Job sizing is not exported because its
classes, a project's job on a GitLab, are unbounded.

Registries, GitLab relays and the hub's own host give the same host series under `vk_host_*`,
labelled `component` (`registry`, `relay` or `hub`) and `id` (a registry's or relay's ID, or
`hub`) rather than `node`:
`vk_host_info{component,id,hostname}`, `vk_host_up` (always 1 for the hub),
`vk_host_usage_reporting`, `vk_host_cpus`, `vk_host_memory_{total,available}_bytes`,
`vk_host_network_speed_bytes_per_second`, and the counters above with `vk_host_` for `vk_node_`.

Relay load metrics carry the relay's `id`. Join on `id` with
`vk_host_info{component="relay"}` for the hostname. Inventory supplies `vk_relay_jobs_limit`
(`concurrent`) and `vk_relay_job_requests_limit` (the sum of the runners' `request_concurrency`).
A heartbeat within the node freshness window supplies `vk_relay_jobs_unsettled` and
`vk_relay_job_requests_open`. Open requests include time spent claiming a hub grant before
contacting GitLab. While the heartbeat is fresh, `vk_relay_runners{state}` counts runners in the
latest report (`polling`, `waiting_capacity`, `server_pending`, `unhealthy`, `token_refused`,
`other`). As in the Fleet *Dashboard*'s *Relays* view, `vk_relay_hub_waiting{work}` counts waiting
requests (`request`) and queued jobs (`job`) by requesting relay. `vk_relay_hub_oldest_wait_seconds`
is zero when the relay has no waiting work.

The hub exports its own health under `vk_hub_*`. Counters start at hub startup.

- `vk_hub_process_cpu_seconds_total` and `vk_hub_process_resident_memory_bytes` report process
  CPU time and resident memory. `vk_hub_process_memory_limit_bytes` reports the lowest visible
  memory limit set by the hub's cgroup or an ancestor, if any.
- `vk_hub_database_size_bytes{database}` reports file sizes for `state` and `history`.
  `vk_hub_state_filesystem_{free,size}_bytes` report available and total space on the
  filesystem holding `data_dir`.
- `vk_hub_sessions{kind}` counts `node`, `registry` and `relay` sessions.
- `vk_hub_permits_in_use`, `vk_hub_permits_limit` and `vk_hub_permits_refused_total` report
  occupancy, capacity and refusals for each `pool` (`pre_auth`, `handshakes`, `downloads`,
  `client_connections`, `client_requests`).
- `vk_hub_api_request_duration_seconds{route}` records admitted client API request durations
  in a histogram. `vk_hub_api_server_errors_total{route}` counts their 5xx responses. Route
  classes are `reservations`, `jobs`, `long_poll` for requests that ask to wait, `metrics`
  and `other`. `vk_hub_scheduler_pass_duration_seconds` records placement durations in a histogram.
- `vk_hub_history_write_lag_seconds` measures time since the oldest pending minute was queued.
  `vk_hub_history_queued_minutes` and `vk_hub_history_dropped_minutes_total` report queue depth
  and drops. These metrics remain readable while a history write is stalled.

A scrape reads the nodes' rows and what the hub holds in memory, never the usage history.

The Fleet *Dashboard* links a Grafana dashboard (`/dashboard/grafana-dashboard.json`, also
`vk-hub/grafana/fleet-dashboard.json` in the source) charting these metrics as the page charts
the history: the fleet's CPUs online, taking placed jobs and busy, memory, committed memory and
vCPUs against their budgets, coverage, placement waits by reason, the wait p95 and waits by lane,
and each node's CPU, memory, pressure, disk and network. Collapsed rows chart registries, the
hub's health and GitLab relays. Relay panels chart host usage, unsettled jobs and open requests
against their limits, waiting work, the longest hub wait and counts of unhealthy and token-refused
runners.
The Hub row compares process CPU and memory with the host and shows state file sizes, free
space, peer sessions, permit pool use and refusals, client API request rate, p95 latency and
server errors, placement times and history writer health. Import it into Grafana, then pick the
Prometheus *Data source* on the dashboard. All panels use the selected *Scrape job* and
*Instance*, defaulting to the first job and its first instance. If several targets share
that pair, the panels include series from all of them. *Pool* filters fleet and node
charts and limits placement waits to work assigned to the pool. *Node*, *Registry* and *Relay*
filter their respective charts. The Hub row uses only the data source, job and instance.

**GitLab relays.** `vk-gitlab` enrolls with the hub as a relay, with `vk-gitlab join`
([design](gitlab-relay-enrollment.md)). `vk-hub token create --kind
gitlab` issues a token only a relay's enrollment, at `POST /v1/gitlab/enroll`, spends; the
relay's key is pinned in a table of its own, so no node or registry is taken for a relay. Its
session, at `/v1/gitlab/session`, opens with the handshake every peer shares, then carries its
inventory (version, hostname, system ID, `concurrent`, its GitLab server's URL, certificate key
digest and version, and per runner its name, GitLab ID, placement, `limit` and whether `verify`
passed), heartbeats and runner states, all stored. The first inventory binds the relay to its
server's URL, normalized as `vk-hub gitlabs` compares them, audited; the hub answers with the
server's status — `approved` under the name of the instance at that URL, else `pending` — and
again whenever an operator changes it. A relay that later reports another URL stays bound and is
told `rebound`; one reporting no printable http(s) URL of at most 256 characters is refused. `vk-hub gitlabs pending` lists the
servers relays report that no instance has, with the digest to check and the relays that report
them; `vk-hub gitlabs approve <url> --name <name>` (or `gitlabs add`) approves one, and its relays
hear it at once. `vk-hub gitlabs reject <url>` refuses a server instead: it is no longer listed
as pending, its relays are told `rejected`, and `approve` still approves it later; `gitlabs
forget <url>` drops the rejection, so a server a relay still reports is pending again. `gitlabs
remove` is refused while a relay is bound to the instance, and forgets its projects. Projects are
approved per instance: `vk-hub gitlabs projects [list] [<instance>] [--pending]` lists them with
their state, path, first refused job and how many were refused, `gitlabs projects approve|reject
<instance> <id>[:<path>] …` decides on them, pending or not, and `gitlabs projects forget
<instance> <id> …` forgets them; `gitlabs pending` lists the pending projects under the servers.
Every rejection, approval and forget is audited. `vk-hub
relays` lists the relays — reach, version, server, runners, last seen — `relays show <id>` adds
its server and runners, and `relays remove <id>` unpins its key and ends its session, audited.

**A relay on the client API.** A relay carries no API key. At protocol 5 it holds one HTTP/2
connection to the hub, under the private ALPN ID `vk-relay/1` (a plaintext listener tells it
by HTTP/2's preface): its session is a WebSocket over the extended `CONNECT` on it, and the
session's handshake, signed over the connection's TLS exporter with the pinned key,
authenticates the relay's requests on it, which are unsigned. Before the session the
connection serves that `CONNECT` alone, bounded as an HTTP/1.1 handshake is; after it, that
relay's client API requests alone, while the session is current, refusing `wait` with 400
`invalid` and anything else with 403 `forbidden`; once the session ends, nothing (503
`unavailable`), and it closes. The session tells the relay when its tickets and jobs change,
and the relay fetches them. A relay at 2 to 4 signs each request on HTTP/1.1 instead:
`vk-relay` names it, `vk-time` the time and `vk-signature` an ed25519 signature over
`vk_hub_proto::client::client_request_message` — its ID, the method, path and query, the
body's SHA-256, the time and the TLS connection's exporter. The hub checks the relay is
enrolled and the time within 5 minutes of its clock before reading the body, and the signature
once it has; anything wrong is 401 `unauthorized`. A relay has the whole client API
but hellos, holds no pool or envelope ceiling, and owns its jobs and reservations, audited as
`relay <id>`. Only a relay submits GitLab jobs; an API key's are 403 `forbidden`. **The approval
gate** lets a relay's new job through only when the job's `server_url` is its bound server's,
that server is approved and not reported as another, and the job's project, by ID, is approved
for its instance: the job is recorded under the instance's name, which its egress rules and
registry token key on. A job of a project not known makes it pending, audited under the relay,
and is refused 403 `approval_pending`, as is a job of a pending server; a rejected project's or
server's, 403 `project_rejected`; each counts on the project. A path seen on a job replaces the
one recorded. A submission whose `request_id` was seen is answered as it was first — the job, or
the refusal — before the gate, so a retry counts once and a relay recovering an accepted job is
not refused by a later rejection; queued and running jobs stay as they are.

**Pools.** `vk-hub nodes pools <id> <pool,…|none>`, or an operator on the node's web page,
sets the pools a node is in, at most 256, audited and logged; both warn of runner lanes left
without a node. `vk-hub nodes` lists each node's pools in its POOLS column.

**The client API** is served on the node listener under `/v1/capacity`, `/v1/reservations`,
`/v1/jobs` and `/v1/metrics`, over HTTP/1.1, and over a relay's HTTP/2 connection. The key, a relay's signed
time, or its connection's session is checked before the body is read. A body is at most
64 KiB, a job submission 576 KiB, its spec 512 KiB (413 `too_large`), and has 30 seconds to
arrive. A connection counts among the 256 unauthenticated ones until a key checks, or a relay's
session is up on it. Then an HTTP/1.1 one counts among 1024 client connections shared by every
key, and the hub serves at most 4096 client requests at once; past either a request is answered
503 `unavailable`. A relay's HTTP/2 connection carries up to 512 requests at once. A running
job of a relay at 2 to 4 keeps two requests, its view's long poll and its output's: two
connections. The hub raises its soft descriptor limit to the hard limit, at most 1M, at startup
to hold them, and warns when that stays below what its connection caps add up to. An HTTP/1.1
client connection closes when idle for 10 seconds between requests, and after 10 minutes
finishes the requests it serves, within 2 more, then closes; a relay's HTTP/2 connection lasts
as long as its session. Long polls hold at most 60 seconds. A `request_id` makes a create idempotent for a day, kept in the
database: for a reservation, the grant only, so a request that got no reservation is tried
afresh; for a job, the job or the gate's refusal.

**Placement.** A node takes placed work while its session is at version 3 and has sent its
`held`, it is connected, its runner's lane selects it or one of its pools (an API key's job, in
the pool the job names, which may be a node's `#node#<node ID>`, and among its lane's selection
if any),
reports itself ready and has at least the CPUs the envelope asks, does not report a
gitlab-runner of its own ([one kind of host](#placed-jobs-on-the-node)), and while it holds less
placed work than its cap: the smaller of the ceiling the operator set it and the node's own
`max_concurrency`, if either is set — read, from a node older than reporting it, from its
runner's concurrency report.
Its room is the smaller of its last heartbeat's admission budget less committed memory and its
memory available less 15 % of its inventory's `MemTotal` — either alone when the node reports
only one, memory available whole with no `MemTotal` — its vCPU budget less the vCPUs committed,
where it reports a budget, and the job filesystem's most free space, less what
the hub asked of it since: unanswered offers, unanswered starts without reservations, and
reservations and jobs accepted after that heartbeat. Jobs on reservations use the reservation's
acceptance time. Nodes reuse the last admission reading while the ledger is busy. Heartbeats
report its age so the hub can date the reading back by that much. `fits` is the sum of each node's room
in envelopes, at most 1024 a node, and at most what its cap leaves.

**The ceiling.** The hub counts offered reservations that have not been refused, unfinished jobs
sent to the node (including those recovered from its database after a restart), and jobs
reported in `held` that the hub has ended or never knew, until their results arrive. A job on a
reservation counts once: as the reservation until sent, then as the job. The node counts
unfinished placed jobs and held reservations against its applied ceiling and its own limit. It
refuses excess offers or starts without a reservation as `ceiling` or `concurrency`,
preventing overshoot if the hub undercounts. Starts on held reservations and renewals still
proceed. The hub uses its desired
ceiling; the node uses its last applied ceiling, so it may refuse `ceiling` after a raise until
it applies the change. Lowering the ceiling cancels nothing: running jobs continue, and new work
resumes when the count falls below it. A node running its own gitlab-runner, whose `concurrent`
the ceiling bounds, takes no placed jobs, so nothing else runs beside them.

**Order.** Offers and starts go to the least loaded node first, then the one with the most
room, then by node ID. A node's load is the largest of three ratios: its placed work against
that work plus its room; the vCPUs of its placed work (reservations offered and not refused,
jobs sent and not finished) per CPU; and its last heartbeat's 1-minute load average per CPU,
left out for a node that sends none. With two nodes of 25 and 22 envelopes free, sequential
work goes to each in turn rather than all to the first, and a busy host — by its own load or
by what the hub put on it — takes new work last. Spreading keeps concurrent builds, and the
pulls and pushes they put on a shared registry, off any one host, and loses less with a node.
Each node stays bounded by its memory, disk and cap as above; `fits` does not depend on this order.
While a [rollout](#rollouts) runs, the hub adds 0.25 to the load of pending or updating
nodes when ranking candidates. If a pending node's load is exactly 0.25 below an updated
node's, they tie. The node with more room wins, then the one with the lower ID. All
candidates remain eligible. The hub drops the adjustment when the rollout pauses or ends.

**Image affinity.** A job whose image, or a service's, its node builds from the job's checkout
(`dockerfile:` or `compose:`) has an image key: its GitLab, its project path and those image
references. The hub remembers when each node last ran a job of each key — while it ran and when it
finished — and counts the node as still holding the image for the node's
`placed.image_cache_idle_secs` (30 minutes for a node that does not report it, a day at most).
Such a job goes first to the first node, in the order above, that still holds its image, has
room within every cap above, has not refused it, and is lightly loaded. A node's load here is
its heartbeat's 1-minute load average plus the vCPUs of the jobs the hub sent it that the
average may not show yet — not accepted, or accepted within the last 60 seconds — per CPU.
The node is lightly loaded when its load with this job's vCPUs added stays below
`image_affinity_max_load` in `hub.toml` (0 to 2, default `0.7`; `0` turns affinity off), and
its load without them is at most `image_affinity_max_extra_load` (0 to 1, default `0.25`)
above the lowest such load among candidates. A node that sends no load average is never
preferred, nor counted for the lowest. A job submitted on a reservation whose node does not
hold the image starts on such a node instead, without a reservation, and its reservation is
released at once; on a refusal it is placed as any job without one. Busier nodes, or none
holding the image, leave the order above unchanged. Reservations are offered before the job is
known, so they follow the order above alone. On restart, the hub restores image usage from
the newest `job_history` records whose specs remain: jobs finished within a day and jobs still
running. Running jobs count as using their image at the restart.

An offer unanswered after 5 seconds is abandoned, and released if the node accepts it later. When
every node with room has refused, the hub pauses 2 seconds and asks again until the request's
`wait_secs`, then answers 503 `no_capacity` with `retry_after_secs` 5. Leases are 1–600 seconds. A
renew waits 10 seconds for the node's answer (then 503 `unavailable`). A node's reservations end
with its session, or when a new session of the node replaces it: renewing one is then 410
`reservation_gone`, and its next `held` gets each released.

**Jobs.** A submission stores the job record, redacted spec and `request_id` in one durable
transaction; the full spec stays in memory until a node accepts the job. The hub holds
at most 4096 jobs not finished; past that a submission is answered 503 `unavailable` with
`retry_after_secs` 5. A placement loop, woken by every change and every second, sends each
queued job to its reservation's node while that reservation holds, else to the least loaded
node — but for [image affinity](#placed-jobs), which may move it off its reservation. A
refused start sends the job elsewhere, gives a reservation it named back, and asks
a node that refused again only after 2 seconds; a start whose answer is lost with its session
waits for the node's `held`, which either names the job — accepted — or not, when the job is
placed again. A queued job is ended `no_capacity` when it cannot be placed by its
`place_within_secs` (at most a day), and `canceled` at once when its producer cancels it; a
reservation it named goes back to its node. A cancel mode the hub does not know is `immediate`.
Every change of state is written durably. The audit log records who did what: a submission,
a cancel, a refusal, a job the hub ended (`lost`, `no_capacity`), a job its node failed with a
`system` or `image_pull` failure, and reservations that ended other than by a release or a job
taking them over, or with a node's session; the job's record holds where it ran, its result
and its times.

**Output** is kept in `<data_dir>/jobs/<id>.out`, written at the chunk's offset and synced — the
directory too, for a file's first bytes — before the node is acked. A chunk overlapping what is
held is trimmed; one past it ends the node's session as a protocol error. Past the job's trace
limit and 64 KiB more, or past 64 MiB whatever the limit, output is acked and dropped. A read
answers at most 1 MiB. Settling a finished job deletes its output and keeps its record. A job
never settled loses its output 30 days after it finished, and reading it is then 404 as for a
settled job; every job loses its redacted spec 30 days after it was settled or finished.

**Failed jobs' output.** Settling a job that failed — any failure but a cancel: a script
failure, a timeout, a system failure, `no_capacity`, `lost`… — first keeps the end of its output
with its record, so why it failed stays readable once the node's job dir is gone and when
GitLab's trace was cut or is out of the reader's reach: the last `kept_failure_output` bytes
(`256K` by default; `K`, `M` or `G`, at most `4M`; `"0"` keeps none), from the first line that
starts in them. It is the output as the hub stored it, masked by the node before it was sent;
the hub masks nothing more, and every signed-in session of the web UI, a viewer's included, can
read it. The kept output lives exactly as long as the record: the 30 days that expire an
unsettled job's output do not touch it, and it goes when the history drops the record. A failed
job its producer never settles keeps none: its output goes with those 30 days. Before it is
settled, a job's page reads its stored output (see [Web UI](#web-ui)). Kept output is stored
compressed (zstd), so the database holds roughly `job_history` × `kept_failure_output` of it —
24 GiB at the defaults (100,000 jobs × 256 KiB), were every job to fail with output that does
not compress; CI logs compress about 8 times, to some 3 GiB. It holds more between the hourly
trims, or for tails kept before `kept_failure_output` was lowered, and its file does not shrink
when they go.

**Other jobs' output.** Settling a successful or canceled job retains its output tail the same
way, but in a cache with a total size limit. Each tail holds up to `kept_output` bytes of
output (`1M` by default, at most `4M`), capped by `kept_output_total` (`1G` by default, at most
`64G`). Setting either to `"0"` keeps none. `kept_output_total` counts the tails as stored,
compressed: at the 8 times CI logs compress, the default 1 GiB holds about 8 GiB of output. The
cache evicts the oldest retained tails until a new tail fits within `kept_output_total`. Failed
jobs' retained output is exempt from this limit and eviction. Pruning a job's history record
also removes its cached tail. Lowering the total while the hub is stopped causes eviction to the
new limit at startup.
At every start the hub rebuilds the cache's index and count from the ends the database holds,
so a database an older hub wrote to is consistent again. The database grows by up to
`kept_output_total` (1 GiB by default) on top of the failed jobs' kept output, and its file does
not shrink when an end is evicted or the total lowered.

**Compressed storage.** Redacted specs use a zstd dictionary trained on the newest 1,000 specs
(at most 16 MiB) once history holds 500, then retrained every 5,000 submissions. A spec of a few
dozen kilobytes takes about one kilobyte. Each spec names its dictionary, so older specs remain
readable after retraining. Unreferenced dictionaries are dropped, except the newest.
After an upgrade, legacy kept output and specs are compressed in the background: a few
megabytes of output or a few hundred specs per write. Output counts at its stored size until
then. redb reuses freed pages, but the file does not shrink.

**History.** The hub keeps the records of the newest `job_history` jobs (100,000 by default, 1
to 1,000,000), in submission order. An operator can set that count on the Jobs page, audited; it
is kept in the database, applies at once and wins over `job_history` until cleared there, when
`job_history` applies again, or the default if `hub.toml` sets none: the page names which. Once
an hour, and as soon as the count is set, the oldest finished jobs past that count go if they
were settled or are past those 30 days, at most 1,000 per write, write after write until the
history fits; a job not finished, or finished and not yet settled, stays however old. A hub
upgraded from a release that kept 10,000 by default, and that sets no `job_history`, keeps ten
times as many: its database can grow about tenfold. Retrying the create of a job gone from the
history answers 410 `not_found`. A record says when the job was submitted, when a node accepted
it and when it ended, how it ended, and what the node reported it used (see
[Result](gitlab-dispatch.md#hub--node-protocol-version-3)): wall-clock time, CPU time and peak
memory of its VM, and the guest's vCPUs and memory. Records with no place in the order — from a
hub before the history, or one run since — join its newest end, by when they were submitted,
when the hub opens its database.

**Lost nodes.** A node holding a job, unreachable — 3 missed heartbeats — for
`job_lost_after_secs` (300 by default, 1 to 86400), loses the job: it ends `lost`, which
`vk-gitlab` reports as `runner_system_failure`. When the node comes back and names the job in
its `held`, the hub cancels it `immediate`, acks and drops what output it still sends, and
answers its result with `recorded` without changing the job's.

**Hub restarts.** Records and output survive; output whose job is gone from the history, settled
or past its 30 days is deleted. Queued or starting jobs end `lost`; running jobs continue, with
nodes resending output from the end of the stored file.

`vk-hub jobs [--limit 50] [--events]` lists the latest jobs: ID, key, pool, state or how it
ended, node, output length, age, how long it ran (or has been running), its VM's peak memory,
the events it reported (EVENTS: each kind and how many times, `virtio-fs stall ×2`), and what
the job is. `--events` lists only jobs that reported events; a `vk-hub serve` older than the
command ignores it and lists every job. A job's events are what its node saw go wrong on the
machine while it ran, beside why it failed: today a virtio-fs stall the VMM detected and
retried, counted in the VMM's stall warnings. `vk-hub jobs show <id>` prints one job's record,
one field per line: outcome, exit code, node message, GitLab page, node, pool, key,
submission/start/finish/settlement times, run time, VM size and resource usage, then an
`event` line for each event with its first occurrence whole. For a job that ran on a node, a
`network` line sums up its egress report, so far while it runs (or says reporting is
unavailable), then `refused`, `blocked` and `would block` lines, at most 10 of each, give each
one's deciding layer and the setting to check, and a `coverage` line per phase says whether the
node recorded everything and the bytes it forwarded. It also prints the end of a finished job's
output the hub kept, or before it is settled as much as settling would keep, made readable as in
the web UI (below), so the job's escape sequences never reach the terminal.
The web UI's jobs page shows the whole history to viewers and operators alike (see
[Web UI](#web-ui)).

## Egress rules

The hub's side of [Job egress from the hub](fleet-design.md#job-egress-from-the-hub)'s rules.
Rules are managed from the CLI, and on the Egress page's Rules tab ([Web UI](#web-ui)).

**Rules.** `vk-hub egress [list]` lists the rules, `show <name>` one, each with its subject,
mode, version and per-phase choice:

```text
egress wab  gitlab gl, projects wab/**, protected  (enforce, version 3)
  run    names [corp.example.com], ips [10.10.140.49/32]
  build  names [debian.org, crates.io, pypi.org], ips []
```

`vk-hub egress set <name> [--subject TERMS] [--run unrestricted|none] [--run-name SUFFIX]…
[--run-ip CIDR]… [--build unrestricted|none] [--build-name SUFFIX]… [--build-ip CIDR]… [--mode
enforce|dry-run]` adds a rule or changes one, keeping what it is not given. A phase is
`unrestricted`, `none`, or the destinations listed, an unlisted dimension then allowing none;
a new rule chooses both, and starts in dry-run unless `--mode` says otherwise. `mode <name>
enforce|dry-run` changes the mode alone, `delete <name>` removes a rule. A subject is a
[namespace](registry-hub.md#namespaces)'s, comma-separated terms among `*`, `gitlab <name>`,
`projects <glob>`, `project-id <n>`, `ref <glob>`, `protected` and `unprotected`, but `own
project` and `own pipeline`; `projects` and `project-id` need `gitlab`, and `ref` needs
`protected`. Entries are checked as a node checks its `[egress]` lists: a DNS suffix, which
also allows every host under it, or an IPv4 CIDR, a bare address for `/32`, optionally
`CIDR:port`; at most 256 per list, 253 bytes each, none twice. The hub holds at most 128
rules. `default` is reserved for the Fallback: it takes no subject, and its mode is chosen when
it is added. Every change is audited as the person's, and moves the rules' generation on.

**Resolution.** `vk-hub egress resolve [--gitlab NAME --project PATH --project-id N] [--ref
REF] [--protected]` prints, as JSON, the layer a placed job of those claims gets from the rules
now, as its start would carry it, and fails when that layer is past the bounds a start may
carry, as such a job would fail. The enforced rules selecting the job add up, per phase and
dimension: an unrestricted phase absorbs the rest, lists join without repeats. With none, the
Fallback applies if enforced; without it, both phases allow nothing. A dry-run rule selects
nothing: each one that would select the job comes as the layer the job would have were it
enforced, the enforced rules and it added up, the Fallback dropped; a dry-run Fallback comes so
when no enforced rule selects the job. A job's claims are its project's ID and path, ref and
protection, under the GitLab instance its relay is bound to, whose approval gate checked the
project at submission; `resolve` without `--gitlab` gets the Fallback alone.

**`[jobs] egress_rules = true`** in `hub.toml` turns the rules on; off, as by default, the hub
sends no layer and the rules restrict nothing. On, placement resolves each job's layer from the
rules as they stand and sends it in the job's start; one that does not fit a start — more than
32 rules, more than 256 entries in a list, past 256 KiB — fails the job `configuration`,
saying why. Only a node announcing `egress_rules` in its inventory has room for placed jobs,
reservations included; `vk-hub nodes` and the node's page say why another takes none. A job's
record keeps the rules it was resolved under, with the rules' generation: its page and `vk-hub
jobs show` name them. `vk-hub egress list` and the hub's start warn of rules that restrict
nothing, and of rules on with no enforced Fallback.

**`[jobs] require_job_build_cache = true`** restricts placement to nodes announcing
`job_build_cache`: they build with the cache under the job's `ci-build` prefix and token,
or with caching off, and never lend guests their own registry credential ([build
caches](build-cache-design.md)). The default is off: older nodes still take jobs and use
their shared build cache. `vk-hub nodes` and the node's page explain why a node takes no
jobs. Enabling it before upgrading the nodes stops all placement.

**The Fallback for gitlab-runner jobs.** With rules on, the hub sets a node's desired state's
`egress` to the layer of a job with no claims — the Fallback's alone — if the node announces
`egress_fallback`, and to none otherwise: when the node reports what it enforces, when the
Fallback changes, and at the hub's start, which also lifts it once rules are turned off. Each
change takes the next generation and is audited as the hub's. The node keeps what it applied
across hub outages; a job its gitlab-runner runs takes it at prepare and keeps it to its end.

## Web UI

`ui_addr` in `hub.toml` turns the listener on, with its own `ui_tls_cert` and `ui_tls_key` or
the node listener's pair, plain HTTP only on loopback, and TLS 1.3 only. The TLS handshake, a
request's headers and a form's body each have 10 seconds; a release's upload has limits of its
own (see below). `ui_url` is the address browsers reach it at: sign-in links start with it, and
a state-changing request's `Origin` must be it. It defaults to `http(s)://<ui_addr>`, and is
required when `ui_addr` binds an unspecified address. It is `https` whenever the listener has
TLS, and `http` only for `localhost`, `127.0.0.0/8` or `[::1]`. It is normalized as a browser
writes an origin: lowercase, no path, no default port, IPv6 in canonical form; an IPv4-mapped
IPv6 address and a numeric host that is not a dotted quad are refused. `ui_url`, `ui_tls_cert`
or `ui_tls_key` without `ui_addr` is an error. An `[oidc]` table adds sign-in through an OIDC
provider (see [Signing in](#signing-in)).

The UI's top bar has six sections, each opening on its first tab, the current section's tabs in a
row below: *Fleet* (*Dashboard*, with *Compute* for node usage, *Storage* for registry usage
and *Hub* for hub health over time; *Compute*, the nodes table, at
`/nodes`; *Storage*, the registries; *Updates*, releases
and the versions running; *Media*, install media; *Rollouts*, every rollout; *Settings*, the
hub's settings for its nodes), *GitLab* (*Overview*, the servers and
relays, then a tab per server), *Lanes*, *Jobs*, *Egress*, and *Administration* (*API keys*,
*Users* for operators, *Audit*, *Hub*).
A section's link counts what waits in its tabs, each tab its own. Connections' former
addresses, `/clients[?tab=other]`, `/clients/capacity`, `/clients/tenants/<name>` and
`/clients/projects/<instance>/<ID>`, redirect to their pages, as do `/capacity` and
`/capacity/tenants/<name>` to *Lanes* and `/relays` to `/gitlab#adapters`. Both `/utilization`
and `/utilization/grafana-dashboard.json` redirect to their counterparts under `/dashboard`, and
`/registries?tab=dashboard[&range=…]` redirects to the *Storage* view. The fleet UI root `/`
redirects to `/dashboard`.

A button or form the pages post through htmx that the hub does not answer — the connection
refused or cut while the hub restarts or hands over to a release, or a 502, 503 or 504 from a
proxy in front of it — says so in the page's status line and is sent again, the same fields,
after 1, 2, 4, then every 8 seconds, for a minute; then a button, or the next click, sends it
again. Posts are sent in the order they were made, one at a time: while one waits, a post made
meanwhile waits behind it. A post is sent again only when no answer came, so the hub may have
taken the first: each of those posts sets a state, issues a node command again (a reboot or
reset sent twice may run twice), starts what is refused while under way, or answers a
confirmation, which the hub takes once and says so the second time. A second copy may then be
told what the first did, such as a project approved already. Plain form posts, such as a
release's upload, are left to the browser.

The UI serves the nodes table with the columns of `vk-hub nodes`; each node's inventory,
heartbeat and workloads; the job history (`/jobs`, below); the GitLab servers, and the API keys
and the clients using them (`/gitlab` and `/keys`, below); and the audit log (`/audit`, 100 lines a
page; the hub keeps the newest 100,000 rows), where an event drops the actor its who column shows
and names each known node or registry, linked to its page. The log leaves jobs out unless asked:
its filter, a query string so each view is a link, takes a category (`category=people` for
what people did on the admin socket or in the UI, `system` for the hub, nodes, registries,
rollouts and enrollments, `jobs` for what API keys submitted and canceled and what the hub did
with their jobs and reservations, `all`; none for everything but jobs), a node or registry
(`node=`), whom (`who=`: `uid <n>`, a key, `hub`, every rollout as `rollout`, every
enrollment as `peer`, a link's session, or an OIDC identity, whose every session it gathers;
picked among the 200 who acted last) and a text (`q=`, ignoring
ASCII case). The actor in a line links to the same view narrowed to them. A page reads at most
20,000 lines back, then says so and links to the next stretch. A node's page shows
what the hub asks of
it beside what it reports — its state, acquisition, runner (`none: placed jobs only` for a node
with none), concurrency, drain progress and what it cannot carry out — and its 20 latest
commands with their outcomes; its admitted vCPUs against their budget; each setting the hub may
set with its value and where it comes from — its config file, the hub, autodetected from the
host, or a fixed default — and
the hub's it refused; and, under *Updates*, where it stands against the target release and the
release keys it checks updates against, where they come from and whether it requires a
signature, flagged when it has keys but does not. It opens with a steering panel describing the current state in
plain language, grouped into *Job intake* — whether the node takes new jobs, the hub's
concurrency ceiling and the node's current effective limit, and on a hub that places jobs, for a
node at protocol version 3 or later, the jobs the hub has placed on it against that ceiling or
the node's own limit, whichever is smaller (`Placed by the hub: 3 of 4`), or why it takes none
when it runs its own gitlab-runner; *Maintenance* — in service, draining, drained, under
maintenance, checking itself or quarantined; and an operator-only *Danger zone*. Operators see
applicable actions with short explanations: pause intake or resume it, set the limit or remove
it, drain from ready or during maintenance (the node stays drained once it ends), undrain while
draining or drained, quarantine unless quarantined, release only then, reset from ready,
draining or drained; no reset when the runner is external; everything while the node has
reported nothing; removal is available in every state. These admin-socket operations —
ceiling set or lifted, acquisition stopped or resumed, drain, undrain, quarantine, release,
reset and node removal — post to `/node/<id>/action`, which refuses inapplicable actions.
A reset or removal requires confirmation from the same session, once and within ten minutes,
as local mode's stops do. Removal redirects to the nodes list. The panel is part of the node's
live fragment, rendered for an operator's stream with that session's CSRF token, so what it
offers follows the node; the limit's number field is kept through updates (`hx-preserve`). Each
action other than removal returns a status line through htmx, and every action also works as a
plain form. Monitoring-only nodes
are marked, offer no actions and reject steering posts. Viewers see where the node stands and no
actions. A node's *Usage* tab (`/node/<id>?tab=usage`, live over
`/events/node/<id>?tab=usage`) charts its last hour: CPU busy, steal and CPU pressure stall;
memory in use against admitted memory and its budget; read and write throughput of each disk
backing job storage or the state, image, data or cache directories, excluding tmpfs.
Each disk chart shows the latest operations per second and busy share. The tab also shows
traffic on each device-backed NIC, its latest link speed if known and any current drops or
errors, plus the number of running and waiting jobs. The hub derives rates from cumulative
heartbeat counters using the node's clock. The hour is kept in memory only, so a restarted
hub starts with an empty one. A reboot or a gap over three heartbeat intervals breaks all chart lines.
A counter that goes backwards interrupts only the affected rate
lines; a node whose `vk` predates this reports none. Each chart reads its throughput in the unit
its highest value suits, and the memory total and link speeds are those the node's inventory
gave when each sample was taken. The tab's 24h, 7d, 30d and 1y ranges (`&range=24h`, `7d`,
`30d`, `1y`) chart the history the hub keeps in `<data_dir>/usage.db`: per minute for two days,
per quarter hour for 30 days and per six hours for two years, a removed node's included. Each
point is the mean of a few minutes to 18 hours, at most one per unit across the chart, beside
the busiest minute, the most memory in use and the most jobs waiting; disk and NIC charts note
the busiest minute and the drops and errors over the range, and 30d gives the p95 of the
quarter-hour CPU means. A period with nothing recorded is a gap. 

A registry's *Usage* tab (`/registry/<id>?tab=usage`) shows the same host charts and omits
job charts. Each relay on *GitLab* links to the same charts at `/relay/<id>[?range=…]`, live
at `/events/relay/<id>?tab=usage[&range=…]`. The disk chart shows I/O for the device holding
the relay's state directory. A v0.122 relay omits host usage, and a v0.122 hub ignores it.

Administration → *Hub* (`/hub[?range=…]`, live over `/events/hub?tab=usage[&range=…]`)
charts the hub host. Every heartbeat interval, `vk-hub serve` samples host counters, including
I/O for the disk holding `data_dir`. As with nodes, the last hour comes from memory and longer
ranges come from usage history.

Fleet → *Dashboard* opens on *Compute*. Use the top toolbar to choose the view and time range.
Use `view=storage`, `view=relays` or `view=hub` to
select *Storage*, *Relays* or *Hub*. Switching views keeps the range. *Compute* (`/dashboard[?range=…&pool=…]`) updates live over
`/events/dashboard` with the same query. *All nodes* and each pool have a menu of their nodes.
Each node leads to its *Usage* tab over the same range. A pool turns red when one of its nodes is
unreachable or quarantined, and orange when one is draining, drained or full. The menu shows the
reason beside each of these nodes. A node is full in any of these cases: less than a tenth of the
memory or vCPUs that its jobs may use is left, less than a twentieth of its job storage is free,
it has reached its job limit, or jobs on it are waiting for room. A node being updated or reset
shows `draining` while its running jobs finish, and its pools are orange. It then shows
`maintenance` or `validating`, and does not colour its pools. The update restarts the node, which
disconnects it from the hub: a node disconnected in one of these two states shows as unreachable
only after the hub has not heard from it for 10 minutes. After a restart of the hub, a node that
has not reconnected shows `reconnecting` for up to 2 minutes, and does not colour its pools. If the
node last reported that it was draining, drained, quarantined, in maintenance or validating, the
menu shows that state instead, with its usual colour. In all other cases, a disconnected node shows
as unreachable at once. For the fleet or one pool, *Compute* charts reporting coverage
as a share of enrolled node-time. The CPU, memory, disk I/O, network throughput and node job
charts also show coverage for the selected range. CPU utilization is the share of reported CPU time spent busy, so a node
weighs as much as its CPUs. For the fleet or selected pool, the dashboard shows mean reserved
vCPUs per core over the time both reservations and cores were reported. For current pool members (all nodes in the fleet view), it
divides the sum of the latest reported job vCPU budgets set by `cpu_overcommit` by the sum of
inventory cores on nodes with both figures. If only some known cores have a budget, it shows
how many are covered. The dashboard compares committed memory with its budget only while the
budget was known. Hover over or focus a chart title to read its note. In every dashboard view,
hover, tap or focus a chart to see its legend below it. Select *Legends* in the toolbar to keep
all legends visible. The browser remembers your choice. The legend shows the latest values by
default. Each series with measurements also shows their mean, highest peak or lowest low
over the displayed range. Capacity and limit lines omit this statistic. Hover, tap or drag
sideways across the plot to mark the nearest point with a vertical line and see its time,
values and, on some charts, details such as the number of waits. With the chart focused,
Left and Right step through the points, starting at the latest if none is selected. *Home*
selects the first point, *End* selects the latest, and *Escape* restores the default legend.
Live updates preserve chart focus. If the updated chart still contains the selected
timestamp, the legend shows its values. Otherwise it shows the latest values.
The CPU chart distinguishes online CPUs from those of nodes able to take
placed jobs. Just after each minute ends the hub records each enrolled node's pools, CPUs and
whether it could take placed jobs, a silent node's too, and a pool counts a node only for the
time it was in it. The hour and day give the fleet's busiest minute; the week and month the 95th
percentile of its 15-minute means, the year of its six-hour means. Below the charts a table
ranks the enrolled nodes in the pool now or in it during the range (`&sort=busy`, `peak`,
`free`, `stall`, `coverage` or `node`), each row leading to the node's *Usage* tab over the same
range; nodes that reported under half their time, or nothing, come last. A removed node's usage
still counts in the figures until it expires; operators can pick one listed below and, after a
question, purge its usage history (`POST /dashboard`, `op=purge`, audited).

*Storage* (`/dashboard?view=storage[&range=…]`) updates live over `/events/storage[?range=…]`.
The tiles count connected registries with recent heartbeats and show the fullest store, by
share of its filesystem when its size is known, and the highest connection load among them. For each registry,
even offline, the storage change compares its latest count with its last count at least a
day earlier. The tile shows the oldest baseline and labels the change “in 24 h” when
the difference between each pair's whole-second timestamps is at most 25 hours. If some registries with counts lack a baseline, the
tile shows how many contributed. If counts exist but none has a baseline, it says whether
earlier counts exist. The change includes image blobs and flat stores, with a breakdown if
any compared flat store held bytes. If either count lacks a flat-store total, the tile flags
the omission and compares only image blobs for that registry. If no count has a baseline,
the tile flags missing totals in the latest counts. Only registries from this release onward
can report that they counted every flat store, as required for a total. Another tile shows
the latest non-dry gc.

Each registry charts free space, blob storage, open connections, uploads, locks and bytes
freed by gc. A separate chart shows the highest share of the connection limit used in each
interval. Host CPU, memory, disk I/O and network charts follow. Missing measurements leave
gaps, including when a flat-store total is unknown. The
stored-blob line breaks where counts are more than 20 minutes apart, or a point's width when
longer. The hub records each count and each gc run other than a dry run once, as it receives
them. A registry holds its last eight such runs, and up to eight counts not yet sent, while it
is disconnected; past that, the oldest are lost. At read time, the hub selects the newest retained count no more than five
minutes ahead of its clock. If all counts are further ahead, it selects the newest. The
dashboard, registry page and metrics use the same count. The registry page lists repositories
and flat stores only while the hub retains their details for that count. The hub prunes history when the database opens and hourly thereafter.
It keeps one count per quarter hour after two days, one per six hours after 30 days, and
counts and gc runs for two years. A record stamped ahead of the hub clock ages from receipt.

*Relays* (`/dashboard?view=relays[&range=…]`) updates live over `/events/relays-load[?range=…]`.
The tiles count connected relays with recent heartbeats and runners they report as unhealthy or
token-refused, and note runners awaiting server approval. They show unsettled jobs against relay
`concurrent` limits and open job requests (including admission claims) against the sum of runner
`request_concurrency` limits. Each tile shows total slots only when all reporting relays have
a known limit and counts those with unknown limits. When any relay is busy, the tile names
the one using the largest share of its limit, breaking ties by load.
The oldest-wait tile shows the age of the oldest capacity request or queued job, its relay,
and how many requests and jobs are waiting there.

Usage history charts jobs and requests against each relay's inventory limits. It shows
separate interval peaks for queued jobs and runner requests, and the oldest wait observed at
a heartbeat. Host CPU, memory, disk I/O and network charts follow. Work counts toward the
requesting relay even on shared lanes. Relays coalesce load changes into heartbeats. Each
sample covers the interval until the next heartbeat if it arrives within the session timeout.
The hub skips longer intervals. A chart point can combine measurements from either side of a
skipped interval. Without usage history, only the tiles and the last hour's host charts are
available.

*Hub* (`/dashboard?view=hub[&range=…]`) updates over `/events/hub-health[?range=…]` as the
hub samples its health each heartbeat interval. Tiles use recent samples in memory to show
process CPU in cores, the host CPU count, free space on the state filesystem and the permit
pool closest to capacity. The memory tile shows resident memory and the cgroup ceiling when
known. The memory chart shows mean and peak resident memory and the mean reported ceiling.

*API activity* uses two samples up to five minutes apart. The latency tile shows the client
API's 95th percentile, excluding long polls, or *No requests* if none but long polls were
answered. Long polls include requests with a positive `wait`
query parameter, and POSTs with positive `wait_secs` for capacity changes (`after` set) or
unqueued reservations. The failures tile counts client API server errors and connections or
requests refused at capacity.

For each interval, the history charts show peak sampled peer counts by kind and permit use
by pool. The latest reported limits appear separately. The total request rate includes long
polls. Hover over an interval for request counts by route class. Route latency excludes long
polls. Failures and refusals are stacked counts per interval. *Diagnostics* shows mean and
p95 placement pass durations and the longest history writer delay, with dropped minutes when
any are missing. Host charts match the hub's *Usage* tab. A p95 within the histogram bounds uses its bucket's
upper bound. On overflow, the latency tile shows `>` and the charts mark the last finite
bound with a caret. The legend prefixes an overflowing point with `>` and also prefixes
the series mean with `>` if any point overflows.
Without usage history, only the tiles and the last hour's host charts are available.

*Job wait* counts jobs placed or timed out in the selected range and shows any timeouts.
It leads with the mean recorded wait, or the count if no durations were recorded. The
longest wait also uses only recorded durations. *Runner request wait* shows the same
figures for runners, which request room before they know of a job. When waits ended,
hover over either tile for the 95th percentile bucket (up to 10 s, 30 s, 1, 2, 5, 10,
20 or 30 min, 1 or 2 h, or over 2 h). If no waits ended, the tile shows how many are
waiting now and the age of the oldest wait, or *None* if the queue is empty.

*Job wait time* plots the mean and longest wait for jobs that finished waiting in each
interval with complete durations. When the chart has data, hover over an interval with
completed waits to see how many ended. If only some durations were recorded, the legend
shows how many out of the total. If none were recorded, it says so.

*Placement waits by lane* lists lanes by job timeouts, then by longest known completed job wait.
It shows jobs and runner requests that finished waiting, job timeouts, and the blocker that
accounted for the most job wait time, such as memory or a job limit. Its percentage includes
all job wait time in the denominator. Starting and unknown waits cannot be the main blocker.
A dash means none was recorded. The blocker links to the live *Lanes* view. Lane names match that page and
link to the lane form for operators.

Each pool counts waits whose history entry names it. A wait can count in several pools. The
fleet counts all waits, including work with no named pool. After each placement pass the hub
records waits in `usage.db` by lane and placement scope. It keeps up to 32 entries per period
and combines the rest under *Other lanes* without pool attribution. After the lane records,
it stores the count, total duration and longest duration of waits with known lengths for jobs
and requests in each entry, then the time work spent starting on a node. Older hubs back to
0.122 can read the lane records, with that time as other time. Waits they record or roll up
retain their counts. When any durations are missing, the dashboard shows how many are known.

Operators also issue enrollment tokens from the nodes page, like `vk-hub token create`,
valid for an hour, ten minutes, a day or seven days. A plain POST to `/tokens` uses the same
origin, CSRF and role checks and returns a page showing the token once. Issuance is audited as
the session's principal; the token is never logged.
Operators grant who signs in through the OIDC provider, and as what, from `/users` (see [Signing
in](#signing-in)). A page is refused to a request whose `Sec-Fetch-Site` is `same-site` or
`cross-site`.

`/settings` shows viewers and operators the fleet-wide and per-node settings, plus the keys
the hub may set and their accepted values. Operators set and unset settings in either scope
with the same validation as `vk-hub settings`, audited as the session's principal. Changes
update the status line and displayed layers; plain forms are also supported. A node's page
links to it.

`/jobs` shows viewers and operators the job history (see [Placed jobs](#placed-jobs)), newest
first, 100 jobs per page, with a link to older jobs. Each row shows the job's name, with a link
(`↗`) to it on GitLab when the spec names a plain web URL; its project; its branch or tag; its
pipeline, linked to GitLab's page of it (`<project URL>/-/pipelines/<pipeline ID>`) when the
job's URL is one; its node, linked to the node's page; and its result, linked to the job's
page: running with its stage, succeeded, failed with its class and exit code (the node's message
on hover), or canceled, followed by a badge of the job's events, if any, the end of each one's
first occurrence on hover. Its network column says what its node reported of its egress:
*Declaration refused*, *Blocked: 2 destinations*, *Would block: 3 destinations* or *Declaration
warning*, in that order, *Incomplete* when the node did not record everything, or *none blocked*, everything counted on
hover, so far while it runs; *pending* while it runs with nothing reported yet, *unavailable*
when it ran without a report, `-` when it never ran on a node; what was refused links to the
job's rows on `/egress`. It also shows when a node
accepted the job, its elapsed run time, its VM's peak memory and CPU time, and the guest's
vCPUs and memory, falling back to the placement envelope when the node did not report the guest
size.

Key (`key=<key ID>`, the key's SHA-256), node, project, result (`running` for queued or running
jobs, `success`, `failed`, `canceled`), job name, branch and pipeline filters, and *With events*
(`events=1`: only jobs that reported events), carry over to older pages. Key, project and node
filters match exactly. Job name and branch filters match substrings, ignoring ASCII case and
trimming surrounding whitespace (`main` matches `main` and `feature/Main-menu`). Pipeline
filters match the ID. A job's name, branch and pipeline link to the page with that filter added.
A job whose spec has no ref or pipeline matches no such filter. A key filter keeps the jobs that
key submitted; it is kept out of sight in the form and shown above the jobs as *Key:* and the
key's name, or the ID's first 12 characters once the key is gone, with `×` to drop it. Every
filter scans the whole history, from its newest job, on each load of the page and, for the live
newest page, at most twice a heartbeat (below). It scans not the records but what the filters
and the summary use of each job, held in memory: read from the database in the background when
the hub starts (seconds for 100,000 jobs, which the page says meanwhile, reloading once done),
then kept by the writes that record, update and trim jobs. A page decodes the records of the
jobs it shows alone: in an optimized build (the ignored `jobs_page_bench` test measures it),
100,000 jobs scan in tens of milliseconds and take about 25 MB of memory; 1,000,000, the most
the history keeps, take about 250 MB and tens of seconds to read at start, while the page says
it is reading the history. `/keys`' job counts read none of it: the hub keeps a count of each
key's jobs beside the history, updated in the writes that record and trim jobs and counted from
the history once on a database without it, so a rendering of `/keys` reads a row per key and
per instance, however long the history. The summary covers every matching job: the count, the
share of finished jobs that succeeded (without a result filter), and the median run time of
finished jobs. The newest page of each filter updates live (below). Older pages stay as loaded,
say so and link back to the newest. The filter form stays outside the live fragment so updates
preserve selections in progress. Selections apply immediately; typing applies after a 300 ms
pause. Each request replaces any pending request. htmx fetches the filtered page and replaces
the jobs, including the live fragment, closing the old stream and opening the new one. The URL
follows the filter for bookmarking or sharing. Each applied filter adds a history entry; Back
and Forward reload that URL because htmx's history cache is disabled. *Show* or Enter applies
the filter immediately and loads the page without JavaScript. Refused or failed requests,
including expired sessions, trigger a full page load. Each node's page links to its jobs, and to
its jobs with events.

`/jobs/<id>`, for viewers and operators alike, shows a job's record: its result, failure class,
exit code and the node's message, an Event row for each event it reported with its first
occurrence whole, its GitLab page when the spec names a plain web URL, its project, node, pool
and key, when it was submitted, started, finished and settled, how long it
ran and what it used, in a column to the right of the output, as in GitLab (above it on narrow
screens). The output is masked by the node and shown on a dark terminal background, with lines
numbered from the first shown. Continued lines are rejoined, carriage returns keep the final
update, and GitLab section markers are removed. SGR colours, bold, faint, italic and underline
carry between lines; 256-colour and RGB values map to the nearest of 16 colours. Styles use
`ui.css` classes because the policy forbids inline styles. Other terminal escapes and controls
are dropped. The page shows
each line's stamp as its time of day, the full instant on hover. A line is kept to 64 KiB: past it,
what precedes its last carriage return goes, else its head is kept, ending `…`. Lines waiting for a
`+` line to continue them are held to 256 KiB in all, past which the oldest is taken as complete;
`vk-hub jobs show` reads the end the hub kept the same way. While the hub holds the output — until
the job's producer settles it, or for 30 days after it finished — the page shows its last 1 MiB,
saying how much precedes it; once settled, a failed job's page shows the end the hub kept (see
[Placed jobs](#placed-jobs)), and so does another's while the hub's cache still holds its end;
past that, it says its output is gone, linking to the job on GitLab when its spec names a plain
web URL.

The record of a job placed by a hub that mints registry tokens ends with a *Registry access*
section, as recorded at its latest placement, which the record's live updates carry: the
registry it was issued for, linked to its Job access tab, and per storage area its rights in
plain words (*CI caches: Read, Publish*), the token's prefixes, expiry and ID folded under
*Technical details*, never the token; or, when it got none, the one reason why: its relay
removed or its GitLab server no longer approved, its node on an older `vk` or naming no registry the hub binds, a
registry that takes no tokens or had applied no signing key, or a failed mint, each linking to
where it is fixed.

The record of a job that ran on a node then ends with *Network access*, from the egress report
its node sent with its result, or while it runs the latest its node sent, *so far*: the egress
declarations that failed it before its script ran, and those it ran with that a layer above
leaves nothing of, each with the variable and entry, what is wrong with it and where to look (the
variable in the job's CI configuration, for an entry outside the node's cap the node's `[egress]`
or `[egress.build]` key, and for a service's outside the job's lists the job's variable); the destinations blocked, and those a dry-run allowlist would have
blocked, each with its protocol, phase, VM, attempts and last sighting, the layer that decided
it and where to look — for an operator, beside one a hub rule decided, *Propose allowing for*
its project — saying that a block's effect on the job's result is unknown; what the
job reached, folded; and per phase whether the node recorded everything, with what it left out
past the report's bounds, and the bytes forwarded. A list longer than 20 is folded. A job that
ran without a report says *Reporting unavailable*, never that it reached nothing; while it
runs with nothing reported yet, the section says whether its node will report. A job its hub
ended, or whose node lost its driver, keeps the last report sent, its phases partial. Each
refused declaration and each destination blocked or that would be links to its row on
`/egress`, and the section to its project's rows there. While the job runs, the section follows
its node's reports, swapped in with the record.

While the job runs, its page follows it over `/events/job/<id>`, a stream like the others
(below): the hub notes each piece of output it stores and each change to the job's record, by
job, and the stream reads what the output gained from where it last stopped — at most 1 MiB,
the page's opening, on its first step and 256 KiB on each later one, the rest a second later —
and sends the lines it completes, which the page appends, and those still open, in a place of
its own replaced each time: the last so far, which a carriage return may still rewrite, and
any line a later `+` line of its stream (`O` or `E`) may still continue, with those after it.
A stream's first step replaces the lines the page shows, so one reopened after a dropped connection
shows no line twice. A stream opened once the output has gone sends the record alone and closes. A
change to the record — a new stage, more output, the result — replaces the record. Once the job has
finished and its output is read to its end, the stream sends its last line and its result, and
closes. The output stays scrolled to its end as it grows, unless scrolled up to read, and keeps its
last 2 MiB of text or so, with a notice for omitted lines and the remaining line numbers intact.
This requires the embedded `follow.js`; without it, output grows unscrolled and untrimmed.

`/egress`, *Egress* in the navigation, opens on the Blocked tab of the [Egress
page](fleet-design.md#job-egress-from-the-hub), beside Observed traffic, Rules and Test a job
(below). The Blocked tab lists what the jobs of the
history were refused, from their nodes' reports, a row per destination (protocol, and a port,
kept; a domain never merged into a suffix) or refused declaration (variable and entry) and per
project — a project of the GitLab instance its jobs' relay is bound to, by GitLab's ID, or, for
an older hub's jobs of an API key bound to none, every job of the key. *Blocked*, *Would block* and *Declaration issues* are
separate views (`view=blocked|would_block|refused`), each with its count. A row shows its jobs
and attempts in the history, its latest job's end, the layers that decided it in plain words,
and its state; at most 200 rows, the latest first. Where the web UI names a project with its instance,
it uses the path, or `project <ID>` when no job named one, followed by the instance in brackets
(`acme/web [gl]`). The instance is omitted while it is the hub's only one.
Project (`project=gitlab:<instance>:<ID>` or `key:<key ID>`), deciding layer
(`layer=node_cap|hub_rule|job|service|unknown`), phase (`phase=run|build|other`) and job
(`job=<ID>`: the rows it shares) filter it, applied at once with htmx as on the audit log. A row's
page, `/egress/rows/<id>`, shows its latest 20 jobs — each linked, with its ref, node, attempts and
result, which a denial's effect on is unknown and a refused declaration caused — the VMs and refs,
with the protection GitLab reported, and where to look to allow it by the layer that decided it: the
node's `[egress]` or `[egress.build]` key and the nodes, or the job's or a service's variable in the
job's CI configuration; for a hub rule the rules, and for an unknown layer the evidence alone. Its
*Allow it* section offers an operator a proposal for a destination its latest jobs recorded as
refused by a hub rule (below), a phase at a time, and otherwise says why there is none: a node's
cap, which no hub rule widens, the job's own narrowing, an unknown layer, or a destination that is
not a name or an address. The rows are kept with the job history: a job's record adds its share as
it is written, once however often, and takes it back as it leaves the history; a hub upgraded from a
version without them builds them from the history on start. The page names the nodes that take
placed jobs and do not announce egress reporting, whose jobs cannot appear there. Its rows, with the
job chip and the views' counts, follow the jobs' reports — a running job's as its record is written
with them, the first at once and later ones at most every 30 seconds or with the next stage — and
the rows' triage over `/events/egress`, which takes the page's filter; the filter's form and the
mutes stay outside what is swapped in, and a filter change replaces the part that follows, stream
and all. The navigation's count of New rows rides every live page's stream, swapped in out of band:
at once where the stream follows the change, within a heartbeat elsewhere.

A row is *New* until an operator acknowledges it on its page, and *New* again once a job adds to
it — a job newly sharing it, or one with more attempts — however soon after. An operator also
mutes the row's project (for an older hub's key bound to no GitLab instance, every job of the key) with a
reason, for 7 days, 30 days or until unmuted: its rows leave the inbox and the count, and stay
listed under *Muted*, on their pages and on their jobs' pages; the page lists the mutes in
force, each undone there or from a row's page. Two more states follow a proposal saved: *Allow
saved, awaiting confirmation*, out of the inbox, an allow per phase keyed to the rules' generation
its save left them at; then *Allowed by current policy* once, for every phase the row was refused
in, a later job of the project placed under that generation or a later one, the rule saved applying
to it, reaches the destination in that phase, is refused it by no VM, and reports the phase
completely. A job placed under an earlier generation than the allow of each phase it was refused it
in adds to the row without reopening it; any other that is refused it again, one with no generation
recorded included, makes it New. Both states are checked against the rules saved now: one they no
longer allow is marked. The state filter (`state=acknowledged|allow_saved|allowed|muted|all`) shows
them; the default is the inbox, the New rows of projects not muted, which the navigation counts.
Each acknowledgement, reopening, mute and unmute is audited as the operator's session, among
people's actions; viewers see no form, and their posts are refused.

`/egress?tab=observed`, the *Observed traffic* tab, lists what the jobs of the history reached,
from their nodes' reports: each project, the latest first, with its jobs reported, its
destinations, and per phase how many of its jobs that ran it reported it completely (*Run: 84
of 100 jobs reported this phase completely*) and how many sent no report. Projects with no
reported jobs are omitted, such as an API key's from before the hub bound keys to GitLab.
A project (`project=`, as on the Blocked tab) lists its destinations, the latest used
first: a contact allowed, or one a dry-run allowlist would have blocked and the switch carried,
marked *would block* — a DNS entry marked a lookup, not proof of a connection — with its phase,
jobs and attempts, the day first seen and the time last seen on its nodes' clocks, the days in
the last 30 a job first used it on, its refs with their protection, its latest job, and the
project's Blocked rows of the same destination. Phase (`phase=run|build|other`) and protection
(`protection=protected|unprotected|unknown`) filter it, coverage included — and, for every
project, the coverage alone — applied at once as on the Blocked tab, and it follows the jobs' reports over `/events/egress?tab=observed…`. The store
keeps each job's part by project, phase, exact destination (a domain, or an address and port),
protection, ref and day, so that a hub rule's entries can later be matched against every contact
they allow, and with the job history, as the Blocked rows: written again it adds nothing, and a
job leaving the history takes its part back. A project keeps at most 1000 destinations, phase by
phase; a contact past them is counted, shown as not listed, and taken back with its job, and a
destination no job reaches any more frees its place for the next job written. A hub upgraded
from a version without it builds it from the history on start.

Each destination is compared with the hub's rules as saved now, for each of its refs: *Allowed
by wab · debian.org* (the rules and every entry of theirs that allows it, a domain by suffix, an
address by CIDR and port), *Outside current hub rules*, for some refs or all, or for an address
no IP range lists in a phase that lists names, allowed only if a listed name's lookup resolved
to it. With rules off it reads *If on:*; with none saved, that the hub would allow nothing once
on. Above the projects, the rules' entries with *No observed use in 30 days*: a contact counts
toward every entry of every rule that applies to its jobs now — enforced, as the Fallback, or
as a dry-run candidate, resolved per project, protection and ref — and allows it, a contact a
dry-run allowlist would have blocked included; an entry none matched within 30 days, among jobs
that reported the phase completely, is listed with the day a job last first used it, or *not
seen in the history kept*, and how many of the jobs it applies to reported the phase (*1 of 1
applicable jobs reported this phase completely*), beside how far back the reports go, the
contacts not kept past a project's bound, and the caution that no reported use does not prove
an entry unnecessary. Without a complete report, or when the read was cut, an entry reads
*Insufficient evidence*. The nodes' cap entries follow, each with the jobs of its node held to
the caps it has now (by their fingerprint, as each phase of a job's report names it, else as
recorded on the job at placement), of the latest
10,000 of the history, *no observed use since* the first of them when that is within the 30
days, and the caution that only the hub's jobs count: other workloads on the node may use
them. An operator sees, on a destination outside the rules for some ref, *Propose allowing for*
its project (below). A job counts from the day it first used a destination, and the day
before the window too, since it may have used it again within. Nothing is removed. Each read takes at most 200,000 records of each of the store's tables, and says
when it was cut.

`/egress?tab=rules`, the *Rules* tab, lists the hub's egress rules: each with the jobs it
applies to in plain words, as the namespaces page words them, its run and build phases in a few
words (*Unrestricted by this rule*, *No external access*, *corp.example.com + 1 IP range*), its
mode, and the jobs placed under it in the last 7 days — of the latest 1000 — from their records:
enforced, or for a dry-run rule those it selected and those whose node reported a destination it
would have blocked. The Fallback is listed apart. With `[jobs] egress_rules` off the tab says
that saved rules restrict nothing yet; on, it warns when no Fallback is enforced. It ends with
the rollout's six steps, each with how it stands. A rule's page, `/egress?tab=rules&rule=<name>`,
lists each phase's domains and IP ranges, an empty one reading *None*, and each entry's use.
Below the rules, *Node caps*: each node's own `[egress]` and `[egress.build]` as its inventory
reports them, a dry-run run phase marked, too large to report, or not reported by an older `vk`,
with its entries no job placed under them used, as on Observed traffic. The list, and a rule's
page but its forms, follow the rules, the jobs' reports and the nodes' inventories over
`/events/egress?tab=rules[&rule=<name>]`.

`/egress?tab=rules&propose=<row ID>&phase=run|build`, *Propose allowing for* a project, is an
operator's, from a Blocked row, a job's Network access (beside a denial a hub rule decided) or a
destination of Observed traffic outside the rules
(`&propose=observed&project=<subject>&contact=<contact>`). Only a denial its nodes recorded as a
hub rule's seeds one, a would-block naming the dry-run rule that would have refused it; never a
node's cap's, a narrowing's, an unknown layer's, a declaration, or a destination that is neither
a domain nor an IPv4 address and a port other than 0. A plain GET form chooses the phase and the
rule to change: one that applies to the project's jobs now — for a block the enforced rules or
the Fallback, for a would-block its dry-run rule — those already allowing it or unrestricted in
that phase shown and not offered, or *A new rule for exactly this project*, by its ID or its
exact path, in dry-run, starting from the entry alone, or if asked from the enforced Fallback's
lists, warned that they then reach every job of the project the rule selects, whatever its ref;
and warned of when these jobs mix both. It prefills the editor with the exact entry —
`deb.debian.org`, which allows it and its subdomains, never broadened; an address as
`10.0.0.1/32:443`, over TCP and UDP — and warns when the rule selects other projects, or is in
dry-run. Nothing is saved but through Preview → Save; a save from a row's proposal checks the
row again, and in the rule's own write saves the row's allow for that phase, audited, when the
rules as saved allow the destination to the row's latest job in it; the row's page then says
whether they did.

An operator adds a rule (`&new=rule`, or the Fallback with `&new=fallback`), and changes or
removes one from its page, through Preview → Save, posted to `/egress/rules`: the GitLab
instance, the projects (all, a path pattern or an ID), the protection and a branch or tag
pattern, which needs *Protected only*; per phase *Unrestricted by this rule*, *Allow listed
destinations* with domains and IP ranges one per line, or *Allow none*; and the mode. What would
be refused is said in plain words, the node's own checks of each entry included. The preview
resolves the latest 1000 jobs' claims under the rules before and after, and lists up to 200
groups of them, by project, ref and protection, whose layer changes or that the rule selects:
the rules before and after, *Replaces the Fallback*, each phase's entries added and removed, or
that the layer would fail to place. It reads Observed traffic for the destinations allowed
before and refused after, and says, for each phase it alters, how many of the jobs whose access
changes reported it completely, or *Insufficient evidence* when none did. A rule left or added in dry-run is compared as enforced. Save
carries what was previewed, unchanged, with the rules' generation, and is refused once they have
moved on; the store audits each change as the operator's session, and steers nodes to a changed
Fallback. The form takes up to 512 KiB. Viewers see no form, and their posts are refused.

`/egress?tab=test`, *Test a job*, takes a recent job (`job=`), or a GitLab instance, project
path and ID, ref and protection, and optionally a node and a destination (a DNS name, or an IPv4
address with or without its port), all in the query. It shows each layer apart: the node's cap —
the chosen node's, or the one the job ran on — per phase as its inventory reports it, a dry-run
run phase blocking nothing, whether the job was placed under those caps, and whether the node
enforces hub rules, or that the node does not report its caps and node limits are not
evaluated; the hub's
rules now — those enforced, the dry-run candidates, whether the Fallback is used — and, for a
job, the rules it was dispatched under; the job's own narrowing and its services', read from its
redacted spec while it is kept, a masked variable shown as hidden and one naming other
variables as expanded on the node; an entry the node's cap, the hub's rules or, for a service,
the job's lists leave nothing of, which the node keeps and warns of. Then the result per phase
and VM — the job's, and each service declaring its own lists — each layer evaluated on its own
and the result allowing only what every one allows: for a destination each layer's say and the
first to refuse it, or that the job's restriction is not known; an address its ranges miss is
allowed only if a listed name's lookup resolved to it. As the node enforces it, a narrowing that
declares one dimension allows none of the other, whatever the cap allows of it.

`/gitlab`, *GitLab* › *Overview* in the navigation, shows each GitLab server the hub takes jobs
from (`vk-hub gitlabs`), its name, linked to its page `/gitlab/<name>`, URL and counts of relays
and projects. A server's page shows its projects and the runners of the relays bound to it; for
operators, each runner links to its lane's form on *Lanes*: *Edit lane*, or *Map* when it has
none. Below the servers, the overview shows each relay (`vk-hub relays`) —
its hostname and ID, whether it is connected, when it was last heard from, the server it is
bound to and what the hub makes of it (the instance's name once approved, else *pending*,
*rejected* or *reports another server*), the URL, certificate key digest and version it reports
of that server, its version, runners and `concurrent`, then the runners of relays bound to no
server the hub has. Each runner shows GitLab's ID for it, its envelope, the nodes its
lane's work can go to, its `limit`, its state (*polling*, *waiting for capacity*, *server not
approved*, *unhealthy*, *token refused*, and *token not verified* when `verify` failed), the job
requests it has outstanding, the jobs it holds, and when GitLab last
answered it and with which HTTP status. What a relay said is shown as text. On top of the servers'
page, *Pending* lists the GitLab servers waiting for an operator (`vk-hub gitlabs pending`), each
relays report that no instance has, with the certificate key digest and version reported and the
relays reporting it since when; on top of a server's, each of its projects whose job the approval
gate refused, with its path, ID, first job refused (linked to its GitLab page), the relay that
submitted it, since when and how many jobs were refused. *Rejected* lists the servers rejected, when
and by whom, and on a server's page its projects rejected, then *Approved projects*. The
navigation's *GitLab* link counts the servers and projects pending, as *Egress* counts *New* rows.
*Administration*'s *API keys* (`/keys`) shows the API keys (see [Placed jobs](#placed-jobs)) and
the client instances using each. The overview, a server's page and *API keys*
show viewers and operators alike the same things. Each key shows its name, first 8
characters, scopes, pools, largest envelope, when and by whom it was created, whether it is
revoked, expired or when it expires, when any of its instances was last heard from, how many
instances it has, and how many of its jobs the history holds, linked to `/jobs?key=<key ID>`.
Each instance shows its key, the host, program and version and each runner's name, pool and
GitLab URL its latest hello named, when it was last heard from — *connected* within the last
180 seconds — and the reservations it holds and its jobs queued and running. Requests that
named no instance, as an older `vk-gitlab`'s, show as the key's *unknown instance*, with when
it was last heard from and what it holds. An instance seen through a key that no longer works
is never shown *connected*, its key marked *key revoked* or *key expired*; one a working key
shows too is left out while it holds nothing: it is the
same client, now using that key. What a client said is shown as text, and a runner's
URL becomes a link only when it is a plain web URL without credentials.

Operators create keys on *API keys* with the same validation as `vk-hub keys
create`: a name, scopes, comma-separated pools, optional limits on a job's memory, CPUs and disk, and a lifetime
of 90 days (the default), 7, 30 or 365 days. Invalid names and policies get the CLI's reason.
The form uses a plain POST outside the live fragment and returns a page showing the key once,
with the hub's node address its client sends it to, as `Authorization: Bearer`; `vk-gitlab`
needs none, as a relay. The key never appears in live updates, logs or audit entries.

Operators add a GitLab server on *GitLab* › *Overview* with the same validation as `vk-hub gitlabs
add`: a name and a URL, by a plain POST back to the page. A server no relay is bound to has a
*Remove* button that removes it, once confirmed, as `vk-hub gitlabs remove` does; the removal
applies only to the server confirmed, not to a namesake added since. Below the servers, each
relay has a *Remove* button that removes it, once confirmed, as `vk-hub relays remove` does:
its key is no longer pinned and its session ends. All are audited. *Add a relay* issues a single-use
token of kind `gitlab`, valid an hour, as `vk-hub token create --kind gitlab` does, by a plain POST
to `/tokens` answered by a page of its own showing it once with the `vk-gitlab join <hub-url>
--token -` that redeems it.

Operators decide on what is pending or rejected, as `vk-hub gitlabs approve|reject|forget` and
`gitlabs projects approve|reject|forget` do, audited: on the servers' page, a server is approved
under a name typed beside it, rejected, or its rejection forgotten; on a server's page, its projects
are ticked, with *All* and *None* to tick or untick them at once, then approved, rejected or
forgotten together, each where it changes something. Rejecting or forgetting an approved project is
confirmed first, since its next jobs are refused; those under way go on. The confirmation names the
approved projects it asked about, and the decision is refused should those have changed since. The
store's refusals — a name taken or malformed, an approved server rejected, an instance gone — are
shown as such. These forms are in the live fragment and post with the token set through
`hx-headers`; each server's form and each project's box is `hx-preserve`d, so one being filled in is
kept as the page updates. A decision on projects applies only while their instance is still at the
URL the page showed, and an instance lists at most 500 projects per state there, so that ticking
them all fits a form; `vk-hub gitlabs projects` lists the rest.

On a server's page, *Approved projects* lists its projects whose jobs run, with when and by whom
each was approved. Pending, rejected and approved projects there link to
`/gitlab/<instance>/projects/<project ID>`, visible to viewers and operators. The page shows
its path, ID, instance, approval, last decision-maker, when the hub first heard of it, its first
refused job and refusal count. It links to jobs with the same path and to observed traffic.
Operators use the same decision buttons as on its server's page, posting plain forms to
`/clients`. Responses redirect to the project page, or to its server's after forgetting it.
Job pages also link to their projects.

Each working key has a *Revoke* button. When no key of a name works, the newest inactive key
has a *Remove* button that removes them all, as `vk-hub keys revoke <name>` does. Both require
confirmation; revocation warns that the key's client can no longer follow or settle ongoing jobs.
The actions apply only to the keys confirmed. As on `/updates`, the buttons post with
the token set through `hx-headers` and need htmx; `vk-hub keys revoke` works without it.

The nodes table and `vk-hub nodes` show an update under way beside the node's state —
`maintenance, updating to 0.85.0: downloading` — and a rolled-back one until the next; a
node's page shows the update's release, phase and what the node said of it, and the sha256 of
the `vk` it runs. `/updates` lists the ten newest releases the hub holds, signed or not,
with a link to `/updates/releases` listing them all; then, in one shape, the hub, its GitLab
adapters and its registries, each with its version, whether its `[hub] allow` (the hub's
`[update] allow`) lets the hub update it and whether it takes only signed releases, and its
update — as it reports it, or the last command while it has not taken it or once it refused or
failed it; then the nodes, each with its version and what the newest rollout to reach it did,
the rollouts under way with their state, counts, current wave, and each node's status and
profile by wave; then the CI tools definitions, each linking to its page (see
[CI tools](#ci-tools)). `/updates/rollouts` lists every rollout the same way.
Operators can pause, resume and abort active rollouts, and delete, once confirmed, an ended
one that updated no node: every update it issued was refused or expired before it
ran. These actions post to `/rollout/<id>/action` with the node actions' origin, CSRF and role
checks, and run the admin socket's operation as the session's principal. Invalid state
transitions return 409. The shared fragment carries no session token: the surrounding page
supplies its session's CSRF token through `hx-headers`, as JSON that htmx parses without
evaluating. The buttons require htmx; `vk-hub rollout pause|resume|abort|delete` works
without it.

An operator's `/updates` carries four forms, each with the same origin, CSRF and role
checks, run as the session's principal; a viewer's carries none. Fetch sits above the
releases and Upload is folded behind a button below them, both outside the live parts; Start
a rollout sits under the nodes, a live part of its own; Add CI tools is folded behind a button
below the definitions.

- **Upload** posts a binary, its program (`vk`, `vk-registry` or `vk-gitlab`), its version and
  an optional release key signature (the base64 `vk release-key sign` prints) to
  `/releases/upload` as a plain `multipart/form-data` form. Before writing any file bytes, it
  checks the CSRF token (field or `X-CSRF-Token` header), program, version and signature.
  It streams the binary to a private file in `<data_dir>/releases/`, then applies
  `release add`'s checks. Any failure, including a browser disconnect, removes the file;
  `vk-hub serve` also removes files left by a stopped hub at startup. The binary may be
  1 GiB. The body must state its length and arrive within a minute plus its length at
  256 KiB/s — a little over an hour for 1 GiB, about seven and a half minutes for 100 MB —
  without pausing for 30 seconds. One upload runs at a time, starting when its fields pass
  their checks. The session must still belong to an operator once the file arrives.
- **Add CI tools** is `vk-hub tools add` from a browser: it posts a label and a build context,
  a tar or a gzipped tar, to `/tools/upload` as a plain `multipart/form-data` form, its CSRF
  token and label checked before the archive is read. The archive may be 64 MiB and is read
  into memory, under the release upload's deadlines and its one-at-a-time slot. Its entries
  must be regular files and directories at plain relative paths, each once — a link, a device,
  `..` or an absolute path refuses it — at most 4096 of them, 32 directories deep, 64 MiB of
  contents; a context whose root holds one directory alone, with the Dockerfile in it, is that
  directory's. It is packed as `tools add` packs a directory, so an archive of a directory and
  the directory are one definition, and held the same way: the same tree under another label
  is refused, and the add is audited.
- **Fetch from GitHub** posts a program and a version, `latest` by default, to `/releases/fetch`
  and starts `release fetch` in the background; the releases show its progress and how it
  ended. The program defaults to all programs: each is fetched in turn from the same release,
  the latest resolved once, and one failing does not stop the others. "Check the latest" asks
  which version that is and shows it, giving the last answer, or the last failure, again within
  30 seconds. The form is absent with `release_repository = "none"`.
- **Start a rollout** takes a held release, the nodes to update — all checked to start with, with
  All and None to check or uncheck them at once — and `rollout create`'s options, the timeouts,
  per-profile canaries and external runners folded under "Advanced", and posts to `/rollouts`. It
  is asked again first, as a reset is, showing the release, whether it is signed, and the nodes
  wave by wave with those skipped and why; the answer counts once, from the same session, within
  ten minutes, and only while the plan is still what was shown — one of its nodes removed or
  updated meanwhile refuses it. The page's stream also sends the form, as an event of its own, when
  it connects and whenever what the form offers changes — a vk release added or removed, a node
  enrolled, renamed or removed. Its ID hashes what it offers and it is `hx-preserve`d, so one being
  filled in is kept until that changes. That copy, shared by every operator, has no CSRF field: it
  posts with the token the page sets through `hx-headers` around the forms and the fragment.

In the fragment, each registry that may be updated has an **Update** form choosing a held
`vk-registry` release, limited to signed releases when the registry requires them. It posts by
htmx to `/registry/<id>/action` with `op=update`; the same form on a registry's page posts as a
plain form. Both run `vk-hub registries update`'s operation after confirmation.
The confirmation shows the release, whether it is signed, and the registry's running version.
It warns that the registry refuses older versions unless `[hub] allow_downgrade` is set, and
always refuses versions it cannot order against its own as `MAJOR.MINOR.PATCH`. An offline
registry gets the update when it connects, within a day. The answer counts once, from the same
session, and only while the registry runs the version shown. Before asking for confirmation,
the hub refuses releases the registry's inventory says it would refuse: its `[hub] allow`
lacks `update`, or it requires signatures and the release is unsigned. The CLI makes the same
checks. The fragment follows registry connections, disconnections, inventory and state
reports, and command answers, not heartbeats.

The **GitLab adapters** section in the same fragment shows each relay's version, whether its
`[hub] allow` permits updates, and its last update. Operators get an **Update** form selecting
a held `vk-gitlab` release, posted by htmx to `/relay/<id>/action` with `op=update`. It uses
`vk-hub relays update`'s operation, with the same checks and confirmation as a registry update.
The relay stops asking GitLab for jobs, then restarts on the release while its running jobs
continue (`docs/gitlab-relay-enrollment.md`, "Updates"). *GitLab* › *Overview* lists each
relay's version and links here.

With `vk-hub serve`, the **Hub** section shows its version, `[update] allow` policy and last
update. Operators get an **Update** form to choose a held `vk-hub` release, posted to
`/hub/action` with `op=update` and confirmed first (see [Updating the hub](#updating-the-hub)).
Confirmation requires the hub to still run the version shown and hold the release as shown.
The top bar shows the version that served the page.

*Media* (`/media`) lists the install media the hub uploaded, for any viewer: name and sha256,
kind, what it installs, licence, renewal date (flagged within 30 days and once past), whether
it is approved for jobs fleet-wide, the registries holding it, size and who uploaded it when. A
medium's page, `/media/<sha256>`, shows everything said of it, its sources as links, and where
each registry holds it, under which repository path and manifest. An operator's pages carry
forms, with the same origin, CSRF and role checks, run as the session's principal:

- **Upload a medium**, folded behind a button on `/media`, is `vk-hub media add` from a
  browser: a registry among those that can take it now (the one the fleet-wide `registry`
  setting names, or the only one, selected; otherwise one must be chosen), the repository path,
  approval, what is said of it, then the file, last, posted to `/media/upload` as a plain
  `multipart/form-data` form. Its fields are checked before the file is read, within a deadline
  of their own, and the file's length is taken from the body's. An upload to approve is refused
  before the file is read when the approval list is full. The file's start is read for its volume
  label, as the CLI reads it, then the file goes on to the registry as it arrives, under the
  release upload's rate floor and pauses and its own one-at-a-time slot; its last bytes go only
  once the form ended whole. The page answers once the registry holds it and the medium is
  recorded, the session checked again to still belong to an operator; if it does not, or the
  hub cannot record it, the page says where the registry holds the file, to upload it again.
  Bytes the hub knows already keep what was said of them, and the page says so. An upload cut
  short before every byte reached the registry leaves nothing on either side. A registry that
  refuses is reported at once, with its own status when it is busy, short of space or timed
  out (503, 507, 408) and when to try again.
- **Catalog** on `/media` shows all viewers the [media the hub can download](fleet-design.md#install-media)
  and each medium's paths in registries that accept media or hold a catalog entry.
  Nodes fetch media only from the path in their remote `[build] cache_registry`.
  Without one, scoped placed jobs need the hub's media token to fetch from the root
  of `[registry]`. Server-sent events (`/events/media-catalog`) show the latest run live.
  Operators can choose **Add** on a row or **Add all missing** below the form. Both post to
  `/media/catalog` with the same registry choices as an upload, a repository path and the
  fleet-wide approval setting. When a run starts, live updates disable the row buttons
  and replace **Add all missing** with **Cancel**. Both run buttons disappear while
  the hub cancels the run.

  The hub runs one batch at a time in the background. A run blocks hub updates until it ends.
  Each entry waits for the shared upload slot, then skips media already present at the
  selected registry and path. The hub refuses other uploads while the slot is busy. It
  audits the start of the run, its cancellation, each failure and each successful upload.
  The page shows why an entry failed, for example if the hub lacks internet access. The run
  continues with the next entry.

  Operators can **Cancel** a run (`/media/catalog/cancel`) to skip the remaining entries.
  Before the hub releases the last chunk, neither side keeps the interrupted download.
  After release, the hub finishes the upload and records the medium before freeing the
  upload slot and ending the run.

  The hub streams downloads from catalog URLs to the registry through the usual upload
  path. It honours `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`. Redirects must stay on HTTPS.
  At the end of each download the hub checks the pinned size and sha256 before sending
  the last chunk. Neither side keeps a short, oversized, interrupted or mismatched download.

  For new media the hub records the kind, source URL, download date, product, version and
  build where available, licence, licence terms and notes. Windows ISOs also specify the
  edition (`Evaluation`), language and architecture. The licence is `evaluation` for Windows
  and `open-source` for virtio-win. Known media keep their metadata.
- On a medium's page, **Approve for jobs** or **Withdraw approval**, **Edit**, the whole of what
  is said of it, refused if it changed since the page was shown, and **Remove**, asked first
  and confirmed only while the medium is as shown.

The nodes table, a node's page, `/updates`, `/jobs`' newest page, `/gitlab`, `/keys` and a
running job's page stay live over server-sent events. The hub notes every heartbeat, report,
session, command outcome and desired-state change, by node; every release added or removed, rollout
step and node enrolled, renamed or removed; every change to a placed job's record — submitted,
placed, accepted, at a new stage, finished, canceled or settled — and each hourly trim of the
history; and, by job, each piece of its output stored, which wakes that job's page alone, never
`/jobs`. The nodes table is the same for everyone, so one task renders it on a change and every
nodes page is sent that one rendering; `/updates` and `/updates/rollouts` likewise, once for
every viewer's page and once for every operator's, `/updates` as one event per part; `/gitlab` and `/keys` likewise, both pages' fragments in one
rendering, woken by a key created, revoked or removed, a GitLab server added, removed, rejected or
forgotten, an instance heard from anew, a hello recorded or instances pruned, a relay connected,
disconnected, removed or reporting its inventory or runner states, and rendered once a heartbeat
interval regardless while a stream is open, which moves its ages, what its instances hold and the
relays' load. A
node's page is woken by changes to that node alone, and `/jobs` by changes to jobs alone, never
by a heartbeat. `/jobs`' stream carries the page's filter in its URL
(`/events/jobs?project=acme%2Fweb&result=failed`), checked as the page's query is, except that a
value the page would ignore — or an unknown or repeated field, or `before` — is refused (404).
Each `/jobs` stream renders its own fragment, but as the summary reads the history, the streams
of one filter share a rendering, renewed once a job has changed or it is half a heartbeat old,
and a page loaded meanwhile starts from it: however many pages follow a filter, the history is
read for it at most once per change and twice a heartbeat. A rendering is kept only while a
stream, or the filter form's request for its page, has asked for it within two heartbeats; a
plain page load keeps none. How long a running job has run moves in steps of a heartbeat, as
ages do. The filter form's nodes and projects are those of when the page was loaded: a new one
is offered on reload. A fragment is rendered at most once a second, and every heartbeat interval
regardless — a node going quiet sends nothing — and sent only when it differs. Ages on the pages
move in steps of a heartbeat, so a fleet with nothing new to report sends nothing but a
keep-alive comment every 15 seconds, and a node reporting faster than that changes nothing about
the rate. When its session ends, a stream sends a fragment saying so and a `close` event, on
which htmx's SSE extension (`sse-close`) stops reconnecting; a page asking for a stream with the
cookie of a session that has ended is answered the same, rather than refused into retrying. A
stream whose browser stops reading is given up on, and its connection dropped.

Streams hold connections — the UI's listener speaks HTTP/1.1 only, one stream per connection —
so at most 96 of its 128 are streams and at most 4 belong to one session — below the six a
browser opens to one host, which every tab shares; past either a stream is refused with 429 or
503, which the SSE extension retries with its backoff, doubling from half a second to 64
seconds. There is no per-address cap: the people using the UI are few and often share one
proxy or NAT address.

htmx 2.0.7 and htmx-ext-sse 2.2.3 are vendored in `vk-hub/assets/` (`VENDOR.md` gives their sources
and digests), embedded, and served under a hash of their content with a year's caching, as are the
UI's own stylesheet and scripts: every page loads htmx, its SSE extension, `time.js`, `follow.js`
and `checks.js`, and no other script. htmx runs with `allowEval`, `allowScriptTags` and
`includeIndicatorStyles` off and `selfRequestsOnly` on; the pages have no inline script or style
for the policy to refuse.

The stylesheet is the UI's only styling: no framework, font or other file. Each page opens on
a top bar with the site's pages, the one it is under marked (`aria-current`), and who is
signed in with their role and when the session ends. Sections are cards. Badges show node
reach and state, placed job states and rollout states, with text and colour: green for
connected, in service, succeeded or done; amber for draining or paused; blue for maintenance
or work under way; red for unreachable, quarantined, failed or aborted; grey for monitored
only, queued or unknown. Tables have sticky headers, right-aligned figures and monospace
IDs. Links in text and table cells are underlined. Node steering groups have distinct
borders, with a red background for the danger zone.
Colours are custom properties set for light and dark, following the browser's
`prefers-color-scheme`, with visible focus rings; in a window 760 pixels wide or less the top
bar wraps and wide tables scroll on their own. A printed page is light, without the sign-out
form, filters, buttons or steering.

Node IDs, issued by the hub and checked as fixed-length lowercase hex — and in local mode the
VM IDs `vk workloads` derives, checked the same way, and dev environment names, checked to be
`[A-Za-z0-9._-]` not starting with `.` or `-` — are the only values in an attribute htmx reads
or a link the hub builds to its own pages. The one link to elsewhere is a CI job's page on
GitLab, which a node names for a job on its host and the hub records for a placed job from
its spec: shown on a node's page, local mode's VMs and `/updates`, it becomes an `href`
only when it is a plain web URL — `https://` or `http://`, as GitLab on a private network is
often served, with a host, no userinfo, printable ASCII without quotes, angle brackets,
backslashes or backticks, at most 256 bytes — checked again as the page is built, escaped,
and opened in a new tab with `rel="noopener noreferrer"`; anything else leaves the job's name
as text. Everything else nodes or the host send goes only into text and plain attributes,
escaped.

Every time a page shows — when a VM started, a node was last seen, a command was issued, an
audit line written — is a `<time>` element carrying the UTC instant in its `datetime` and
`title`. The hub cannot know the browser's time zone, so `time.js`, deferred, shows each in
the browser's zone with how long ago it was, or how soon it is: `11:52 · 5 min ago`, the
date too when it is not today, and under a minute in steps of 5 seconds, a heartbeat, as the
server's text does. Ages are by the hub's clock: each page carries the hub's time in its
`<html data-now>`, from which the script corrects for a browser clock that is off. It
updates on load, after each htmx swap — live updates included — and every 5 seconds,
without evaluating anything. Without it, the page's own text stays: the UTC time, or an age.

### Signing in

With an `[oidc]` table, a person signs in through an OIDC provider:

```toml
ui_addr = "0.0.0.0:8444"
ui_url = "https://hub.example.com:8444"

[oidc]
issuer = "https://login.example.com/app/1"
client_id = "vk-hub"
client_secret_file = "/etc/vk-hub/oidc-secret"
# default_role = "viewer"
```

`issuer`, `client_id` and `client_secret_file` are checked as `vk-registry`'s `[oidc]` is: the
issuer is `https` (or loopback `http`) with no query or fragment, and the provider's discovery
document must name that issuer and only `https` (or loopback `http`) endpoints; the secret
file is read when `vk-hub serve` starts, not through a symlink, at most 4 KiB, trimmed and not
empty, with a warning if others can read it. `[oidc]` needs `ui_addr` and a `ui_url` that is
`https`. Register `<ui_url>/auth/callback` with the provider as the client's redirect URI;
`vk-hub serve` prints it as it starts.

An unknown key in the table is an error. Manage sign-in grants and roles over the admin
socket or from the web UI's Users page (below); the hub stores them in its database:

```
vk-hub accounts grant alice@example.com --role operator
vk-hub accounts grant '*' --role viewer
vk-hub accounts revoke alice@example.com
vk-hub accounts [list]
```

A grant gives an email address a role, taking effect at once; addresses are compared ignoring
ASCII case, and granting one again replaces its role. `*` admits anyone the provider signs in
whom no grant of their own names, with a verified email or not, and only as a viewer. A sign-in
gets its address's grant, then `*`'s, then `[oidc] default_role`; otherwise it is refused.
`default_role = "viewer"` provides the same fallback as `*`, configured in the file instead
of a database grant. `"none"` is the default and admits nobody; `"operator"` is refused
because it would grant that role to anyone the provider signs in. Use `*` or a default role
only with a provider that signs in a known population: anyone it signs in can then sign in
at will. Both fallbacks have the same audit bounds as refusals (below). One identity holds
at most 8 sessions; signing in past that limit ends its oldest.

Lowering or revoking a grant ends covered sessions whose roles exceed what the grants and
default role now allow. For `*`, this covers every OIDC session. At startup, `vk-hub serve`
ends all OIDC sessions above their current grants and default role, auditing as `hub`.
Lowering or removing `default_role` therefore takes effect on restart.

`vk-hub accounts` lists each grant's role, author and time, followed by the default role as
`(default)`. Grants are audited as the admin socket's peer, `uid <n>`; a hub without `[oidc]`
keeps them for later use. At startup, `vk-hub serve` reports a default role that admits
sign-ins without a matching grant. It warns when `[oidc]` is set but neither grants nor a
default role allow anyone to sign in. Grants name addresses, not a provider: after changing
`issuer`, review `vk-hub accounts` and end the old sessions with `vk-hub ui logout --all`.

The Users page (`/users`) appears only in operators' navigation; viewers receive 403.
It lists each grant's role, author and date, showing `*` as
`Everyone signed in through <issuer host>`. It also shows the access other users get:
viewer through `*` or `default_role`, or refused. Operators grant, change and revoke roles
by posting to `/users`, with the steering actions' origin, CSRF and role checks. The page
uses the admin socket's operations, including address validation, audit and session
termination, as the session's principal instead of `uid <n>`.
Lowering or revoking a grant is asked again first,
as a reset is, and the answer counts only while the grant is still as it was.
The page refuses to demote or revoke the last operator grant, including the operator's own,
with a check in the same transaction as the change. Otherwise, no operator could sign in through
the provider. `vk-hub accounts` can still remove it;
`vk-hub ui login --role operator` prints a recovery sign-in link. Without `[oidc]`, the page
only lists grants and explains that they take effect once OIDC is configured.

The address is the provider's `email` claim from UserInfo, if it is an address and not marked
unverified (`email_verified` false); a provider that says nothing of verification is taken at
its word, as `vk-registry` takes it, so grant by email only with a provider whose `email` claim
users cannot set themselves. Whoever is refused gets a page saying whom they signed in as, and
why when their email is marked unverified. The refusal is audited under that name, at most once
per identity every 10 minutes and 60 times an hour in all, so scripted refusals cannot flood
the audit log; past that, it is logged to stderr only. A signed-out page carries a "Sign in
with <issuer host>" button, as `/login` does without a token. It leads to `/auth/login`, which
sends the browser to the provider with the authorization code flow — `state` in a `__Host-`,
`SameSite=Lax` cookie bound to the browser, PKCE (S256), valid 5 minutes and single-use.
Another site's page may open `/auth/login` only through top-level navigation
(`Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document`), so a provider's application portal
can use it as the application's login URL. The callback exchanges the code with the client
secret and reads who signed in from UserInfo; it does not verify an ID token or send a nonce,
as the state cookie and PKCE already bind the code to the browser and this client. It opens
a session as a link does, with the identity — the email, or `sub <subject>` without one —
beside the role. Signing out ends the hub's session alone, not the provider's.

Sign-in links remain available for people the provider cannot sign in.
`vk-hub ui login [--role viewer|operator] [--ttl 10m]` prints a link over the admin socket —
`<ui_url>/login?t=<token>`, for a viewer by default; `vk-hub local` prints one as it starts,
and `vk-hub local login` more, for an operator by default. The token
is single-use, valid 10 minutes by default and at most a day, and stored hashed, like an
enrollment token. Opening the link shows a "Sign in" button, and only the `POST` it makes —
`Sec-Fetch-Site` `same-origin` (the sign-in page itself) or `none` — spends the token, so a
mail scanner or a chat's link preview fetching the link leaves it unused. The post opens a
session: a random secret set as a cookie (`HttpOnly`, `SameSite=Strict`, `Path=/`, and
`Secure` with the `__Host-` prefix over https), kept hashed in the database with its role,
and valid for 12 hours. The page it answers moves on to `/` itself, so the token never stays
in the address bar. `vk-hub ui sessions|logout <id>|--all` (`vk-hub local sessions|logout`)
list and end sessions, each with who issued its link or whom the provider signed in; an ID,
12 hex digits, ends every session that shares it, and one naming none is an error. Each
page's top bar names the session's identity, or "link from" whoever issued its link, with its
role and a button that signs out; its full principal, with the session's ID for `logout`, is
the name's tooltip and accessible label.

Browsers keep cookies apart by host, not by port. On plain http — which the UI serves only
on loopback — the session cookie therefore reaches every other http service on that host,
and any of them can set a cookie of the same name. The hub treats a request carrying two
session cookies as signed in with neither, but cannot stop the cookie being read: when
anything else is served on the machine the UI is used from, give a fleet hub's UI TLS even on
loopback (the hub's own certificate will do). Local mode serves under a name of its own
instead (see [Local mode](#local-mode)).

Every state-changing request is a `POST` from the UI's own origin — its `Origin`, or
`Sec-Fetch-Site: same-origin` — carrying a CSRF token derived from the session's secret, and
is done as the session's principal, `ui session <id> (<role>)`, or `ui session <id> (<role>,
<identity>)` for one opened through OIDC, which is what the audit log records. On a fleet hub
they are signing out, a node's steering actions, a rollout's pause, resume, abort and
deletion, uploading and fetching a release, starting a rollout, and granting, changing and
revoking a role on `/users`. Issuing a link, signing in and out,
a refused OIDC sign-in, granting and revoking roles, and ending sessions are audited too.

## Local mode

`vk-hub local [--port N] [--no-browser] [--vk PATH]` keeps its database and admin socket in
`$XDG_STATE_HOME/virtkit/hub-local`, else `~/.local/state/virtkit/hub-local` (or
`--state-dir`); a second `vk-hub local` on the same directory stops at the database lock. It
serves under a name drawn as it starts — `vk-<16 hex digits>.localhost` — on `127.0.0.1` and
`::1`, on `--port` or one the system picks, and issues an operator's sign-in link valid for an
hour, printed with `--no-browser` or when stderr is a terminal. Unless `--no-browser` it opens
the link with `xdg-open` through a page in that private directory, removed a minute later, so
the token never sits in a command line another local user can read. A browser that cannot read
the page — a snap's, kept out of hidden directories — shows an error, and the printed link is
opened by hand. `vk-hub local login --role viewer` prints a link for a session that can only
look.

A developer's machine serves many things on loopback, including the ports `vk dev` forwards,
so the session cookie is scoped to the hub's own name and is not sent to `localhost` or
`127.0.0.1` on any other port; Chromium and Firefox resolve `*.localhost` to loopback. The
cookie still reaches the same name on other ports, and loopback ports are anyone's: a name
kept across starts would be learnt by whatever took the hub's port while it was down, from the
`Host` of the next request a browser sent there, which could then catch the cookie on another
port under that name — or, `.localhost` being a secure context, leave a service worker on the
hub's origin to answer in its place. The name, and the port unless `--port` names one, are
therefore drawn anew each time the hub starts, and every session and unspent sign-in link of
the last run ends, so what was caught under an old name opens nothing. The port is bound on
both `127.0.0.1` and `::1` (on `127.0.0.1` alone where the host has no `::1`), since a browser
may try `::1` first for a `.localhost` name, and a hub asked for a port taken on either
refuses to start. `SameSite=Strict` still sends the cookie with requests from another port of
the same name, which is the same site; the `Sec-Fetch-Site` check on pages is what refuses
those.

Local mode's actions run the existing commands as subprocesses rather than reimplementing
them:

- dev environments: stop, start again (`vk dev up` in the workspace), remove stale ones
  (`vk delete`);
- pinned runs: stop, reboot;
- every VM: the console log tail, the atop timeline, the egress report.

`vk-hub local` runs `vk workloads --watch` while serving, restarting it with backoff when
it exits. It uses `--vk`, then the `vk` beside it, then the one on `PATH`. Each list updates
the VM list and individual VM pages through the same live mechanism as the fleet pages.
Keeping the child alive preserves the memory measurement cadence; unsupported list versions
are refused.

A VM's page also shows its console's last hundred lines (`vk logs
--exact`, which reads that state dir's console alone, back from its end in bounded pieces),
atop's account of a VM that records itself (`vk atop --summary`; a CI job's is in the archive
its job dir names, and one that does not record is not attached to), and the egress its switch
recorded — what a CI job's refuses and contacts, or what a `vk run --audit-egress` contacts
(`vk egress-report`, plumbing) — each read as the page loads: reloaded within five seconds it
shows what was read, and at most two pages read at once. What the commands print is shown with
their terminal escape sequences dropped whole. A VM whose state dir the list cannot show as it
is — a byte that is not UTF-8, a control character — is neither read nor acted on by its path:
`vk workloads` derives the ID from the path's bytes, and the path shown no longer hashes to it.

The hub runs `vk stop` or `vk reboot` for a pinned run, using its `vk run` pid or, if the
listing has no pid, its state directory. `vk dev stop --state-dir` needs no workspace. It
stops only the VM using that state directory and succeeds if the VM is already down. The
executor controls CI jobs.

`/dev` reads `vk dev list --all --json --no-sizes` on page load and caches the result for five seconds, including
stopped environments. Start runs `vk dev up --workspace … --environment …` in the recorded
workspace. Stop and Remove use the confirmed state directory so reassigning a name cannot
redirect either action. For a stopped environment whose workspace is gone, Remove runs
`vk delete --yes -- <state dir>` only if the listing confirms directory ownership. A run
recipe or missing boot record prevents removal. For an environment that never booted, the
page points to `vk clean --stale`.

Stops, reboots and removals require confirmation from the same session, once and within ten
minutes. The target must still match the run's pid and start, or the environment's last boot
and state directory.

Actions run in the background, one at a time per target, with a 5-minute limit (one hour for
`vk dev up`). On timeout, the process group receives SIGTERM, then SIGKILL 2 minutes later.
Pages show progress and the outcome, including the last output line. The audit log records
the start and end under the session's principal; an action cannot run unless its start is
recorded. A browser shell is not built.

## Testing

`tests/fleet-*.sh` test the hub and its nodes end to end: in CI on GitHub's hosted runners
(`ci.yml`'s `fleet-e2e`, for pushes outside `release`, pull requests and manual runs), and with
the rest of `tests/` before a release. CI's build, like a release's, builds the guest kernel
from its own commit.
They cover enrollment (single-use and expired tokens, re-enrollment with the same key,
removal), the session, inventory, heartbeats, workloads, and reconnecting after a hub restart,
a node restart and a partition (`fleet-enrollment`, `fleet-monitoring`, `fleet-resilience`);
a ceiling, stopping acquisition, drain, quarantine across a node restart, an external
runner's node draining and refusing a reset, and a reset that stops a leftover job process and
removes its job dir (`fleet-steering`); hubs and nodes of protocol version 1 beside version 2
(`fleet-mixed-versions`); and updates — a rollback on failed validation, a signature
required, an update surviving a restart, a rollout a node per wave (`fleet-update`). The web
UI and local mode have unit tests only.

`fleet-mixed-versions` skips in CI because `VK_V1` and `VK_HUB_V1` must name a
protocol-v1 `vk` and `vk-hub` (0.83.0 or 0.84.0). `fleet-update` and `fleet-target`
require `VK_NEXT` to name a newer `vk` and skip when it is unset. Trial updates
require 0.85.0 or later.
`fleet-update-everything` reads newer `vk`, `vk-hub`, `vk-gitlab` and `vk-registry`
binaries from `VK_NEXT_DIR`. For a local debug build, it can raise the versions in
copies instead. CI supplies the next minor version from `next-build.yml`.

Without a writable `/dev/kvm` or nested virtualization a script skips; CI and
`release-e2e.sh` set `E2E_REQUIRE_KVM=1`, which makes that a failure. The scripts also need
openssl and a registry to pull alpine.

### Topology

A fleet is one `vk` compose group, set up by `tests/fleet/lib.sh`:

- **primary** — `vk-hub serve`, over TLS with a certificate from a CA made for the run,
  driven through its CLI with `vk exec`. Only the primary boots with the group; it starts
  and stops its sibling services through `/run/vk/services`, as
  `fullvm-compose-ctl-e2e.sh` does, so a test starts, stops and restarts nodes from inside
  the fleet.
- **node services** — nesting guests of 1 GiB (alpine with nftables,
  `tests/fleet/node/Dockerfile`), with the `vk` under test shared in, as `vk-hub` is into
  the primary, so a code change rebuilds no image; a guest copies it to `/opt/vk/bin/vk` on
  its first boot and runs that copy, for an update to replace. A test enrolls each node from
  inside its guest with `vk node join`; the service then runs `vk node run`, started again
  on any exit, as a supervisor would, until the hub refuses the node for good. Their roots
  persist, so a node keeps its identity and its installed `vk` across a restart. A test sets
  a node's vk configuration before it boots; a managed runner is a gitlab-runner stand-in
  (`tests/fleet/node/gitlab-runner`), a process that quits on `SIGQUIT` as a runner with no
  jobs left does.

One more node runs on the test host itself, beside the compose group, enrolled through the
hub's port published on loopback (`vk publish`): the VMs it runs are the workloads
`fleet-monitoring-e2e.sh` watches come and go.

### Fault injection

| Fault | How |
|---|---|
| node stop, restart | stop or start the node's service from the primary |
| hub crash | kill `vk-hub` in the primary and start it again on the same database |
| partition | drop the node's traffic to the hub with nftables in its guest |

### Evidence

A script that fails prints the end of the hub's log, each node service's state and the end of
its log, and the end of the host node's log.

### What it does not cover

The suite runs no real gitlab-runner or CI jobs. The stand-in takes no jobs, so drain tests
wait for a runner that is slow to quit, and reset tests use a planted leftover process.
How GitLab spreads jobs over runners is measured on real CI hosts under real load.
