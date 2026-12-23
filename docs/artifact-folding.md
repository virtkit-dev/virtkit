# Folding published files

Successive versions of a ZIP or gzip file often hold nearly the same content, yet share almost no
bytes: a small change upsets all that is compressed after it, so each version takes its full size
in the artifact store. `vk-registry fold` stores such a file decompressed, along with what it takes
to make the very same file again. Versions then share what they have in common. Readers see no
difference: same bytes, digest, size and paths.

Nothing is folded until you run the command.

**vk-registry 0.143 and older cannot read a folded file.** See
[Before a downgrade](#before-a-downgrade).

## Folding files

```sh
# Show how much space folding would save, without changing anything
vk-registry fold --config /etc/vk-registry/registry.toml --dry-run product:iso/

vk-registry fold --config /etc/vk-registry/registry.toml product:iso/
vk-registry gc --config /etc/vk-registry/registry.toml
```

Folding alone frees no space: a gc does, once its grace period has passed (1 day by default, see
`--grace-days`). The grace period counts from the last time that the data was stored or used. Until
then, the store holds both the compressed form and the decompressed form of each folded file. So
there must be free room under the store's `cap` before you fold. The disk also needs free space for
the decompressed content of one file, plus 1 GiB.

The arguments are:

- `ROOT:TOP/[PATH]`: a published file, or a published directory, which stands for all the files
  below it. You can give several. Only the current content of a directory is folded, not the
  earlier versions that its history keeps.
- `--all`: use this option instead of `ROOT:TOP/[PATH]`. `fold --all` works on every file of every
  publication root. `unfold --all` works on every folded file, even if the file is no longer
  published.
- `--config FILE` or `--socket PATH`: one of these two options is required. `FILE` is the
  registry's config file. `PATH` is the socket `.fold.sock` in the registry's artifact root, and
  works only while the registry runs.
- `--dry-run`, for `fold` only: take the files apart and say how much space folding would save, but
  store nothing. If several files share content, the result is what you would get by folding the
  files in the order in which they are printed.
- `--json`: print one JSON object per line, as described in [JSON output](#json-output).

If a registry serves the store, that registry does the work. It accepts the command only from root
and from the user that the registry runs as.

If no registry runs, the command does the work itself. Run the command as the user who owns the
store. Nothing else can open the store while the command runs: a registry started in the meantime
fails to start. Start the registry again once the command is done. Do not run the command while a
registry of release 0.143 or older is being updated: the command could lock the store before the new
release opens it, and the new release would then fail to start.

Each file is processed once, even if the file is published under several names. The command prints
one line per file, with the size of the file, the space added to the store and the most space that
a gc can free. The gc frees less than that if other files still use some of the same stored data.

A file is left as it is in the following cases, which do not count as failures:

- the file is neither a ZIP nor a gzip file, or nothing in the file can be decompressed;
- the file is 1 MiB or less, or over 256 MiB;
- folding the file would add more than 80% of the space that a gc could then free;
- the file is revoked, or already folded;
- the file cannot be taken apart and made again within the time and memory limits.

On a busy machine, folding a file of 50 MiB took 40 to 80 seconds, and folding a file of 256 MiB
took 3 minutes. The registry folds one file at a time and gives priority to readers: it starts to
fold a file only while no reader waits for a file to be rebuilt.

Once a gc has freed the compressed form of a file, the first reader of that file waits while the
registry rebuilds the file. This took 10 to 17 seconds for 50 MiB, and 50 seconds for 256 MiB. The
registry keeps the rebuilt copy for a while and serves it to the next readers.

Whether folding is worth it depends on the files. Three successive builds of a 49 MiB ZIP took
139 MiB in the store, and 28 MiB once folded. Three successive builds of a 161 MiB ZIP took 169 MiB,
and 41 MiB once folded. Folding saves nothing for a ZIP whose content hardly compresses. Run `fold`
with `--dry-run` to find out how much your files would save.

`vk-registry status --root <artifact root>` shows how many files are folded: it is the number of
tags of the repository `folds`.

The exit status is:

- `0`: complete. Files that were left as they are do not change this status.
- `1`: failed. For example, a target does not exist, or the store cannot be read.
- `2`: wrong usage.
- `3`: incomplete. Some files failed, or the store or the disk is full. The output says which files,
  and why.
- `4`: not possible now, or the work was cut short. Run the command again later. This happens when:
  - another `fold` or `unfold` is running;
  - a gc or an update is under way;
  - the registry restarts, does not answer, or is read-only. A read-only registry also refuses
    `--dry-run`;
  - a process that worked on a file was killed, as happens when the machine is short of memory;
  - the work on one file took more than 1 hour, including the time spent waiting for readers or for
    a gc.

`unfold --all` exits 0 only if no file is folded any more.

`fold` and `unfold` can be interrupted at any point, even by a crash. The files stay readable, and
the same command, run again, continues where the interrupted one stopped. A gc removes what the
interrupted command stored but did not use, once the grace period has passed.

## Unfolding files

`vk-registry unfold` stores folded files again as they were before folding. It takes the same
arguments as `fold`, except `--dry-run`. A file that cannot be made again within the time and memory
limits counts as failed.

`unfold` needs free room under the `cap` and on the disk. If a gc has freed the compressed form of
a file, `unfold` stores that form again, at its full size, less the parts that several files share.
A gc frees the decompressed form once the grace period has passed. Until then, the store holds both
forms. The disk also needs free space for a temporary copy of the file that is being unfolded, plus
1 GiB.

If the store is full, `unfold` says so for each file that does not fit, and continues with the other
files. Run a gc, or raise the `cap` and restart the registry, then run `unfold` again.

## JSON output

With `--json`, `fold` and `unfold` print one JSON object per line. The field `event` tells what the
line describes. Later releases may add events and fields: ignore those that you do not know.

| `event` | When | Other fields |
|---|---|---|
| `started` | the first line, if a registry does the work | `params`: what the command asked for |
| `file` | once per file | see below |
| `other` | for each tag that `unfold --all` finds among the folds but that is not a fold | `tag` |
| `end` | the last line | see below |

There is no `end` line if the usage is wrong (exit status 2), or if the command itself is killed.

The fields of `file` are:

| Field | Meaning |
|---|---|
| `path` | the first path at which the file was found. For `unfold --all`, the same digest as in `file` |
| `file` | the digest of the file's description in the store, `sha256:…`. It is not the digest of the file's content |
| `result` | `folded`, `plan` (`--dry-run` would fold the file), `unfolded`, `left` (left as it is) or `failed` |
| `size` | the size of the file in bytes, if it could be read |
| `added` | the bytes added to the store. For `plan`, and for a file that is left because folding saves too little, the bytes that folding would add |
| `frees` | the most bytes that a gc can then free |
| `reason` | why the file was left or failed |
| `retry` | `true` if the file was left for a reason that may pass: run the command again |

The fields of `end` are:

| Field | Meaning |
|---|---|
| `status` | `complete` (exit status 0); `incomplete` (3); `again`, `busy`, `starting`, `read-only`, `handing-over` or `cancelled` (4); `failed` or `refused` (1) |
| `op` | `fold`, `plan` or `unfold` |
| `summary` | the number of `files` processed, among them `done`, `left`, `retry` and `failed`; the number `not_reached`; the bytes `added` and `frees` |
| `reason` | what went wrong |
| `running` | for `busy`: the run that is under way |

A field that does not apply is absent.

## Before a downgrade

1. Run `vk-registry unfold --all --config FILE` until it exits 0: no folded file is left then.
2. Stop the registry and install the older release.

If you skip step 1, the older release fails to read every folded file whose compressed form a gc has
freed. These files are not lost: a gc by the older release keeps their decompressed form, and the
files can be read again once you install a release that supports folding.

If a vk-hub sends the update to the older release, the registry refuses the update as long as a file
is folded.

After such a return to a newer release, run a gc with the newer release before you run
`unfold --all`. The older release may have removed files that were no longer published but kept
their decompressed form, and `unfold` fails on those files.
