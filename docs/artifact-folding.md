# Folding published files

Successive versions of a ZIP or gzip file often hold nearly the same content, yet share almost no
bytes: a small change upsets all that is compressed after it, so each version takes its full size
in the artifact store. `vk-registry fold` stores such a file decompressed, along with what it takes
to make the very same file again. Versions then share what they have in common. Readers see no
difference: same bytes, digest, size and paths.

Nothing is folded unless you ask for it. Either run the command, or add
[`[artifacts.fold]`](#folding-files-as-they-age) to the registry's configuration: the registry then
folds files by itself.

**vk-registry 0.142 and older cannot read a folded file.** See
[Before a downgrade](#before-a-downgrade).

## Folding files

```sh
# Show how much space folding would save, without changing anything
vk-registry fold --config /etc/vk-registry/registry.toml --dry-run product:iso/

vk-registry fold --config /etc/vk-registry/registry.toml product:iso/
vk-registry gc --config /etc/vk-registry/registry.toml
```

Folding alone frees no space: the next gc does. Until that gc, the store holds both the compressed
form and the decompressed form of each folded file. So there must be free room under the store's
`cap` before you fold.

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
- `--json`: print one JSON object per line. The field `event` is `file` for each file and `end` for
  the last line. It is `started` for the first line if a registry does the work, and `other` for
  each tag that `unfold --all` finds among the folds but that is not a fold.

If a registry serves the store, that registry does the work. It accepts the command only from root
and from the user that the registry runs as.

If no registry runs, the command does the work itself. Run the command as the user who owns the
store. Nothing else can open the store while the command runs: a registry started in the meantime
fails to start. Start the registry again once the command is done.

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

The exit status is:

- `0`: complete. Files that were left as they are do not change this status.
- `1`: failed. A target does not exist, the store cannot be read, or files are still folded after
  `unfold --all`.
- `2`: wrong usage.
- `3`: incomplete. Some files failed, or the store is full. The output says which files, and why.
- `4`: not possible now, or interrupted. Run the command again later. This happens when:
  - another `fold` or `unfold` is running;
  - a gc or an update is under way;
  - the registry is read-only, or does not answer;
  - a process that worked on a file was killed, as happens when the machine is short of memory.

`fold` and `unfold` can be interrupted at any point, even by a crash. The files stay readable, and
the same command, run again, continues where the interrupted one stopped. The next gc removes what
the interrupted command stored but did not use.

## Folding files as they age

```toml
[artifacts.fold]
after = "48h"   # the default
```

With this section, the registry folds by itself the files that were published at least `after` ago,
in every publication root. `after` is a number followed by `s`, `m`, `h` or `d`. Restart the
registry after you change the section. The registry does not start if it cannot read the value.

**When a file is folded:**

- The age of a file counts from its publication, whatever date the file itself bears. Publishing the
  directory again with the same entry for the file does not reset the age. Three things reset it:
  uploading the same bytes again, publishing the file at another path, and recording another job or
  author for the file.
- The registry looks for files to fold in rounds. There is a round every hour, or every `after` if
  that is shorter. The first round comes 5 minutes after the registry starts, or sooner if `after`
  is shorter than 5 minutes.
- In a round, the registry folds one file at a time, the oldest first. The files it already tried
  come after the others. Readers go first: a fold starts only while no reader waits for a file to be
  rebuilt.
- The registry folds nothing by itself while it is read-only.
- You can still run `vk-registry fold`, and the command goes first. The registry stops folding the
  file it is working on, and folds that file later.

**When a file is not folded:**

- The registry leaves the same files as `vk-registry fold` does.
- If a file does not gain enough, the registry tries it again once another file of the same
  `ROOT:TOP/` is folded.
- If a file takes too long, or if the process that works on it is killed, the registry tries it
  again in a later round.
- After three tries, the registry leaves the file alone until 30 days after the last try.
- If a file cannot be taken apart, the registry does not try it again.
- To have any of these files tried at once, run `vk-registry fold` on the file.
- When a process is killed or cannot be started, the round ends. The host may be short of memory, so
  the registry waits for the next round.

**Room in the store:** folding needs a regular gc, because only a gc frees the space. To leave room
for uploads and for readers, the registry ends the round in three cases:

- Less than a tenth of the `cap` would be left. Folding starts again after the next gc.
- Folding would have added more than a tenth of the `cap` since the last gc. Folding starts again
  after the next gc.
- Less than 5 GiB would be left free on the disk. Of these 5 GiB, 4 GiB are kept for the temporary
  copies made for readers. The space that such copies already take is deducted from the 5 GiB. The
  registry tries again in the next round.

A large upload may still find the store full. A file that alone would add more than a tenth of the
`cap` is left as it is.

**What the log says:** the registry logs one line for each file folded, and one line for each round
that did something or was cut short. If a round was cut short, its line ends with `stopped:` and the
reason, such as `stopped: the registry is read-only`. A lack of room is logged once, then again
after a gc if there is still no room:

```text
vk-registry: fold: product:iso/a.zip (49.0 MiB): folded: 11.2 MiB added, up to 48.1 MiB for a gc to free
vk-registry: fold: round ended: 1 file folded: 11.2 MiB added, up to 48.1 MiB for a gc to free
```

`vk-registry status --root <artifact root>` shows how many files are folded: it is the number of
tags of the repository `folds`.

To stop, remove the section and restart the registry. The files already folded stay folded. A
release that does not know the section does not start while the section is there.

## Unfolding files

`unfold` is refused while the configuration has an [`[artifacts.fold]`](#folding-files-as-they-age)
section, because the registry would fold the files again. Remove the section and restart the
registry first.

`vk-registry unfold` stores folded files again as they were before folding. It takes the same
arguments as `fold`, except `--dry-run`. A file that cannot be made again within the time and memory
limits counts as failed.

`unfold` needs free room under the `cap` and on the disk. If a gc has freed the compressed form of
a file, `unfold` stores that form again, at its full size, less the parts that several files share.
The decompressed form is freed only by the next gc, so until that gc the store holds both forms. The
disk also holds a temporary copy of the file that is being unfolded.

If the store is full, `unfold` says so for each file that does not fit, and continues with the other
files. Run a gc, or raise the `cap` and restart the registry, then run `unfold` again.

## Before a downgrade

1. If the registry's configuration has an `[artifacts.fold]` section, remove it and restart the
   registry. While the section is there, `unfold` is refused, and an older release does not start.
2. Run `vk-registry unfold --all --config FILE` until it exits 0: no folded file is left then.
3. Stop the registry and install the older release. The older release ignores the file `.fold-tried`
   in the artifact root, where the registry notes the files it could not fold. You may remove that
   file.

If you skip step 2, the older release fails to read every folded file whose compressed form a gc has
freed. These files are not lost: a gc by the older release keeps their decompressed form, and the
files can be read again once you install a release that supports folding.

After such a return to a newer release, run a gc with the newer release before you run
`unfold --all`. The older release may have removed files that were no longer published but kept
their decompressed form, and `unfold` fails on those files.
