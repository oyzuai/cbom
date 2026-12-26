# The watch

Finds new releases of Go, Java, .NET, Node.js and OpenSSL, measures what each one does,
and holds that against what `oyzu-cbom` says. It uses no AI and never changes the
program. [docs/staying-current.md](../docs/staying-current.md) says what it is a part of.

```
cargo build --release
python3 watch/watch.py releases          # what is out, and what was measured
python3 watch/watch.py run               # measures what is new, and writes WATCHED.md
python3 watch/watch.py run --again       # everything, such as after a change to a reader
python3 watch/test_watch.py
```

It needs Linux on x86-64, Python 3.12, [gVisor](https://gvisor.dev)'s `runsc`, an ordinary
user (as root it refuses to run a release), a C compiler with make and Perl for
OpenSSL, and the `openssl` command for its own tests. Everything takes about 25 minutes
the first time, most of it for building OpenSSL.

| File | What it does |
| --- | --- |
| `libraries.toml` | What is watched |
| `releases.py` | Finds releases, and fetches one if its checksum is right |
| `box.py` | Runs a release without a network, secrets or a place to write to |
| `stacks.py`, `probes/` | Ask a release for all its names, write a use of each, and start a TLS client |
| `hello.py` | Reads what that client offers, outside the box |
| `reader.py` | Asks `oyzu-cbom` about the same uses and programs |
| `watch.py`, `report.py` | Compare the two, and write `measured/` and `WATCHED.md` |
| `service/` | Starts all of this every hour, and opens a pull request with the results |
| `decided.toml` | Names that have no algorithm, and why. Those of Go, Java and .NET are in `knowledge/` |

It also writes `knowledge/checked.json`: the releases with nothing open. `oyzu-cbom` has that
list inside it, and says so when a program was built with a newer Go, was compiled for a newer .NET, or comes
with a newer Java or .NET. A newer patch release is a note, and a newer line makes the answer incomplete.

## What it doesn't see

- It checks that the program names *an* algorithm for each name, and not that it is the
  right one. `measured/` has each answer, so a change shows in review. What TLS offers is
  compared exactly.
- Settings are only tried for Go. For the others it is what they do with nothing set.
- TLS is looked at from the client's side.
- It asks for each name with nothing around it. A reader that says nothing about
  `key.Bytes()` may well have named the key where it was made.
- The checksum of a release comes from the same place as the release, so it shows that it
  arrived whole and not who made it. Signatures aren't checked. The box is therefore
  what we rely on.

- `WATCHED.md` has names that come from the releases. Anything that could format the page is
  taken out of them, but whoever reviews results should still read them as a stranger's text.

## By itself

`service/` has a timer for systemd that looks every hour. **It isn't turned on anywhere
yet.** A look without anything new takes seconds, a release up to a minute, and OpenSSL
up to ten, because it is built from source. All of them together took 23 minutes.

| Part | Runs as | Has the keys | Runs releases |
| --- | --- | --- | --- |
| `cbom-watch-source` gets the program from `main`, and results that wait in a pull request | `cbom-publish` | Yes | No |
| `cbom-watch` builds the reader and measures | `cbom-watch` | No | In the box |
| `cbom-watch-publish` checks the results, and opens a pull request or adds to the open one | `cbom-publish` | Yes | No |

So someone who breaks out of gVisor is a user without rights and without a key, who can only
hand over files that are checked before anything uses them. They could still use the
network that this user has.

**There are two keys**, so that nobody who has both can change `main`:

- A deploy key for `oyzuai/cbom` that may write. The installer makes it, and its secret half
  never leaves the machine. It can push branches, but not to `main`: the organization's
  rule `pull-request-required` forbids that to everyone.
- A fine-grained token for `oyzuai/cbom` alone, with *Pull requests: read and write* and
  nothing else. It opens the pull request. Merging one needs *Contents: write*, which it
  doesn't have. Never use a classic token here: it could merge.

On Ubuntu 24.04, as root and from a checkout:

```
sh watch/service/install.sh                          # installs, starts nothing, shows the deploy key
install -m 0600 /dev/stdin /etc/cbom-watch/github    # paste the token, then Ctrl-D
systemctl start cbom-watch.service                   # once, to try it
systemctl enable --now cbom-watch.timer              # every hour
sh watch/service/install.sh remove                   # takes all of it away
```

Between the first two, the deploy key is added on GitHub under Settings, Deploy keys, with
write access.

The installer first looks for git, ssh, bzip2, curl, Python 3.12, gcc, make and Perl. If one
is missing it says so and changes nothing. Then it makes the two users, puts gVisor and a
released `oyzu` in `/opt/cbom-watch` if their checksums are right, lets gVisor make a
sandbox where Ubuntu forbids it, and copies the four units. The watch uses that `oyzu` and
no other. A run that fails shows in `systemctl --failed`; nothing sends an alert yet.
