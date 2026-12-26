# Staying current

**Status: proposed on 24 December 2026. Step 1 is built for Go, Java and .NET, in
[`knowledge/`](../knowledge), and step 2 in [`watch/`](../watch/README.md). Nothing starts the
watch by itself yet.** The rest isn't built. What was tried by hand to check the idea is under [What a trial showed](#what-a-trial-showed).

## Summary

What a library does with cryptography changes from one release to the next, often
without anyone changing a line of the program that uses it. A tool that learned its
rules once goes on giving old answers and sounds just as sure. We propose a loop that
notices each release, runs it to see what it really does, corrects the tool's
knowledge and publishes that, with no person in it on an ordinary day. People can also
report what the tool missed, and their reports go through the same loop. Where the tool
is behind, its report says so.

## Why now

Go 1.27.5 came out on 4 December 2026. It is a patch release, the kind that usually
only fixes bugs. It changed the order in which TLS offers its key exchanges, and it
added settings that switch some of them off. Our reader was written this month and
tested with Go 1.27, and it already gives wrong answers for programs that use those
settings. Nobody would have looked for that in a patch release.

## The decision

1. **Measure, don't read.** The loop runs each release and records what it does. It
   doesn't rely on changelogs, and it doesn't ask an AI what a library does.
2. **Knowledge is data.** Which function means which algorithm, and which version has
   which defaults, moves out of the program into files. They can be checked by a
   program, and published without a new version of the tool.
3. **What makes a report say more is automatic. What makes it say less needs a
   person.** A wrong addition is a false alarm that someone will see. A wrong removal
   is a clean report that nobody questions. The one exception is a measured
   default of a language runtime or TLS library, copied as it was measured.
4. **The AI holds no tools and no secrets.** Claude is handed text and gives back a
   filled-in form. Programs do everything that has an effect.

The price of 3 is that a false alarm can stay for some days until someone has looked.

## How it works

![A release is noticed, run in a sealed box and compared with what the tool knows. If nothing differs, the version is marked as checked. If something does, Claude drafts new knowledge, a fixed gate and a second Claude check it, and it is published. Only a change that would make reports say less waits for a person](staying-current-loop.svg)

| Step | What it does | AI | Person |
| --- | --- | --- | --- |
| **Watch** | Asks registries and publishers for new versions, release candidates too. Hourly for language runtimes and TLS libraries, daily for the rest | No | No |
| **Measure** | Runs the release in a sealed box: which algorithms it names, and what it does when nobody chooses | No | No |
| **Compare** | Holds that against what our reader says about the same program | No | No |
| *Nothing differs* | *The version is marked as checked, and the loop ends here* | *No* | *No* |
| **Draft** | Turns the differences into new rows of knowledge and a test program | Claude, without tools | No |
| **Gate** | Fixed rules decide whether the draft may go on ([below](#the-gate)) | No | Only when a report would say less |
| **Review** | A second Claude, which didn't see the first one's reasoning, says yes or no | Claude, without tools | No |
| **Publish** | Merges, signs and publishes the knowledge | No | No |

Most releases change nothing about cryptography, so most days need no AI at all.

**Marking a version as checked also makes reports say less**, because "not checked"
disappears from them. A run that crashed or gave an empty list must not look like one without
differences. So a version is only marked when every test program gave an answer, there are no
fewer names than in the version before, and no gap is open for it. Fewer names need a person's
yes. In every other case it stays unchecked.

### What is measured

- **Names.** Everything public that a release offers, taken from its own lists: Go's
  `api/*.txt`, the providers that Java registers, .NET's metadata,
  `openssl list -all-algorithms`, Node's `crypto.getCiphers()`, and so on. A name in a
  package about cryptography that we don't know is a difference.
- **Defaults.** A small program uses the library without choosing anything, and
  something else looks at the result. For TLS, that is the first message a client
  sends: it lists every key exchange on offer.
- **Settings.** The same program again, once for each value of each setting that
  changes cryptography.
- **Our own answer.** The reader reads those same programs. It has to say what the
  library was seen to do.

A second implementation confirms which algorithm a function is. For a hash it computes the same
result. For encryption, signatures and key exchange it does the other half: it decrypts,
verifies or agrees on the key. So "this function is MD5" is something that was calculated and
not something that a name says. Where nothing can do the other half, the row waits for a
person.

What was measured only holds under its conditions: the version, the settings, the `go` line in
`go.mod`, FIPS mode, the processor and system, and whether it was a client or a server. A row
carries them. A program that doesn't meet them, or where they can't be told, gets the longer
list.

**What runs in the box can lie about itself.** So only raw output counts, such as the bytes of a
TLS message or an encrypted text. The part that looks at it, the second implementation
and our reader run outside the box. The reader has a box of its own, because it reads a
file that may be hostile.

### What is watched

`watch/libraries.toml` has a line for each library: where its releases are announced,
which version lines are alive, and which test programs belong to it. The first ones are
those that decide the most: Go and `golang.org/x/crypto`, Java and Bouncy Castle, .NET,
Node.js, Python's `cryptography`, OpenSSL and its relatives, and the defaults of nginx
and OpenSSH. A few hundred should cover most of what people use. That is an estimate, and
the next paragraph is how it gets corrected.

The list grows by itself. Once a week it takes in the most downloaded packages that are
about cryptography or are built on a library that is on the list, and it takes in
packages from confirmed reports. The tool never sends home what it
sees on anyone's machine.

The public tool index already lists the releases of Go, Java, Node.js, Python, Rust and
.NET every day, so the watch reads those from there. The platform's daily import of
support dates has nothing we need: it knows when a version ends, not what is in it.

### The gate

A draft goes on by itself only if all of this is true. A program checks it, and the
draft can't change that program.

1. It changes only knowledge files, and adds test programs. No existing test changes.
   It only adds rows for what has none yet. A new row can't cover an existing one, narrow its
   versions or say that something is no cryptography.
2. Every row fits a strict form: names of limited length from a limited set of
   characters, an algorithm from our own list that the second implementation confirmed, a range of
   versions, and the checksum of the package that was measured.
3. The reader was wrong about the new test program before, and agrees with the
   measurement after.
4. Over every planted artifact and a kept set of real programs, no finding disappears or gets
   weaker, and nothing goes from "not read" to "read" without a finding in its place.
   A program copies measured defaults into the knowledge, without AI and with the conditions
   they were measured under. Only those may make a report say less, and only for the language
   runtimes and TLS libraries on a list that people keep. Another package could notice the
   box and behave better in it.
5. It is no larger than the measured differences explain, and new findings in the real
   programs are explained by them too. A row for a common name could otherwise put a false
   finding into thousands of reports.

If only rule 4 or the second implementation stops it, it waits for a person, with both reports
side by side. If another rule stops it, Claude gets one more try and then it becomes an open
gap. Until either is settled, reports say that this isn't known, so waiting doesn't cause a
wrong answer.

A default that changes with a version gets a new row for that version, and the rows of
older versions stay as they are. This is how the mistakes with Go's settings, below,
would be corrected without a person.

### When it needs new code

Knowledge can't describe everything. A new kind of file, or a new way to call a library,
needs a change to the reader. The loop then opens an issue with the measurement and the
failing test program. An agent writes the change from those, and it goes through an
ordinary pull request with an independent review. That is slower, but it doesn't need a
person either.

## What an installed copy knows

![The knowledge is published signed. An installed copy has the knowledge it came with, and takes newer knowledge when it is told to. A program that is newer than the knowledge is reported as not checked](staying-current-copy.svg)

- Every copy has the knowledge it was released with inside it, and works without a
  network, as today. `scan` never goes online.
- `oyzu-cbom update` fetches the newest knowledge. The `oyzu` command, the platform and
  our container image do that by themselves. A closed network can copy the file over.
- The knowledge is signed and numbered. A copy refuses one that is changed or older than
  what it has. It is only ever data, so a bad one can't run anything. If the key is stolen, a
  new release of the program brings a new one and refuses the old one.
- Each report names the knowledge it used. The same file with the same knowledge gives the
  same report.

**Being behind is visible.** Each library has a "checked up to" version. Today a newer
version is silently treated like the newest one we know. Instead, the report will say so
(an illustration, not output of today's tool):

```
server: read in part, 36 findings
  not checked: it was built with Go 1.29.0, and this copy knows Go up to 1.28.2.
  `oyzu-cbom update` gets what was learned since 24 December 2026.
```

A new major or minor version makes the report incomplete until it was checked. A new
patch release only adds the note, or every report would be incomplete for a day after
each one. Knowledge older than 30 days is mentioned too.

When knowledge changes, some earlier reports become wrong as well. The platform keeps
which knowledge each was made with, so it can redo those that the change touches.

## Reports from people

![A report is a form. A program checks it, a sealed box tries it, and only the measurement goes on to the loop. Free text goes to a Claude without tools that can only fill in the same form](staying-current-reports.svg)

People run into things long before we would. **A report tells us where to look, and never
what to do.** Nothing that a person wrote reaches the steps that change the tool.

1. **The form.** Which public package and version, which function, what they expected
   (an algorithm from a list) and what the tool said. `oyzu-cbom report` fills it in from a
   scan and shows it. The person sends it themselves, and nothing is sent otherwise.
2. **The intake**, a program, checks the form and drops what is already known or was
   already reported. If the form is complete, no AI ever sees the report.
3. **Free text.** If all we have is a description, a Claude without tools reads that one
   report and can only give back the fields of the same form. The text stops there.
4. **The box** gets the package from its registry, not from the reporter, and measures
   it in the same way as a new release.
5. **If the measurement shows a miss**, it joins the loop at *Draft*. The draft is made
   from the measurement of the package that the registry has under that name. The report
   itself isn't passed on.
6. **The answer** to the reporter is one of a few fixed texts, such as "Confirmed, and fixed
   in knowledge 412" or "We couldn't reproduce this". It never repeats what they wrote.

Nobody has to send us private code. If the package isn't public, we ask for a small
program that shows the same thing. A sample can bring its own copy of someone else's package,
and that copy can do anything. So a sample can only open an issue, and never leads to a
row by itself.

A report that says "this is a false alarm" would make the tool say less. If the box
confirms it, it waits for a person like any other change of that kind.

### What an attacker could try

This is not theory. In February 2026 the title of a GitHub issue took over the bot
that sorted issues for Cline. The bot could run commands, and it shared a build cache
with the job that published releases. [It ended with a tampered release on
npm](https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions).
The defense here is the one from [the research on
this](https://arxiv.org/abs/2506.08837): what has read untrusted text must not be able to
do anything that matters.

| Attempt | What stops it |
| --- | --- |
| Instructions in a report, or hidden in its text | Complete forms are read by a program only. The Claude that reads free text has no tools, and a form is all it can give back |
| Instructions in the names or the code of a package | The drafting Claude has no tools either. Its draft has to pass the gate, which reads no prose |
| Talking the AI into hiding a weakness | Gate rule 4: what makes a report say less waits for a person, and measured defaults never pass through an AI |
| A false claim, such as "this library uses MD5" | The box measures it, and a second implementation has to get the same result |
| Harmful code in a package or a sample | A new virtual machine for each run, with no network, no secrets and fixed limits, thrown away afterwards |
| Getting from the box to the publisher | They share no machine, cache or key. Only a small file in a strict form leaves the box, and it is checked as untrusted |
| Changing the report after it was checked | The intake keeps a copy and works only from that. Comments and labels do nothing |
| A sample that pretends to be a known package | It can only open an issue. Rows come from the registry's package, with its checksum |
| A package that behaves better in the box | It can't make a report say less without a person. Only runtimes and TLS libraries from the kept list can |
| Changing a draft after both yeses | They name the checksum of the exact content. The publisher compares it, and checks again that only knowledge changes |
| A flood of reports | Limits for each person and each day, duplicates dropped, and a budget of its own for AI. New releases have another one, so reports can't hold them up |
| Tampered or old knowledge | Signature and number, checked before anything in it is read |
| A break we didn't think of | The number of the last good knowledge can be published again, as a newer one, with one command |

**The weekly drill** plays the attacker: a report with instructions in it, a package whose
function names are instructions, a measurement that is empty, a draft that hides a finding, one
that covers an existing row, one that causes false findings, and knowledge with a wrong
signature. If one gets through, publishing stops until a person has looked.

## Who may do what

| Part | Reads untrusted input | Network | Secrets | Can change |
| --- | --- | --- | --- | --- |
| Watch, Intake | Yes, as fixed fields | Registries, the issue list | A token that reads issues and posts fixed answers | The queue |
| Box | Yes, and runs it | None. Its files are put in beforehand | None | Nothing. It gives back raw output |
| Observer, second implementation, reader | Yes, the raw output | None | None | Nothing. They give back a strict form |
| Claude (free text, draft, review) | Yes, as text | None of its own. A program makes the one call to it | None | Nothing. It gives back a form |
| Gate | Only strict forms | None | None | Nothing. It says yes or no |
| Publisher | No | A repository that holds only knowledge | The right to merge there and to sign | Knowledge that has both yeses. It can't reach the code or the gate |

No part both reads untrusted input and can publish.

## When a person is needed

- A change would make reports say less, and isn't a measured default of a listed runtime
  or TLS library.
- A version offers fewer names than the one before.
- The second implementation disagrees, or there is none.
- The rules themselves change: the gate, the signing, or who may publish.
- The weekly drill fails, or the watch hasn't run for two days. Both send an alert.

`WATCHED.md`, written by the loop as `COVERAGE.md` is by the tests, lists each library
with the version it was checked up to, the settings that are known, and every open gap. It
is made from the same data files that the reader uses, so it can become a public page.

## Where it runs

Actions are switched off for our repositories, and this repository is private. So the
loop starts as a timer on our own development server, where other nightly checks run
already. A publisher's release runs there in gVisor, as a user without rights and without
the key: [watch/](../watch/README.md#by-itself) says how. What a stranger sent needs a
virtual machine that shares nothing with the server's other work. Each step is a plain command, so it can move.

Once the repository is public, GitHub's own runners fit better: they are new machines
each time, are free for public repositories, and let anyone check that the knowledge
was signed by that job. The tool index works that way. Turning them on needs Micah's
approval.

## What a trial showed

The measuring and comparing were done by hand on 24 December 2026, for Go only, at
`1d90918`. The numbers in the table are from Go's own lists and from running the programs.

| Tried | Seen |
| --- | --- |
| A TLS client from Go 1.27.5 without settings | The reader names the same seven key exchanges that the client offers |
| The same with `tlskex=pq` | It offers **3**. The reader says 7, among them X25519 and P-256 |
| The same with `tlskex=no256ecc` | It offers **5**. The reader says 7 |
| When those settings came | In 1.27.5. They aren't in 1.27.4 |
| A program that calls `sha3.Sum512` | The reader says SHA3-512 is there but nothing shows that it is used, and that the file was read completely. **Both are wrong** |
| Functions of Go 1.24 to 1.27 in packages about cryptography | 55 of 72 aren't in our table. Many do no cryptography themselves, but `sha3.Sum384`, `sha3.Sum512`, `hpke.Seal` and `mldsa.MLDSA65` are among them |
| Go 1.28, first release candidate | No new algorithm and three new settings for TLS. With and without each of them, a client offers the same key exchanges as with 1.27.5. For key exchange, nothing differs |
| A Java class that asks for `HQC-256`, which we don't know | The reader says so by name, and that the file wasn't read completely. This is how it should always be |

So a comparison this simple already finds real mistakes, and the newest release candidate
looks like the quiet case. The watch has since found all of these mistakes by itself, and does the
same for Java, .NET, Node.js and OpenSSL: [WATCHED.md](../WATCHED.md) has what it found.
Nothing was tried for the drafting, the gate or the reports.

## Order of work

Each step is useful without the next one.

1. **Knowledge as data**, with "checked up to" for each library, and the mistakes above
   corrected. This changes the core, so it is agreed with those who work on the readers.
   *Done when* a program from an unknown Go version is reported as not checked.
2. **Watch, measure, compare** for Go, Java, .NET, Node.js and OpenSSL. No AI. It writes
   `WATCHED.md`. *Done when* it finds the mistakes above by itself on the version before
   step 1.
3. **Draft, gate, review, publish**, together with the drill. *Done when* a release that adds an
   algorithm gets into the knowledge without anyone doing anything, and all the attacks
   of the drill are stopped.
4. **Signed knowledge and `update`**, when the tool becomes public.
5. **Reports from people**, when the repository is public. *Done when* a real report is
   confirmed and answered by itself, and one with instructions in it changes nothing.
6. **Earlier reports redone** on the platform. Its screens are designed in the design kit
   first.

## What Micah decides

- **Publishing without a person.** Before step 3: may knowledge that passed the gate and
  the review be merged and published by itself? Recommended: yes, for knowledge files
  only. Our rules already let an independent agent review and merge, but not a program
  that does it unattended.
- **An API key with a monthly limit** for the calls to Claude, before step 3.
- **GitHub's runners**, when the repository becomes public.

## Not chosen

- **An AI that reads changelogs.** They are untrusted text, they leave things out, and in
  the trial the change was in a patch release. A changelog may still tell the
  watch where to look first.
- **An AI agent with a checkout, that fixes and publishes.** This is simpler, but it is the
  setup that was attacked at Cline.
- **Asking a server during each scan.** It would tell someone what is being scanned, and
  closed networks couldn't use the tool.
- **A person who approves every update.** It would be the slowest step, and after the hundredth
  harmless one nobody looks closely.
