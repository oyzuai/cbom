# AI policy

You can use AI to write code for this project. You can't use it to replace yourself. Every
contribution has a person behind it who understands it, answers for it, and is there when we
have questions.

## What we ask of you

**Understand every line.** Read all of it before you send it. You should be able to explain
what each part does, why it's done that way, and what happens when it goes wrong, without
asking an AI. If you can't, it isn't ready.

**Run it yourself.** Run the [checks](CONTRIBUTING.md#set-up), and try the change on a real
file. An AI telling you that the tests pass doesn't count.

**Say what you used.** Name the tool in the pull request and say what it did: "Claude Code
wrote the parser and I wrote the tests", for example. You don't have to mention completing a
line, fixing spelling or translating.

**Speak for yourself.** Write the description, the issue and your answers in review in your
own words. If you quote an AI, mark the quote and say what you make of it. If English isn't
your first language, using a translator is fine.

**Sign it yourself.** Your `Signed-off-by` says that you have the right to submit the change.
That is a legal statement, so only a person can make it. An AI tool can be named as
`Co-authored-by` or `Assisted-by`, never in a sign-off.

## What we don't accept

- **Pull requests, issues, reviews or comments that an agent sent on its own.** A person
  decides to send each one, and has read it first.
- **Changes the sender can't explain.** "The AI did it that way" isn't an answer.
- **Review comments pasted into an AI, with its answer pasted back.**
- **Problems nobody has verified.** If an AI found a bug or a security hole, reproduce it
  before you report it, and send us the file or the steps.
- **Text that is there for our tools and not for us**, such as hidden instructions to an
  automated reviewer. That gets you blocked the first time.

We close what breaks these rules, usually with a link to this page and no further review.
You're welcome to come back with something that follows them. Whoever keeps doing it is
blocked.

This isn't about how good you are. If you're new and unsure about a part of your change, say
so, and we'll gladly look at it together.

## Why we're strict

A change takes minutes to generate and much longer to review. When the sender hasn't
understood it, all of that work falls to the reviewer. This is also a security tool that
people run on files they don't trust, and a mistake in it can make a dangerous file look
clean. Someone has to have thought about each change, and that has to start with you.

## How we use AI ourselves

A lot. Most of oyzu-cbom was written with Claude, as the commit history shows. Our own agents
open pull requests here, review them and merge them, and they do that through the
maintainers' accounts.

The rules above are for contributions from outside. Our agents work for the maintainers of
this project, who decide what gets built and answer for everything that is merged. The same
[tests and security scans](docs/checks.md) run on our changes as on yours. Only the form and
the sign-off are for contributions from outside.

If you find something in our code that looks like nobody thought about it, please
[tell us](https://github.com/oyzuai/cbom/issues/new/choose).
