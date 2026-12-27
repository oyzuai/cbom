# Scoreboard

How much of the cryptography in real projects do the open source tools find? Here three
of them look at the same twelve Java and Python projects, and what they list is held
against what is really there. `scoreboard/scoreboard.py` writes this page. For more tools and
more languages, see [how oyzu-cbom compares](docs/comparison.md).

## Projects that our tool had never seen

These are the fair ones. Nobody had tried `oyzu-cbom` on them before, and the numbers are
those of the very first look, with nothing fixed after it.

<!-- BLIND -->

## Projects that our tool was tried on before

It was made better with jsch and xmlsec, and it already knew the other three by name, as
libraries that programs use. So these only say where each tool stands, not which one is better.

<!-- KNOWN -->

## After we fixed what the first look showed

We then taught `oyzu-cbom` what it had missed, and looked again. So these are no longer
projects that it had never seen, and the numbers above stay as they were. They only show
that a miss gets fixed. The other tools didn't get such a second chance.

What a project wrote itself, such as the PKZIP cipher in zip4j, is listed for the finished
file too, but doesn't count in the last column: there it is only known to be in the file,
and not that the program asks for it.

<!-- LATER -->

## The tools

<!-- TOOLS -->

Only Java and Python are here, since those are what all three read. What our tool can
read besides them, and what it can't, is in [COVERAGE.md](COVERAGE.md).

## How it is counted

- **What is really there** was listed by hand, by reading the source, by the makers of
  `oyzu-cbom`. That is a reason to check it: each algorithm in
  `scoreboard/projects.json` has a file and a text in it to look up. If one is missing
  or wrong, please say so.
- An algorithm counts once for each project, whatever its mode or key size. A name that
  can mean several, such as `EC` or `XDH`, counts for each one that is there.
- It counts if the code can ask for it, even if a setting or a document decides whether it
  does. Ciphers that the project wrote itself count too, however weak they are.
- Random numbers, checksums, Kerberos and the mask function inside of RSA are left out for
  everyone.
- Whether the place that a tool names is right isn't counted.

## What each one misses

<!-- DETAILS -->

## Do it again

```
python3 scoreboard/scoreboard.py fetch /tmp/projects
python3 scoreboard/scoreboard.py run /tmp/projects oyzu-cbom target/release/oyzu-cbom
python3 scoreboard/scoreboard.py run /tmp/projects cbomkit PATH/TO/cbomkit
python3 scoreboard/scoreboard.py run /tmp/projects cdxgen PATH/TO/cbom
python3 scoreboard/scoreboard.py write
```

It downloads the projects from Maven Central and PyPI and checks their digests. None of
their code is run. What the tools found is kept in `scoreboard/found.json`, and
`scoreboard/tools.json` says how each one was started.
