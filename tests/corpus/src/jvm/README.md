# JVM reader fixtures

`bash tests/corpus/jvm-real.sh` builds the compiler fixtures. Select the
compilers below before running it. The fixtures contain only classes from these
small sources, which are distributed under the repository license. The script
uses Python 3 to put the classes into ZIP archives in a fixed order.

| Fixture prefix | Compiler | Executable selected by | Options |
| --- | --- | --- | --- |
| `groovy25-` | Groovy 2.5.23 | `GROOVY25_GROOVYC` | Default call sites, including `groovy25-url.jar` |
| `groovy30-` | Groovy 3.0.22 | `GROOVY30_GROOVYC` | Default call sites, with `--indy` for `groovy30-indy-get.jar` |
| `groovy40-` | Groovy 4.0.24 | `GROOVY40_GROOVYC` | Default `invokedynamic` |
| `clojure112-` | Clojure 1.12.0 | `clojure` on `PATH` | Ahead-of-time `compile` |
| `scala213-` | Scala 2.13.15 | `SCALA213_SCALAC` | Default JVM target |

`python3 tests/corpus/jvm.py` writes the source-only jar containing
`samples/clojure_call.clj` and the handwritten class fixtures in
`tests/made/jvm`. The hostile tests use those classes to exercise string
concatenation and deliberately mixed bytecode patterns. Commands for building
the separate comparison sources with Scala 3, Groovy 4 and Clojure 1.12 are below.

```sh
mkdir -p .scratch-jvm/groovy .scratch-jvm/clojure
scalac -release:17 -d .scratch-jvm/scala3-compiled.jar tests/corpus/src/jvm/ScalaThree.scala
groovyc -d .scratch-jvm/groovy tests/corpus/src/jvm/GroovyCall.groovy
jar --create --file .scratch-jvm/groovy4-compiled.jar -C .scratch-jvm/groovy .
clojure -Sdeps '{:paths ["tests/corpus/src/jvm"] :deps {org.clojure/clojure {:mvn/version "1.12.0"}}}' \
  -M -e "(binding [*compile-path* \".scratch-jvm/clojure\"] (compile 'samples.clojure-call))"
jar --create --file .scratch-jvm/clojure12-compiled.jar -C .scratch-jvm/clojure .
```
