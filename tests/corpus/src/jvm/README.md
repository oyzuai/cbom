# JVM reader fixtures

`python3 tests/corpus/jvm.py` writes the planted and clean jars. The class files
are made directly from JVM instructions, so fixture generation needs no Scala,
Groovy or Clojure installation. The source-only jar contains `clojure_call.clj`.

With the indicated compilers already available, run these commands from the
repository root to make separate jars for comparing real compiler output. The
two `scalac` commands use Scala 2.13 and Scala 3 respectively. The other commands
use Groovy 4 and Clojure 1.12.

```sh
mkdir -p .scratch-jvm/groovy .scratch-jvm/clojure
scalac -d .scratch-jvm/scala2-compiled.jar tests/corpus/src/jvm/ScalaTwo.scala
scalac -release:17 -d .scratch-jvm/scala3-compiled.jar tests/corpus/src/jvm/ScalaThree.scala
groovyc -d .scratch-jvm/groovy tests/corpus/src/jvm/GroovyCall.groovy
jar --create --file .scratch-jvm/groovy4-compiled.jar -C .scratch-jvm/groovy .
clojure -Sdeps '{:paths ["tests/corpus/src/jvm"] :deps {org.clojure/clojure {:mvn/version "1.12.0"}}}' \
  -M -e "(binding [*compile-path* \".scratch-jvm/clojure\"] (compile 'samples.clojure-call))"
jar --create --file .scratch-jvm/clojure12-compiled.jar -C .scratch-jvm/clojure .
```
