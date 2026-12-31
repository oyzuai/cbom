# Can the application reach this call?

Keep every inventoried site. A path from an entry point is additional evidence.
In particular, a missing path in a library JAR says very little about a consumer
that loads the JAR later.

![The same digest in two methods, only one called from main](reachability.svg)

## A contract for one occurrence

| Answer | Evidence needed |
| --- | --- |
| Reached | A sequence of resolved calls from a declared entry to the method containing that instruction. A branch may still skip the instruction at runtime. |
| Not reached | An exhaustive entry set and a complete conservative graph for that deployment, with no path to the site. Record the deployment assumptions with this answer. |
| Unknown | No such proof. Cite the missing entry, unresolved dispatch, incomplete class path, limit, or unread input. |

A single algorithm may have all three answers. Attach an answer to the tuple of
artifact, class, method descriptor and instruction offset before grouping by
algorithm. Preserve the caller and source line for humans. Never collapse two
overloads or two copies of a dependency just because the source line matches.
A reached occurrence is enough to say a path to the algorithm exists. One
unknown occurrence prevents a negative aggregate.

## Entry points and missing edges

* Start with the selected launcher and its main method. Multiple launchers need
  separate profiles. In the trial every public static `main(String[])` returning
  void is a candidate, including helper tools. A direct path from a helper says
  nothing about the default launcher.
* Resolve servlet mappings and lifecycle callbacks from deployment descriptors,
  annotations and the selected container. Include handlers registered as
  callbacks, scheduled jobs and message consumers. Missing container metadata
  keeps the entry set open.
* Separate test runner discovery, parameter sources and setup methods from
  production roots. Test code packaged with production code stays visible.
* Resolve constant reflective lookups only when owner, descriptor and loader
  are known. Keep computed names and native callbacks open. Read service
  provider configuration and module declarations with the caller's loader.
  A provider constructor or factory becomes a possible root when its service
  is loaded. Plugins supplied after scanning keep the boundary open.
* Add class initializers, exceptions and implicit lifecycle calls before
  considering any negative. A conservative virtual call includes every
  compatible implementation visible to the loader. Missing subtypes, proxies,
  method handles and unresolved bootstrap methods must retain an unknown edge.

## What the trial measures

The [test detector](../src/crypto/java/reachability_trial.rs) uses the existing
artifact walk, class decoder and instruction widths. It inspects the bytecode
without loading a class. The model follows exact symbolic targets of
`invokestatic` and `invokespecial` and records static `getInstance` calls to
MessageDigest, Signature, KeyStore, KeyFactory, KeyPairGenerator, Cipher, Mac,
SecretKeyFactory, KeyGenerator and SSLContext. The count is instruction sites,
not distinct algorithms. A reached method contributes all its factory sites.
This experiment does not resolve inheritance, input-dependent branches,
class initializers, virtual calls or dynamic binding. For a real JAR every
missing path therefore remains unknown. Unread input or an exceeded limit
invalidates even the trial's positive answers. Counts from incomplete input
are lower bounds on sites seen.

The iterative walk handles cycles. Each stored method or edge pays in advance
for traversal and string storage from the file's work budget. The detector
limits identifiers to 2,048 bytes together, classes to 20,000, sites to 10,000
and estimated graph charges to 256 MiB. These charges are separate from the
walk's limits. They are not an RSS prediction. Ordered maps give
O((methods + calls) log methods) traversal time with bounded names. Storage
grows with methods, calls and sites. Duplicate classes cause an incomplete
answer because the trial cannot choose a loader.

## Measurements

I compared bytecode with the matching published source JAR for one factory
site in each application artifact below. This is a source inspection of ten
examples, including tools bundled with the applications. I did not launch the
applications or claim to reproduce their runtime configuration. Each link
points to the release directory with the binary and source artifacts.

| Application and release | Classes | Methods | Main roots | Edges | Reached | Unknown | ms | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [Ant 1.10.15](https://repo.maven.apache.org/maven2/org/apache/ant/ant/1.10.15/) | 1,171 | 11,173 | 6 | 14,595 | 0 | 4 | 1,535 | 35.1 |
| [Checkstyle 10.21.1](https://repo.maven.apache.org/maven2/com/puppycrawl/tools/checkstyle/10.21.1/) | 897 | 10,795 | 3 | 6,099 | 0 | 1 | 4,035 | 33.3 |
| [FreeMarker 2.3.34](https://repo.maven.apache.org/maven2/org/freemarker/freemarker/2.3.34/) | 1,311 | 7,926 | 4 | 12,674 | 0 | 2 | 3,292 | 33.2 |
| [H2 2.3.232](https://repo.maven.apache.org/maven2/com/h2database/h2/2.3.232/) | 1,054 | 13,444 | 14 | 16,839 | 0 | 6 | 3,881 | 37.3 |
| [Hadoop Common 3.4.1](https://repo.maven.apache.org/maven2/org/apache/hadoop/hadoop-common/3.4.1/) | 2,625 | 25,808 | 27 | 28,907 | 1 | 18 | 7,088 | 47.6 |
| [Kafka Clients 3.9.0](https://repo.maven.apache.org/maven2/org/apache/kafka/kafka-clients/3.9.0/) | 3,842 | 51,849 | 9 | 71,239 | 0 | 11 | 11,187 | 74.5 |
| [Liquibase Core 4.30.0](https://repo.maven.apache.org/maven2/org/liquibase/liquibase-core/4.30.0/) | 1,309 | 11,840 | 3 | 15,421 | 0 | 2 | 4,222 | 36.0 |
| [ProGuard Base 7.6.1](https://repo.maven.apache.org/maven2/com/guardsquare/proguard-base/7.6.1/) | 470 | 3,433 | 9 | 6,733 | 0 | 1 | 744 | 29.5 |
| [Tomcat Catalina 10.1.34](https://repo.maven.apache.org/maven2/org/apache/tomcat/tomcat-catalina/10.1.34/) | 698 | 7,793 | 5 | 7,346 | 0 | 3 | 1,771 | 31.1 |
| [ZooKeeper 3.9.3](https://repo.maven.apache.org/maven2/org/apache/zookeeper/zookeeper/3.9.3/) | 726 | 5,553 | 17 | 9,432 | 1 | 12 | 1,058 | 31.2 |

As a separate size check, [Closure Compiler v20240317](https://repo.maven.apache.org/maven2/com/google/javascript/closure-compiler/v20240317/)
contained 7,031 classes, 68,579 methods and 76,329 direct edges.
The walk and analysis took 18.23 s and the process peaked at 90.3 MiB.
Its five factory calls belong to bundled Ant and Guava code. All were
unknown. This extra row is excluded from the ten-application comparison.

The Linux x86-64 measurements used one unoptimized Rust test process per
JAR. I linked the test detector and the class and instruction readers to a
previously built scanner library in a standalone test harness. The Cargo
command below runs the same detector in the full library test executable.
Elapsed time includes archive walking, parsing, graph traversal and
counting, excluding compilation and diagnostic printing. Peak resident
memory is the whole process high-water mark from Linux getrusage, including
the test harness. These are single runs on a shared four-CPU worker. Treat
times as order-of-magnitude estimates, not a production performance claim.

### Which paths were real?

Both positive paths have a matching sequence in the released sources.

* Hadoop's `MapFile.main` opens a writer. Its index options select block
  compression (`MapFile.java`, lines 350–356). `SequenceFile.createWriter`
  constructs a block writer at line 292. Its superclass initializes a sync
  marker with MD5 at line 877. This is file framing, not an authentication
  decision.
* ZooKeeper's `DigestAuthenticationProvider.main` calls `generateDigest`
  at line 174. The latter calls `digest` at line 120, which uses
  `MessageDigest.getInstance` at line 126. This proves a path from the
  command-line utility. It says nothing by itself about server configuration.

I checked eight more uses to test what a missing path means. In every row the
trial correctly withheld a negative. The source establishes the feature,
without proving it runs in a particular deployment.

| Artifact | Source check | What can invoke it |
| --- | --- | --- |
| Ant | `Checksum.java:372` | A build task requests a digest with a configured provider. |
| Checkstyle | `PropertyCacheFile.java:222` | Hashing serialized configuration for cache invalidation uses SHA-1. |
| FreeMarker | `DebuggerClient.java:74` | A debugger client obtains a digest when establishing a session. |
| H2 | `Upgrade.java:387` | The upgrade helper hashes downloaded data with SHA-256. |
| Kafka | `ScramFormatter.java:53` | A SCRAM formatter selects a MAC from its mechanism. |
| Liquibase | `MD5Util.java:30` | A checksum helper requests MD5 for an input string. |
| ProGuard | `OutputWriter.java:256` | Signing output can require opening a keystore. |
| Tomcat | `AbstractResource.java:101` | The large-resource branch computes a strong ETag with SHA-1. |

H2 ships two versions of `Utils21`. FreeMarker ships multiple definitions of
`_Java9Impl` and `_Java16Impl`. The trial keeps counting later sites but marks
these two archives incomplete. The other unknowns have unresolved dispatch.
That reason describes a gap anywhere in the artifact. It does not prove that
a particular indirect call leads to the site.

### What we can say about false negatives

The ten artifacts yielded two reached sites and sixty unknown sites. There
were **zero negative predictions**. The fraction of wrong negatives is
undefined (zero observations), not zero percent. The synthetic closed fixture
has one known spare method and one correct negative. That is no evidence of
safety in deployments. Treating all sixty unknowns as dead would hide the
eight concrete feature uses above from reviewers.

Keep negative reporting off for real applications. Before enabling it, collect
independent execution traces and documented configurations, including
services loaded from plugins and tests. Every observed execution of a site
marked not reached is a counterexample. A missing trace proves nothing. As a
minimum calibration, even 300 independently verified negative predictions
with no mistakes would give a one-sided 95% binomial upper bound of about 1%
(`1 - 0.05^(1/300)`). Repeated sites from the same deployment need separate
cluster analysis. Require evidence per deployment model and fall back to
unknown whenever its assumptions change.

### Reproduce the experiment

Build with the pinned Rust toolchain. The measurement test takes the path to
one local JAR and prints counts in reached, not reached, unknown order. Run it
in a fresh process per artifact. No network access is needed by the detector.

```sh
CARGO_PROFILE_DEV_OPT_LEVEL=0 CARGO_PROFILE_DEV_DEBUG=0 \
  cargo test --locked --lib --no-run
# Use the executable printed by Cargo for the next command.
CBOM_TRIAL_JAR=/path/to/application.jar /usr/bin/time -v "$TEST_BINARY" \
  --exact crypto::java::reachability_trial::measurement --nocapture
```

Regenerate the small class with `python3 tests/corpus/jvm.py`. The two methods
request the same digest, and only one is called by main. Test the open and
closed cases and the scan budget with
`cargo test --locked --lib --test hostile reachability_trial`.

## How the result would travel

These are proposed formats. The current scanner and rule semantics stay unchanged.

* **CycloneDX** would add an indexed `oyzu-cbom:occurrence-reachability`
  property beside the existing occurrence-use property. Record state, entry
  profile, reason and a bounded witness. On merge, reindex with the occurrence.
  Missing or malformed data in an older bill means unknown.
* **SARIF** would keep the original location and put the state and reason in
  result properties. A short witness can become a code flow. Never suppress
  an existing result solely because the experiment found no path.
* **Text** would say, for example, “SHA-256 at Trial.used, reached from
  Trial.main” and “SHA-256 at Trial.spare, unknown because other callers may
  exist”. Keep reasons next to their sites.
* **Rules** could opt into a reached-only predicate. Under that predicate an
  unknown path yields unknown, including when checking an old saved bill.
  Strict mode would fail on uncertainty. Existing rules keep evaluating the
  full inventory. Keep the same decision for in-memory and saved results.

Next try .NET IL. Method tokens and assembly identities replace Java constant
pool entries. Resolve generic instantiations, virtual slots, delegates,
async state machines and startup supplied by a host. An unresolved assembly
or reflection target keeps a negative answer unavailable there as well.

## References

* [Java Virtual Machine Specification, Java SE 21, chapters 4–6](https://docs.oracle.com/javase/specs/jvms/se21/html/index.html)
* [Java SE 21 ServiceLoader](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/ServiceLoader.html)
* [Jakarta Servlet 6.0](https://jakarta.ee/specifications/servlet/6.0/)
* [ECMA-335, sixth edition](https://ecma-international.org/publications-and-standards/standards/ecma-335/)
