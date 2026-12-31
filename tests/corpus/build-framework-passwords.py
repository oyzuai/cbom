"""Build small framework password fixtures, without running the fixtures."""
import argparse
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo


CORPUS = Path(__file__).resolve().parent
JAVA = """\
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

class Encoders {
    private final SecretKeyFactory factory;
    private final int configured;

    Encoders(int count) throws Exception {
        factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
        configured = count;
    }

    void configuredEncoders() {
        new BCryptPasswordEncoder(12);
        new BCryptPasswordEncoder();
        new BCryptPasswordEncoder(BCryptPasswordEncoder.BCryptVersion.$2B, configured);
        new Pbkdf2PasswordEncoder("", 16, 220000, Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA512);
        new SCryptPasswordEncoder(32768, 8, 2, 32, 16);
        new Argon2PasswordEncoder(16, 32, 2, 32768, 4);
        Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_5();
        Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();
        SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1();
        SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8();
        Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2();
        Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }

    void useFactory(char[] word, byte[] material) throws Exception {
        factory.generateSecret(new PBEKeySpec(word, material, 27000));
        factory.generateSecret(new PBEKeySpec(word, material, configured));
    }
}
"""

KOTLIN = """\
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder as Encoder
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder

fun encoders(cost: Int) {
    Encoder(13)
    Encoder(cost)
    Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()
}
"""

BOUNCY = """\
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;

class PasswordWork {
    void configure(byte[] word, byte[] material, int configured) {
        PKCS5S2ParametersGenerator provider = new PKCS5S2ParametersGenerator();
        provider.init(word, material, 41000);
        SCrypt.generate(word, material, 32768, 8, 2, 32);
        new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withIterations(configured).withMemoryPowOfTwo(15).withParallelism(3).build();
    }
}
"""

IDENTITY = """\
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using PasswordHash = BCrypt.Net.BCrypt;

class Encoders {
    void Run(string word, int configured, PasswordHasherOptions options) {
        options.IterationCount = 140000;
        options.IterationCount = configured;
        var chosen = new PasswordHasherOptions { IterationCount = 170000 };
        var hasher = new PasswordHasher<string>();
        hasher.HashPassword(word, word);
        PasswordHash.HashPassword(word, workFactor: 12);
        global::BCrypt.Net.BCrypt.HashPassword(word, configured);
        var builder = WebApplication.CreateBuilder();
        builder.Services.Configure<PasswordHasherOptions>(o => o.IterationCount = 210000);
    }
}
"""

TOMCAT = """\
<Server><Service name="Example"><Engine name="Example" defaultHost="localhost">
  <Realm className="org.apache.catalina.realm.MemoryRealm">
    <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler"
      algorithm="PBKDF2WithHmacSHA256" iterations="145000" />
  </Realm>
</Engine></Service></Server>
"""

NOBLE = """\
import { pbkdf2 as derive } from '@noble/hashes/pbkdf2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { scrypt } from '@noble/hashes/scrypt.js';
import { argon2id } from '@noble/hashes/argon2.js';

export function run(word, material, configured) {
  derive(sha256, word, material, { c: 220000, dkLen: 32 });
  scrypt(word, material, { N: 1 << 16, r: 8, p: 1 });
  argon2id(word, material, { t: configured, m: 32768, p: 2 });
}
"""

RUBY = """\
require 'argon2'
require 'scrypt'

def encode(word, material, configured)
  Argon2::Password.create(word, t_cost: 4, m_cost: 15, p_cost: configured)
  SCrypt::Password.create(word, cost: '8000$8$2$')
  SCrypt::Password.create(word)
  SCrypt::Engine.scrypt(word, material, 65536, 8, 3, 32)
end
"""

CLEAN = """\
class Clean {
    static class BCryptPasswordEncoder { BCryptPasswordEncoder(int strength) {} }
    static class PBEKeySpec { PBEKeySpec(int iterations) {} }

    void construct() {
        new BCryptPasswordEncoder(12);
        new PBEKeySpec(27000);
    }
}
"""


def archive(name, files, folder=CORPUS / "built"):
    with ZipFile(folder / f"{name}.zip", "w") as out:
        for path, contents in files.items():
            out.writestr(ZipInfo(path), contents)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    # javac 25.0.5 with --release 17 and the Maven Central 6.4.2 binary JAR.
    parser.add_argument("--spring-jar", type=Path)
    # The Maven Central org.bouncycastle:bcprov-jdk18on:1.80 binary JAR.
    parser.add_argument("--bouncy-jar", type=Path)
    parser.add_argument("--published", type=Path, help="Spring Security Crypto 6.4.2 JAR")
    # .NET SDK 10.0.100; the output assembly is data for the scanner.
    parser.add_argument("--dotnet", action="store_true")
    parser.add_argument("--compiled-out", type=Path, default=Path(".framework-scratch/compiled"))
    args = parser.parse_args()
    archive("framework-password-java", {"Encoders.java": JAVA})
    archive("framework-password-kotlin", {"Encoders.kt": KOTLIN})
    archive("framework-password-bouncy", {"PasswordWork.java": BOUNCY})
    archive("framework-password-dotnet", {"Encoders.cs": IDENTITY})
    archive("framework-password-tomcat", {"conf/server.xml": TOMCAT})
    archive("framework-password-noble", {"encoders.mjs": NOBLE})
    archive("framework-password-ruby", {"encoders.rb": RUBY})
    archive("framework-password-java-clean", {"Clean.java": CLEAN})
    if args.published:
        factory = "org/springframework/security/crypto/factory/PasswordEncoderFactories.class"
        with ZipFile(args.published) as spring:
            archive("framework-password-spring-class", {factory: spring.read(factory)})
    if args.spring_jar or args.bouncy_jar or args.dotnet:
        args.compiled_out.mkdir(parents=True, exist_ok=True)
    if args.spring_jar or args.bouncy_jar:
        with TemporaryDirectory(prefix="framework-password-", dir=CORPUS) as tmp:
            work = Path(tmp)
            files = []
            if args.spring_jar:
                files.extend([("Encoders", "framework-password-java-classes", JAVA),
                              ("Clean", "framework-password-java-clean-classes", CLEAN)])
            if args.bouncy_jar:
                files.append(("PasswordWork", "framework-password-bouncy-classes", BOUNCY))
            for stem, _, source in files:
                (work / f"{stem}.java").write_text(source, encoding="utf-8")
            classpath = os.pathsep.join(str(jar.resolve()) for jar in (args.spring_jar, args.bouncy_jar) if jar)
            subprocess.run(
                ["javac", "-g:source,lines", "--release", "17", "-proc:none", "-cp",
                 classpath, "-d", str(work),
                 *(str(work / f"{stem}.java") for stem, _, _ in files)], check=True,
            )
            for stem, name, _ in files:
                archive(name, {p.name: p.read_bytes() for p in sorted(work.glob(f"{stem}*.class"))},
                        args.compiled_out)
    if args.dotnet:
        with TemporaryDirectory(prefix="framework-dotnet-", dir=CORPUS) as tmp:
            work = Path(tmp)
            (work / "Encoders.cs").write_text(IDENTITY, encoding="utf-8")
            (work / "Encoders.csproj").write_text("""\
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup>
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
    <PackageReference Include="BCrypt.Net-Next" Version="4.0.3" />
  </ItemGroup>
</Project>
""", encoding="utf-8")
            env = dict(os.environ, NUGET_PACKAGES=str(work / "packages"))
            subprocess.run(["dotnet", "build", str(work / "Encoders.csproj"), "-c", "Release",
                            "-p:DebugType=none", "-o", str(work / "out")], env=env, check=True)
            archive("framework-password-dotnet-assembly",
                    {"Encoders.dll": (work / "out" / "Encoders.dll").read_bytes()}, args.compiled_out)


if __name__ == "__main__":
    main()
