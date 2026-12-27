"""Write small, deterministic JVM instruction fixtures without a compiler.

These classes model the relevant compiler output. They are read as data and
have no language runtime bundled with them.
"""

from pathlib import Path
from struct import pack
from zipfile import ZipFile, ZipInfo


def shorts(*values):
    return pack(f">{len(values)}H", *values)


class Class:
    def __init__(self, name, major):
        self.constants = {}
        self.name = self.type(name)
        self.parent = self.type("java/lang/Object")
        self.major = major
        self.fields = []
        self.methods = []
        self.bindings = []

    def constant(self, tag, payload):
        return self.constants.setdefault(bytes([tag]) + payload, len(self.constants) + 1)

    def utf(self, text):
        data = text.encode("ascii")
        return self.constant(1, shorts(len(data)) + data)

    def type(self, name):
        return self.constant(7, shorts(self.utf(name)))

    def string(self, text):
        return self.constant(8, shorts(self.utf(text)))

    def signature(self, name, desc):
        return self.constant(12, shorts(self.utf(name), self.utf(desc)))

    def member(self, owner, name, desc):
        tag = 10 if desc.startswith("(") else 9
        return self.constant(tag, shorts(self.type(owner), self.signature(name, desc)))

    def handle(self, owner, name, desc):
        return self.constant(15, b"\x06" + shorts(self.member(owner, name, desc)))

    def attr(self, name, data):
        return pack(">HI", self.utf(name), len(data)) + data

    def field(self, name, desc, flags):
        self.fields.append(shorts(flags, self.utf(name), self.utf(desc), 0))

    def method(self, name, desc, code, locals=0, flags=0x0009):
        body = pack(">HHI", 8, locals, len(code)) + code + shorts(0, 0)
        self.methods.append(shorts(flags, self.utf(name), self.utf(desc), 1)
                            + self.attr("Code", body))

    def ref(self, opcode, owner, name, desc):
        return bytes([opcode]) + shorts(self.member(owner, name, desc))

    def load(self, constant):
        return b"\x13" + shorts(constant)

    def indy(self, name, desc, handle, *arguments):
        binding = len(self.bindings)
        self.bindings.append(shorts(handle, len(arguments), *arguments))
        index = self.constant(18, shorts(binding, self.signature(name, desc)))
        return b"\xba" + shorts(index, 0)

    def build(self):
        attrs = []
        if self.bindings:
            attrs.append(self.attr("BootstrapMethods", table(self.bindings)))
        return (pack(">IHHH", 0xCAFEBABE, 0, self.major, len(self.constants) + 1)
                + b"".join(self.constants) + shorts(0x0021, self.name, self.parent, 0)
                + table(self.fields) + table(self.methods) + table(attrs))


def table(entries):
    return shorts(len(entries)) + b"".join(entries)


STRING = "Ljava/lang/String;"
OBJECT = "Ljava/lang/Object;"
CLASS = "Ljava/lang/Class;"
DIGEST = "java/security/MessageDigest"
CHARSET = "java/nio/charset/Charset"
BOOT = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
SITE = "Ljava/lang/invoke/CallSite;"


def factory(c, clean):
    owner, method = (CHARSET, "forName") if clean else (DIGEST, "getInstance")
    return c.ref(0xb8, owner, method, f"({STRING})L{owner};")


def scala2(clean):
    owner = "samples/ScalaTwo$"
    c = Class(owner, 52)
    c.field("MODULE$", f"L{owner};", 0x0019)
    c.field("algorithm", STRING, 0x0002)
    module = c.ref(0xb2, owner, "MODULE$", f"L{owner};")
    field = c.ref(0xb4, owner, "algorithm", STRING)
    put = c.ref(0xb5, owner, "algorithm", STRING)
    c.method("<init>", "()V", b"\x2a" + c.ref(0xb7, "java/lang/Object", "<init>", "()V")
             + b"\xb1", locals=1, flags=0x0001)
    c.method("<clinit>", "()V", b"\xbb" + shorts(c.type(owner)) + b"\x59"
             + c.ref(0xb7, owner, "<init>", "()V")
             + c.ref(0xb3, owner, "MODULE$", f"L{owner};") + b"\xb1")
    literal = c.load(c.string("UTF-8" if clean else "MD5"))
    c.method("algorithm$lzycompute", f"(){STRING}", b"\x2a" + literal + put
             + b"\x2a" + field + b"\xb0", locals=1, flags=0x0022)
    c.method("algorithm", f"(){STRING}", b"\x2a"
             + c.ref(0xb7, owner, "algorithm$lzycompute", f"(){STRING}") + b"\xb0",
             locals=1, flags=0x0001)
    body = f"({STRING}){OBJECT}"
    c.method("$anonfun$make$1", body, b"\x2a" + factory(c, clean) + b"\xb0",
             locals=1, flags=0x1009)
    meta = "Ljava/lang/invoke/MethodType;"
    bootstrap = c.handle("java/lang/invoke/LambdaMetafactory", "metafactory",
                         BOOT + meta + "Ljava/lang/invoke/MethodHandle;" + meta + ")" + SITE)
    no_args = c.constant(16, shorts(c.utf(f"(){OBJECT}")))
    indy = c.indy("apply", f"({STRING})Lscala/Function0;", bootstrap,
                  no_args, c.handle(owner, "$anonfun$make$1", body), no_args)
    c.method("make", "()Lscala/Function0;", module
             + c.ref(0xb6, owner, "algorithm", f"(){STRING}") + indy + b"\xb0")
    return owner, c.build()


def scala3(clean):
    owner = "samples/ScalaThree$"
    c = Class(owner, 61)
    concat = "makeConcatWithConstants"
    bootstrap = c.handle("java/lang/invoke/StringConcatFactory", concat,
                         BOOT + STRING + "[Ljava/lang/Object;)" + SITE)
    recipe = c.string("UTF-\x01" if clean else "SHA-\x01")
    indy = c.indy(concat, f"(I){STRING}", bootstrap, recipe)
    number = b"\x10\x08" if clean else b"\x11\x01\x00"
    c.method("make", f"(){OBJECT}", number + indy + factory(c, clean) + b"\xb0")
    return owner, c.build()


def groovy(clean, open_call=False):
    owner = "samples/GroovyCall"
    c = Class(owner, 52)
    bootstrap = c.handle("org/codehaus/groovy/vmplugin/v8/IndyInterface", "bootstrap",
                         BOOT + STRING + "I)" + SITE)
    decoy = c.handle("samples/OtherBootstrap", "bootstrap", BOOT + STRING + "I)" + SITE)
    desc = f"({CLASS}{STRING}){OBJECT}"
    method = c.string("getInstance")
    flags = c.constant(3, pack(">I", 0))
    target = c.load(c.type("samples/OtherFactory" if clean else DIGEST))
    indy = c.indy("invoke", desc, bootstrap, method, flags)
    if open_call:
        c.method("make", f"({STRING}){OBJECT}", target + b"\x2a" + indy + b"\xb0", locals=1)
        return owner, c.build()
    name = c.load(c.string("MD5"))
    c.method("make", f"(){OBJECT}", target + b"\x4b" + name + b"\x4c\x2a\x2b"
             + indy + b"\xb0", locals=2)
    indy = c.indy("invoke", desc, decoy, method, flags)
    c.method("unrelated", f"(){OBJECT}", c.load(c.type(DIGEST))
             + c.load(c.string("SHA-1")) + indy + b"\xb0")
    return owner, c.build()


def clojure(clean):
    owner = "samples/clojure_call$digest"
    c = Class(owner, 52)
    c.field("const__0", OBJECT, 0x0019)
    c.field("const__1", "Lclojure/lang/Var;", 0x0019)
    init = c.load(c.string("UTF-8" if clean else "SHA-512"))
    init += c.ref(0xb3, owner, "const__0", OBJECT)
    init += c.load(c.string("samples.clojure-call")) + c.load(c.string("algorithm"))
    var = "Lclojure/lang/Var;"
    init += c.ref(0xb8, "clojure/lang/RT", "var", f"({STRING}{STRING}){var}")
    c.method("<clinit>", "()V", init + c.ref(0xb3, owner, "const__1", var) + b"\xb1")
    target = c.load(c.string("java.nio.charset.Charset" if clean else "java.security.MessageDigest"))
    target += c.ref(0xb8, "clojure/lang/RT", "classForName", f"({STRING}){CLASS}")
    method = c.load(c.string("forName" if clean else "getInstance"))
    args = b"\x05\xbd" + shorts(c.type("java/lang/Object"))
    args += b"\x59\x03" + c.ref(0xb2, owner, "const__0", OBJECT) + b"\x53"
    args += b"\x59\x04" + c.load(c.string("SUN")) + b"\x53"
    invoke = c.ref(0xb8, "clojure/lang/Reflector", "invokeStaticMethod",
                   f"({CLASS}{STRING}[{OBJECT}){OBJECT}")
    c.method("invokeStatic", f"(){OBJECT}", target + method + args + invoke + b"\xb0")
    return owner, c.build()


def groovy_calls(clean):
    owner = "samples/GroovyCalls"
    c = Class(owner, 52)
    bootstrap = c.handle("org/codehaus/groovy/vmplugin/v8/IndyInterface", "bootstrap",
                         BOOT + STRING + "I)" + SITE)
    flags = c.constant(3, pack(">I", 0))

    def call(kind, target, args):
        return c.indy(kind, f"({args}){OBJECT}", bootstrap, c.string(target), flags)

    ctor = "java/lang/StringBuilder" if clean else "java/security/spec/ECGenParameterSpec"
    code = c.load(c.type(ctor)) + c.load(c.string("secp256r1"))
    code += call("init", "<init>", CLASS + STRING) + b"\x57"
    target = CHARSET if clean else "org/apache/commons/codec/digest/DigestUtils"
    code += c.load(c.type(target)) + c.load(c.string("UTF-8" if clean else "SHA-512"))
    code += call("invoke", "forName" if clean else "getDigest", CLASS + STRING) + b"\x57"
    # The return of the dynamic constructor is the receiver of the next call.
    code += c.load(c.type("java/net/URL"))
    code += c.load(c.string("http://example.test/" if clean else "https://example.test/"))
    code += call("init", "<init>", CLASS + STRING)
    code += call("invoke", "openStream", OBJECT) + b"\x57"
    code += c.load(c.string("hello"))
    code += call("invoke", "toUpperCase" if clean else "md5", STRING) + b"\x57"
    code += b"\x04\xbc\x08"  # new byte[1]
    code += call("invoke", "toString" if clean else "sha256", "[B") + b"\x57"
    code += c.load(c.string("hello")) + c.load(c.string("SHA-384"))
    code += call("invoke", "compareTo" if clean else "digest", STRING + STRING)
    c.method("make", f"(){OBJECT}", code + b"\xb0")
    return owner, c.build()


def groovy_unknown():
    owner = "samples/GroovyUnknown"
    c = Class(owner, 52)
    bootstrap = c.handle("org/codehaus/groovy/vmplugin/v8/IndyInterface", "bootstrap",
                         BOOT + STRING + "I)" + SITE)
    flags = c.constant(3, pack(">I", 0))
    indy = c.indy("invoke", f"({OBJECT}{STRING}){OBJECT}", bootstrap,
                  c.string("getDigest"), flags)
    c.method("make", f"({OBJECT}){OBJECT}", b"\x2a" + c.load(c.string("SHA-512"))
             + indy + b"\xb0", locals=1)
    return owner, c.build()


def clojure_constructor(clean):
    owner = "samples/clojure_call$choose_curve"
    c = Class(owner, 52)
    target = "java.lang.StringBuilder" if clean else "java.security.spec.NamedParameterSpec"
    code = c.load(c.string(target))
    code += c.ref(0xb8, "clojure/lang/RT", "classForName", f"({STRING}){CLASS}")
    code += b"\x04\xbd" + shorts(c.type("java/lang/Object"))
    code += b"\x59\x03" + c.load(c.string("secp384r1")) + b"\x53"
    code += c.ref(0xb8, "clojure/lang/Reflector", "invokeConstructor", f"({CLASS}[{OBJECT}){OBJECT}")
    c.method("invokeStatic", f"(){OBJECT}", code + b"\xb0")
    return owner, c.build()


def main():
    corpus = Path(__file__).parent
    for name, build in [("scala2", scala2), ("scala3", scala3), ("groovy4", groovy),
                        ("clojure12", clojure), ("groovy4-dispatch", groovy_calls),
                        ("clojure12-constructor", clojure_constructor)]:
        for suffix in ["planted", "clean"]:
            owner, data = build(suffix == "clean")
            with ZipFile(corpus / "built" / f"{name}-{suffix}.jar", "w") as out:
                out.writestr(ZipInfo(owner + ".class"), data)
    with ZipFile(corpus / "built" / "clojure12-source.jar", "w") as out:
        out.writestr(ZipInfo("samples/clojure_call.clj"),
                     (corpus / "src/jvm/samples/clojure_call.clj").read_bytes())
    owner, data = groovy(False, open_call=True)
    with ZipFile(corpus / "built" / "groovy4-open.jar", "w") as out:
        out.writestr(ZipInfo(owner + ".class"), data)
    owner, data = groovy_unknown()
    with ZipFile(corpus / "built" / "groovy4-unknown.jar", "w") as out:
        out.writestr(ZipInfo(owner + ".class"), data)


if __name__ == "__main__":
    main()
