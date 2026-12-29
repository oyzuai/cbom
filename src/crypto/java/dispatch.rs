//! JVM calls whose target comes from Groovy or Clojure's runtime dispatch.

use super::{
    asks, chosen, commands, is_name, libraries, name, names, opened, plain_tls, types, Call, Class,
    Constant, Flow, Member, Source, Value, ADDRESS, CHOSEN, CRYPTOGRAPHY, FACTORY_KIND,
    GROOVY_ENCODING, KEYS, OPEN, OTHERS, RUNS, TEXT, TEXTS,
};
use crate::{crypto::Cryptography, Budget, File};
use std::collections::{BTreeMap, BTreeSet};

const GROOVY_BOOTSTRAP: &str = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;I)Ljava/lang/invoke/CallSite;";
const OBJECT: &str = "Ljava/lang/Object;";
const CLASS: &str = "Ljava/lang/Class;";
const CHARACTERS: &str = "Ljava/lang/CharSequence;";
const BYTES: &str = "[B";
pub(super) const ADAPTER: &str = "org/codehaus/groovy/runtime/ScriptBytecodeAdapter";
pub(super) const GSTRING: &str = "org/codehaus/groovy/runtime/GStringImpl";
const INVOKER: &str = "org/codehaus/groovy/runtime/InvokerHelper";
const PROCESS: &str = "org/codehaus/groovy/runtime/ProcessGroovyMethods";
const URL: &str = "java/net/URL";
const LEGACY: &str = "uses Groovy call-site arrays whose calls are not read";
pub(super) const DYNAMIC: &str = "has a dynamic call whose target could not be read";
const CODE: &str = "runs code that it is given when it runs";
const RESOURCE: &str = "loads code from a resource when it runs";
const CALL_SITE_ARRAY: &str = "org/codehaus/groovy/runtime/callsite/CallSiteArray";
const NAME_WRITER: &str = "([Ljava/lang/String;)V";

#[derive(Default)]
pub(super) struct Legacy<'a> {
    calls: bool,
    array: bool,
    open: bool,
    direct: Option<LegacyNames>,
    writers: BTreeMap<&'a str, LegacyNames>,
    inputs: BTreeSet<&'a str>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LegacyNames {
    Plain,
    Calls,
    Lookup,
    Code,
}

impl<'a> Legacy<'a> {
    pub(super) fn see(
        &mut self,
        class: &Class<'a>,
        method: &Member<'a>,
        flow: &Flow<'a>,
    ) -> Option<()> {
        if method.is_static() && method.kind == NAME_WRITER {
            if let Some(names) = flow.puts.get(&Source::Parameter(0)) {
                class.budget.spend(1 + method.name.len())?;
                self.writers.insert(method.name, legacy(class, names)?);
            }
        }
        Some(())
    }

    fn array(
        &mut self,
        class: &Class<'a>,
        flow: &Flow<'a>,
        at: u32,
        names: &Value<'a>,
    ) -> Option<()> {
        self.array = true;
        let Value::One(source @ (Source::Made(_) | Source::Parameter(_))) = names else {
            self.open = true;
            return Some(());
        };
        let items = match source {
            Source::Made(array) => flow.items.get(array),
            _ => flow.puts.get(source),
        };
        if let Some(values) = items {
            self.direct = self.direct.max(Some(legacy(class, values)?));
        }
        let mut linked = false;
        for (_, call) in flow.calls.range(..at) {
            class.budget.spend(1)?;
            for value in &call.arguments {
                class.budget.spend(value.sources().count())?;
                if !value.sources().any(|part| &part == source) {
                    continue;
                }
                if call.owner == class.name
                    && call.kind == NAME_WRITER
                    && call.arguments.as_slice() == std::slice::from_ref(names)
                {
                    class.budget.spend(1 + call.name.len())?;
                    self.inputs.insert(call.name);
                    linked = true;
                } else {
                    self.open = true;
                }
            }
        }
        if !linked {
            let direct = match source {
                Source::Made(array) => {
                    let placed = flow.placed.range((*array, 0)..=(*array, i32::MAX));
                    let mut count = 0;
                    for ((_, index), _) in placed {
                        class.budget.spend(1)?;
                        if *index != count {
                            break;
                        }
                        count += 1;
                    }
                    flow.array_lengths.get(array).copied().flatten() == Some(count as usize)
                        && !flow.scattered.contains(array)
                }
                _ => false,
            };
            self.open |= !direct;
            if direct && items.is_none() {
                self.direct = self.direct.max(Some(LegacyNames::Plain));
            }
        }
        Some(())
    }

    pub(super) fn finish(&self, into: &mut Cryptography, file: &File) -> Option<()> {
        if !self.calls {
            return Some(());
        }
        let mut open = self.open || !self.array;
        let mut names = self.direct;
        for input in &self.inputs {
            file.budget.spend(1)?;
            let writer = self.writers.get(input).copied();
            open |= writer.is_none();
            names = names.max(writer);
        }
        match names {
            Some(LegacyNames::Code) => into.missed(file.path, CODE),
            Some(LegacyNames::Lookup) => into.missed(file.path, super::LOOKED_UP),
            _ => {}
        }
        if open || names != Some(LegacyNames::Plain) {
            into.missed(file.path, LEGACY);
        }
        Some(())
    }
}

fn legacy(class: &Class, names: &Value) -> Option<LegacyNames> {
    let cryptographic_class = || {
        crypto_class_in(class, |class| {
            CRYPTOGRAPHY.iter().any(|group| class.starts_with(group))
        })
    };
    let mut kind = LegacyNames::Plain;
    for source in names.sources() {
        class.budget.spend(1)?;
        if kind >= LegacyNames::Calls
            && !matches!(source, Source::Text(target) if code_selector(target) || reflective(target))
        {
            continue;
        }
        let clue = match source {
            Source::Unknown => LegacyNames::Calls,
            Source::Text(name) if intrinsic(name) || named_property(name) => LegacyNames::Calls,
            Source::Text("<$constructor$>") if cryptographic_class()? => LegacyNames::Calls,
            Source::Text(name) => legacy_clue(class, name)?,
            _ => LegacyNames::Plain,
        };
        kind = kind.max(clue);
        if kind == LegacyNames::Code {
            break;
        }
    }
    Some(kind)
}

fn method_lookup(name: &str) -> bool {
    matches!(
        name,
        "getMethod" | "getDeclaredMethod" | "getMethods" | "getDeclaredMethods"
    )
}

fn reflective(name: &str) -> bool {
    method_lookup(name)
        || matches!(
            name,
            "getMetaMethod"
                | "getStaticMetaMethod"
                | "pickMethod"
                | "respondsTo"
                | "methods"
                | "declaredMethods"
                | "metaMethods"
        )
}

fn property_selector(name: &str) -> bool {
    matches!(
        name,
        "putAt" | "setProperty" | "setProperties" | "setAttribute"
    )
}

fn code_selector(method: &str) -> bool {
    matches!(
        method,
        "evaluate" | "parse" | "run" | "me" | "x" | "xy" | "xyz" | "eval" | "load"
    )
}

fn legacy_clue(class: &Class, method: &str) -> Option<LegacyNames> {
    if method_selector(method) {
        return Some(LegacyNames::Calls);
    }
    match contextual_reason(class, None, method)? {
        Some(CODE) => return Some(LegacyNames::Code),
        Some(super::LOOKED_UP) => return Some(LegacyNames::Lookup),
        Some(_) => return Some(LegacyNames::Calls),
        None => {}
    }
    if property_selector(method) && reflection_context(class)? {
        return Some(LegacyNames::Calls);
    }
    let (address, command, algorithm) = candidates(method);
    let address = address || method == "text";
    if !(address || command || algorithm) {
        return Some(LegacyNames::Plain);
    }
    if crypto_class_in(class, |class| known_reason(class, method).is_some())? {
        return Some(LegacyNames::Calls);
    }
    class.budget.spend(class.constants.len())?;
    for text in class.texts() {
        class.budget.spend(1 + text.len())?;
        if address && names::is_address(text)
            || command && command_name(text)
            || algorithm && is_name(text)
        {
            return Some(LegacyNames::Calls);
        }
    }
    Some(LegacyNames::Plain)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reflector {
    Constructor,
    Static,
    Instance,
    Member,
    Field,
}

fn reflector(call: &Call) -> Option<Reflector> {
    match (call.owner, call.name, call.kind) {
        (
            "clojure/lang/Reflector",
            "invokeConstructor",
            "(Ljava/lang/Class;[Ljava/lang/Object;)Ljava/lang/Object;",
        ) => Some(Reflector::Constructor),
        (
            "clojure/lang/Reflector",
            "invokeStaticMethod",
            "(Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;"
            | "(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;",
        ) => Some(Reflector::Static),
        (
            "clojure/lang/Reflector",
            "invokeInstanceMethod",
            "(Ljava/lang/Object;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;",
        ) => Some(Reflector::Instance),
        (
            "clojure/lang/Reflector",
            "invokeNoArgInstanceMember" | "invokeInstanceMember",
            "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/Object;"
            | "(Ljava/lang/Object;Ljava/lang/String;Z)Ljava/lang/Object;",
        ) => Some(Reflector::Member),
        (
            "clojure/lang/Reflector",
            "setInstanceField",
            "(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;",
        ) => Some(Reflector::Field),
        _ => None,
    }
}

fn groovy_bootstrap(bootstrap: Option<(&str, &str, &str)>) -> bool {
    matches!(
        bootstrap,
        Some((
            "org/codehaus/groovy/vmplugin/v7/IndyInterface"
                | "org/codehaus/groovy/vmplugin/v8/IndyInterface",
            "bootstrap",
            GROOVY_BOOTSTRAP,
        ))
    )
}

fn packed_arguments(class: &Class, call: &Call) -> bool {
    matches!(
        reflector(call),
        Some(Reflector::Constructor | Reflector::Static | Reflector::Instance)
    ) || (call.owner == ADAPTER && adapter_invoker(call.name).is_some_and(|mode| mode.packed))
        || (invoker(call.owner) && method_selector(call.name))
        || (call.owner.is_empty()
            && call.name == "invoke"
            && groovy_bootstrap(class.bootstrap(call.index))
            && class.binding(call.index).is_some_and(|arguments| {
                match arguments.first().map(|constant| class.get(*constant)) {
                    Some(Constant::String(target)) => {
                        class.text(target).is_some_and(method_selector)
                    }
                    _ => false,
                }
            }))
}

struct AdapterInvoker {
    packed: bool,
    spread: bool,
    constructor: bool,
}

fn adapter_invoker(name: &str) -> Option<AdapterInvoker> {
    let (base, suffix) = [
        "invokeMethodOnCurrent",
        "invokeMethodOnSuper",
        "invokeStaticMethod",
        "invokeMethod",
        "invokeNew",
    ]
    .into_iter()
    .find_map(|base| Some((base, name.strip_prefix(base)?)))?;
    Some(AdapterInvoker {
        packed: match suffix {
            "N" | "NSafe" | "NSpreadSafe" => true,
            "0" | "0Safe" | "0SpreadSafe" => false,
            _ => return None,
        },
        spread: suffix.ends_with("SpreadSafe"),
        constructor: base == "invokeNew",
    })
}

fn invoker(owner: &str) -> bool {
    matches!(
        owner,
        INVOKER
            | "groovy/lang/GroovyObject"
            | "groovy/lang/GroovyObjectSupport"
            | "groovy/lang/MetaClass"
            | "groovy/lang/MetaObjectProtocol"
            | "groovy/lang/MetaClassImpl"
    )
}

fn method_selector(name: &str) -> bool {
    matches!(
        name,
        "invokeMethod" | "invokeStaticMethod" | "invokeSuperMethod"
    )
}

fn forwards_meta(class: &Class, member: &Member, flow: &Flow, call: &Call) -> bool {
    if member.flags & 0x1000 == 0
        || !matches!(member.name, "invokeMethod" | "setProperty")
        || (call.owner, call.name) != ("groovy/lang/MetaClass", member.name)
        || flow.calls.len() != 2
    {
        return false;
    }
    let [Value::One(Source::Made(getter)), Value::One(Source::Parameter(0)), Value::One(Source::Parameter(1)), Value::One(Source::Parameter(2))] =
        call.arguments.as_slice()
    else {
        return false;
    };
    flow.calls.get(getter).is_some_and(|get| {
        (get.owner, get.name, get.kind) == (class.name, "getMetaClass", "()Lgroovy/lang/MetaClass;")
            && matches!(get.arguments.as_slice(), [Value::One(Source::Parameter(0))])
    })
}

/// Whether the compiler of Groovy wrote this call, which hands on what a nested class
/// was asked for to the class around it. Every nested class has it, and what was asked
/// for stands where it is asked. A method of these names that a person wrote isn't
/// marked as the compiler's, and can do anything.
fn forwards_outward(class: &Class, member: &Member, call: &Call) -> bool {
    if member.flags & 0x1000 == 0 {
        return false;
    }
    let receiver = match (call.owner, call.name) {
        ("", _) => call.arguments.first(),
        (ADAPTER, "setProperty" | "setGroovyObjectProperty") => call.arguments.get(2),
        (ADAPTER, _) => call.arguments.get(1),
        _ => None,
    };
    match (member.name, receiver) {
        (
            "$static_methodMissing"
            | "$static_propertyMissing"
            | "methodMissing"
            | "propertyMissing",
            Some(Value::One(Source::Class(outer))),
        ) => class
            .name
            .strip_prefix(outer)
            .is_some_and(|inner| inner.starts_with('$')),
        (name, Some(Value::One(Source::Parameter(0)))) => {
            !member.is_static()
                && ["invoke$", "set$", "get$"].iter().any(|kind| {
                    name.strip_prefix("this$dist$")
                        .and_then(|name| name.strip_prefix(kind))
                        .is_some_and(|depth| depth.bytes().all(|byte| byte.is_ascii_digit()))
                })
        }
        _ => false,
    }
}

struct Resolved<'a> {
    owner: String,
    name: String,
    kind: String,
    index: u16,
    arguments: Vec<Value<'a>>,
}

#[derive(Default)]
pub(super) struct Calls<'a>(BTreeMap<u32, Resolved<'a>>);

fn runtime_var(call: &Call) -> Option<&'static str> {
    if (call.owner, call.name) != ("clojure/lang/RT", "var") {
        return None;
    }
    match call.arguments.as_slice() {
        [Value::One(Source::Text("clojure.core")), Value::One(Source::Text(name))] => match *name {
            "eval" | "load-string" | "load-file" | "load-reader" => Some(CODE),
            "load" => Some(RESOURCE),
            "resolve" | "requiring-resolve" | "ns-resolve" => Some(super::LOOKED_UP),
            _ => None,
        },
        _ => None,
    }
}

impl<'a> Calls<'a> {
    pub(super) fn read(
        into: &mut Cryptography,
        file: &File,
        class: &Class<'a>,
        member: &Member<'a>,
        flow: &Flow<'a>,
        legacy: &mut Legacy<'a>,
    ) -> Option<Self> {
        let budget = file.budget;
        budget.spend(flow.calls.len())?;
        let escaped = if flow
            .calls
            .values()
            .any(|call| packed_arguments(class, call))
        {
            escaped_arrays(class, flow, budget)?
        } else {
            BTreeSet::new()
        };
        let mut calls = Self::default();
        let room = super::flow::Room::new(budget);
        let (params, _) = types(member.kind)?;
        let method = Method {
            budget,
            class,
            flow,
            params,
            is_static: member.is_static(),
        };
        for (&at, call) in &flow.calls {
            if let (CALL_SITE_ARRAY, "<init>", [_, _, names]) =
                (call.owner, call.name, call.arguments.as_slice())
            {
                legacy.array(class, flow, at, names)?;
            }
            if call.owner == "org/codehaus/groovy/runtime/callsite/CallSite"
                && call.name.starts_with("call")
            {
                legacy.calls = true;
                continue;
            }
            if forwards_meta(class, member, flow, call) {
                continue;
            }
            let outcome = if let Some(reason) =
                runtime_code(call.owner, call.name).or_else(|| runtime_var(call))
            {
                Some(Outcome::Open(reason))
            } else if call.owner.is_empty() {
                let bootstrap = class.bootstrap(call.index);
                if groovy_bootstrap(bootstrap) {
                    method.groovy(&calls, at, call, &escaped)
                } else {
                    match bootstrap {
                        Some((
                            "java/lang/invoke/LambdaMetafactory",
                            "metafactory" | "altMetafactory",
                            _,
                        ))
                        | Some((
                            "java/lang/invoke/StringConcatFactory",
                            "makeConcat" | "makeConcatWithConstants",
                            _,
                        ))
                        | Some(("java/lang/runtime/ObjectMethods", "bootstrap", _))
                        | Some((
                            "java/lang/runtime/SwitchBootstraps",
                            "typeSwitch" | "enumSwitch",
                            _,
                        ))
                        | Some((
                            "scala/runtime/LambdaDeserialize"
                            | "scala/runtime/StructuralCallSite"
                            | "scala/runtime/SymbolLiteral",
                            "bootstrap",
                            _,
                        )) => Some(Outcome::Other),
                        _ => Some(Outcome::Open(DYNAMIC)),
                    }
                }
            } else if let Some(reflector) = reflector(call) {
                method.clojure(&calls, at, call, reflector, &escaped)
            } else if call.owner == ADAPTER {
                method.adapter(&calls, at, call, &escaped)
            } else if property_selector(call.name)
                && (invoker(call.owner)
                    || call.owner == "org/codehaus/groovy/runtime/DefaultGroovyMethods")
            {
                let arguments = if meta_class(call.owner) {
                    call.arguments.get(1..).unwrap_or_default()
                } else {
                    &call.arguments
                };
                method.property_call(&calls, arguments)
            } else if invoker(call.owner) && method_selector(call.name) {
                let args = if matches!(
                    call.owner,
                    INVOKER | "groovy/lang/GroovyObject" | "groovy/lang/GroovyObjectSupport"
                ) {
                    call.arguments.as_slice()
                } else {
                    call.arguments.get(1..).unwrap_or_default()
                };
                method.wrapped(&calls, call.index, args, &escaped)
            } else if invoker(call.owner) && reflective(call.name) {
                contextual_reason(class, Some(call.owner), call.name)?
                    .map(Outcome::Open)
                    .or(Some(Outcome::Other))
            } else {
                continue;
            };
            match outcome {
                Some(Outcome::Call(call)) => {
                    room.take(
                        size_of::<Resolved>()
                            + call.owner.len()
                            + call.name.len()
                            + call.kind.len()
                            + size_of_val(call.arguments.as_slice()),
                    )?;
                    calls.0.insert(at, call);
                }
                Some(Outcome::Open(CHOSEN)) => chosen(into, file.path),
                Some(Outcome::Open(DYNAMIC)) if forwards_outward(class, member, call) => {}
                Some(Outcome::Open(reason)) => into.missed(file.path, reason),
                Some(Outcome::Other) => {}
                None => into.missed(file.path, DYNAMIC),
            }
        }
        (!budget.is_spent()).then_some(calls)
    }

    pub(super) fn apply<'b>(&'b self, mut flow: Flow<'b>, budget: &Budget) -> Option<Flow<'b>> {
        let room = super::flow::Room::new(budget);
        for (&at, call) in &self.0 {
            budget.spend(1 + call.arguments.len())?;
            flow.calls.remove(&at);
            flow.called(
                at,
                Call {
                    owner: &call.owner,
                    name: &call.name,
                    kind: &call.kind,
                    index: call.index,
                    arguments: call.arguments.clone(),
                },
                &room,
            )?;
            flow.dispatched.insert(at);
        }
        Some(flow)
    }
}

struct Method<'a, 'b> {
    budget: &'b Budget,
    class: &'b Class<'a>,
    flow: &'b Flow<'a>,
    params: Vec<&'a str>,
    is_static: bool,
}

enum Outcome<'a> {
    Call(Resolved<'a>),
    Open(&'static str),
    Other,
}

struct Dispatch<'a, 'b> {
    receiver: &'b Value<'a>,
    name: Option<&'b str>,
    arguments: Option<&'b Value<'a>>,
    index: u16,
    spread: bool,
    allocation: Option<u32>,
}

impl<'a> Method<'a, '_> {
    fn groovy(
        &self,
        calls: &Calls,
        at: u32,
        call: &Call<'a>,
        escaped: &BTreeSet<u32>,
    ) -> Option<Outcome<'a>> {
        let [target, flags] = self.class.binding(call.index)? else {
            return None;
        };
        let (Constant::String(target), Constant::Int(flags)) =
            (self.class.get(*target), self.class.get(*flags))
        else {
            return None;
        };
        let target = self.class.text(target)?;
        match call.name {
            "invoke" | "init" | "getProperty" | "setProperty" => {}
            "cast" => return Some(Outcome::Other),
            _ => return Some(Outcome::Open(DYNAMIC)),
        }
        self.budget.spend(1 + call.kind.len())?;
        let (kinds, back) = types(call.kind)?;
        let [receiver, arguments @ ..] = call.arguments.as_slice() else {
            return None;
        };
        let (hint, kinds) = kinds.split_first()?;
        let receiver_kind = self.kind(calls, receiver, hint);
        let owner = self.owner(calls, receiver, hint);
        let is_static = matches!(receiver, Value::One(Source::Class(_)));
        let is_constructor = call.name == "init";
        if is_constructor != (target == "<init>") {
            return None;
        }
        if !(is_static && method_lookup(target)) {
            let owner = owner.or((receiver_kind == CLASS).then_some("java/lang/Class"));
            if let Some(reason) = contextual_reason(self.class, owner, target)? {
                return Some(Outcome::Open(reason));
            }
        }
        if call.name == "setProperty" {
            return Some(if named_property(target) {
                Outcome::Open(CHOSEN)
            } else {
                Outcome::Other
            });
        }
        if call.name == "getProperty" {
            if target != "text" {
                return Some(Outcome::Other);
            }
            return match owner {
                Some(URL) => self.make(
                    URL.to_owned(),
                    "openStream",
                    call.index,
                    &[],
                    OBJECT,
                    call.arguments.clone(),
                ),
                Some(_) => Some(Outcome::Other),
                None => self.unresolved(None, "openStream", &call.arguments),
            };
        }
        if method_selector(target) {
            let args = if owner == Some(INVOKER) || arguments.len() == 3 {
                arguments
            } else {
                &call.arguments
            };
            return self.wrapped(calls, call.index, args, escaped);
        }
        if is_constructor {
            if let Some(reason) = self.properties(owner, arguments, false)? {
                return Some(Outcome::Open(reason));
            }
        }
        if property_selector(target) {
            let outcome = if owner.is_some_and(invoker) || arguments.len() > 2 {
                self.property_call(calls, arguments)?
            } else {
                self.properties(owner, arguments, true)?
                    .map_or(Outcome::Other, Outcome::Open)
            };
            if !matches!(outcome, Outcome::Other) {
                return Some(outcome);
            }
        }
        if is_static && method_lookup(target) {
            self.budget.spend(self.class.methods.len())?;
            if owner != Some(self.class.name)
                || !self
                    .class
                    .methods
                    .iter()
                    .any(|method| method.is_static() && method.name == target)
            {
                return self.make(
                    "java/lang/Class".to_owned(),
                    target,
                    call.index,
                    kinds,
                    back,
                    call.arguments.clone(),
                );
            }
        }
        let text = !is_static
            && matches!(
                receiver_kind,
                TEXT | CHARACTERS
                    | "Ljava/lang/StringBuilder;"
                    | "Ljava/lang/StringBuffer;"
                    | "Lgroovy/lang/GString;"
                    | "Lorg/codehaus/groovy/runtime/GStringImpl;"
            );
        if flags & 16 != 0 {
            return match target {
                "md5" | "sha256" | "digest" if text || receiver_kind == BYTES => {
                    Some(Outcome::Open(CHOSEN))
                }
                "execute" if text => Some(Outcome::Open(RUNS)),
                _ => self.unresolved(owner, target, &call.arguments),
            };
        }
        if text && matches!((target, arguments.len()), ("toURL" | "execute", 0)) {
            return if target == "toURL" {
                self.make(
                    URL.to_owned(),
                    "<init>",
                    call.index,
                    &[TEXT],
                    "V",
                    vec![Value::One(Source::Made(at)), receiver.clone()],
                )
            } else {
                self.make(
                    PROCESS.to_owned(),
                    "execute",
                    call.index,
                    &[TEXT],
                    OBJECT,
                    vec![receiver.clone()],
                )
            };
        }
        if target == "asType"
            && receiver_kind == "Ljava/util/List;"
            && matches!(arguments, [Value::One(Source::Class(TEXTS))])
        {
            return self.make(
                ADAPTER.to_owned(),
                target,
                call.index,
                &["Ljava/util/List;", CLASS],
                OBJECT,
                call.arguments.clone(),
            );
        }
        if (text || !is_static && receiver_kind == BYTES)
            && matches!(
                (target, arguments.len()),
                ("md5" | "sha256", 0) | ("digest", 1)
            )
        {
            let kind = if receiver_kind == BYTES {
                BYTES
            } else {
                CHARACTERS
            };
            let mut types = vec![kind];
            if let [argument] = arguments {
                let kind = self.kind(calls, argument, kinds.first()?);
                if !matches!(kind, TEXT | OBJECT) {
                    return Some(Outcome::Open(CHOSEN));
                }
                types.push(TEXT);
            }
            return self.make(
                GROOVY_ENCODING.to_owned(),
                target,
                call.index,
                &types,
                TEXT,
                call.arguments.clone(),
            );
        }
        let Some(owner) = owner.filter(|_| !is_constructor || is_static) else {
            return self.unresolved(None, target, &call.arguments);
        };
        if owner == self.class.name && intrinsic(target) {
            self.budget
                .spend(self.class.methods.len() + self.class.above.len())?;
            if self
                .class
                .above
                .iter()
                .any(|class| matches!(*class, "groovy/lang/Closure" | "groovy/lang/Script"))
                && !self
                    .class
                    .methods
                    .iter()
                    .any(|method| method.name == target)
            {
                return Some(Outcome::Open(CHOSEN));
            }
        }
        self.budget.spend(1 + owner.len() + arguments.len())?;
        let owner = name(owner);
        let kinds = self.argument_kinds(calls, &owner, target, arguments, kinds.iter().copied());
        let args = if is_constructor {
            std::iter::once(Value::One(Source::Made(at)))
                .chain(arguments.iter().cloned())
                .collect()
        } else if is_static {
            arguments.to_vec()
        } else {
            call.arguments.clone()
        };
        self.make(
            owner,
            target,
            call.index,
            &kinds,
            if is_constructor { "V" } else { back },
            args,
        )
    }

    fn clojure(
        &self,
        calls: &Calls,
        at: u32,
        call: &Call<'a>,
        reflector: Reflector,
        escaped: &BTreeSet<u32>,
    ) -> Option<Outcome<'a>> {
        let (receiver, selector, carrier) = match (reflector, call.arguments.as_slice()) {
            (Reflector::Constructor, [receiver, carrier]) => (receiver, None, Some(carrier)),
            (Reflector::Static | Reflector::Instance, [receiver, selector, carrier]) => {
                (receiver, Some(selector), Some(carrier))
            }
            (Reflector::Member, [receiver, selector])
            | (Reflector::Member, [receiver, selector, Value::One(Source::Number(0))]) => {
                (receiver, Some(selector), None)
            }
            (Reflector::Field | Reflector::Member, [_, selector, ..]) => {
                return Some(if text(selector).is_some_and(named_property) {
                    Outcome::Open(CHOSEN)
                } else {
                    Outcome::Other
                });
            }
            _ => return None,
        };
        let instance = matches!(reflector, Reflector::Instance | Reflector::Member);
        let owner = if instance {
            self.owner(calls, receiver, OBJECT)
        } else {
            match receiver {
                Value::One(Source::Class(owner) | Source::Text(owner)) => Some(*owner),
                Value::One(Source::Made(at)) => self.flow.calls.get(at).and_then(|call| {
                    match (call.owner, call.name, call.arguments.as_slice()) {
                        ("clojure/lang/RT", "classForName", [Value::One(Source::Text(owner))]) => {
                            Some(*owner)
                        }
                        _ => None,
                    }
                }),
                _ => None,
            }
        };
        let target = match (reflector, selector.and_then(text)) {
            (Reflector::Constructor, _) | (Reflector::Static, Some("new")) => Some("<init>"),
            (_, target) => target,
        };
        let args = carrier.map_or(Some(Vec::new()), |carrier| self.carrier(carrier, escaped));
        let Some(target) = target else {
            return self.unknown_selector(owner);
        };
        let (owner, mut args) = match (owner, args) {
            (Some(owner), Some(args)) => (owner, args),
            (owner, args) => {
                return self.unresolved(owner, target, args.as_deref().unwrap_or(&call.arguments));
            }
        };
        self.budget.spend(1 + owner.len())?;
        let owner = name(owner).replace('.', "/");
        let kinds = self.argument_kinds(calls, &owner, target, &args, std::iter::repeat(OBJECT));
        if target == "<init>" {
            args.insert(0, Value::One(Source::Made(at)));
        } else if instance {
            args.insert(0, receiver.clone());
        }
        self.make(
            owner,
            target,
            call.index,
            &kinds,
            if target == "<init>" { "V" } else { OBJECT },
            args,
        )
    }

    fn adapter(
        &self,
        calls: &Calls,
        at: u32,
        call: &Call<'a>,
        escaped: &BTreeSet<u32>,
    ) -> Option<Outcome<'a>> {
        if let Some(mode) = adapter_invoker(call.name) {
            let [_, receiver, args @ ..] = call.arguments.as_slice() else {
                return None;
            };
            let (name, args) = if mode.constructor {
                (Some("<init>"), args)
            } else {
                let (selector, args) = args.split_first()?;
                (text(selector), args)
            };
            let arguments = if mode.packed {
                Some(args.first()?)
            } else {
                None
            };
            return self.named(
                calls,
                Dispatch {
                    receiver,
                    name,
                    arguments,
                    index: call.index,
                    spread: mode.spread,
                    allocation: mode.constructor.then_some(at),
                },
                escaped,
            );
        }
        let (receiver, selector, mut args) = match (call.name, call.arguments.as_slice()) {
            ("getMethodPointer", [receiver, selector]) => {
                let owner = self.owner(calls, receiver, OBJECT);
                return if let Some(target) = text(selector) {
                    self.unresolved(owner, target, &[])
                } else {
                    self.unknown_selector(owner)
                };
            }
            (
                "setProperty"
                | "setPropertySafe"
                | "setGroovyObjectProperty"
                | "setGroovyObjectPropertySafe",
                [value, _, receiver, selector],
            ) => {
                let Some(property) = text(selector) else {
                    return self.unknown_selector(self.owner(calls, receiver, OBJECT));
                };
                let Some((first, rest)) = property.split_at_checked(1) else {
                    return Some(Outcome::Other);
                };
                if !first.as_bytes()[0].is_ascii_alphabetic() {
                    return Some(Outcome::Other);
                }
                self.budget.spend(1 + property.len())?;
                (
                    receiver,
                    format!("set{}{rest}", first.to_ascii_uppercase()),
                    vec![value.clone()],
                )
            }
            (
                "setPropertySpreadSafe" | "setGroovyObjectPropertySpreadSafe",
                [_, _, _, selector],
            ) => {
                return Some(if text(selector).is_some_and(named_property) {
                    Outcome::Open(CHOSEN)
                } else {
                    Outcome::Other
                });
            }
            (name, [_, receiver, args @ ..]) if name.starts_with("invoke") => {
                let owner = self.owner(calls, receiver, OBJECT);
                return match args.first().and_then(text) {
                    Some(target) => self.unresolved(owner, target, args),
                    None => self.unknown_selector(owner),
                };
            }
            _ => return Some(Outcome::Other),
        };
        let owner = self.owner(calls, receiver, OBJECT);
        let Some(owner) = owner else {
            return self.unresolved(None, &selector, &args);
        };
        self.budget.spend(1 + owner.len())?;
        let owner = name(owner);
        let kinds = self.argument_kinds(calls, &owner, &selector, &args, std::iter::repeat(OBJECT));
        if !matches!(receiver, Value::One(Source::Class(_))) {
            args.insert(0, receiver.clone());
        }
        let back = if call.kind.ends_with(")V") {
            "V"
        } else {
            OBJECT
        };
        self.make(owner, &selector, call.index, &kinds, back, args)
    }

    fn wrapped(
        &self,
        calls: &Calls,
        index: u16,
        args: &[Value<'a>],
        escaped: &BTreeSet<u32>,
    ) -> Option<Outcome<'a>> {
        let [receiver, selector, arguments] = args else {
            return None;
        };
        self.named(
            calls,
            Dispatch {
                receiver,
                name: text(selector),
                arguments: Some(arguments),
                index,
                spread: false,
                allocation: None,
            },
            escaped,
        )
    }

    fn named(
        &self,
        calls: &Calls,
        site: Dispatch<'a, '_>,
        escaped: &BTreeSet<u32>,
    ) -> Option<Outcome<'a>> {
        let owner = if site.spread {
            None
        } else {
            self.owner(calls, site.receiver, OBJECT)
        };
        let Some(target) = site.name else {
            return self.unknown_selector(owner);
        };
        if let Some(reason) = contextual_reason(self.class, owner, target)? {
            return Some(Outcome::Open(reason));
        }
        let mut args = if let Some(args) = site.arguments {
            if let Some(array) = self.carrier(args, escaped) {
                array
            } else if matches!(
                args,
                Value::One(Source::Text(_) | Source::Class(_) | Source::Number(_))
            ) {
                vec![args.clone()]
            } else {
                return self.unresolved(owner, target, std::slice::from_ref(args));
            }
        } else {
            Vec::new()
        };
        if site.allocation.is_some() || property_selector(target) {
            if let Some(reason) = self.properties(owner, &args, site.allocation.is_none())? {
                return Some(Outcome::Open(reason));
            }
        }
        let Some(owner) = owner else {
            return self.unresolved(None, target, &args);
        };
        self.budget.spend(1 + owner.len())?;
        let owner = name(owner);
        let kinds = self.argument_kinds(calls, &owner, target, &args, std::iter::repeat(OBJECT));
        let back = if let Some(at) = site.allocation {
            args.insert(0, Value::One(Source::Made(at)));
            "V"
        } else {
            if !matches!(site.receiver, Value::One(Source::Class(_))) {
                args.insert(0, site.receiver.clone());
            }
            OBJECT
        };
        self.make(owner, target, site.index, &kinds, back, args)
    }

    fn property_call(&self, calls: &Calls, arguments: &[Value<'a>]) -> Option<Outcome<'a>> {
        let [receiver, args @ ..] = arguments else {
            return Some(Outcome::Other);
        };
        let owner = self.owner(calls, receiver, OBJECT);
        Some(
            self.properties(owner, args, true)?
                .map_or(Outcome::Other, Outcome::Open),
        )
    }

    fn properties(
        &self,
        owner: Option<&str>,
        arguments: &[Value<'a>],
        direct: bool,
    ) -> Option<Option<&'static str>> {
        let mut unknown = false;
        if direct {
            if let Some(selector) = arguments.first() {
                self.budget.spend(selector.sources().count())?;
                unknown = selector.sources().any(dynamic_property);
            }
        }
        for value in arguments {
            self.budget.spend(1)?;
            if direct {
                self.budget.spend(value.sources().count())?;
                if value.sources().any(property_name) {
                    return Some(Some(CHOSEN));
                }
            }
            let Value::One(Source::Made(at)) = value else {
                continue;
            };
            let Some(map) = self.flow.calls.get(at) else {
                continue;
            };
            if !matches!(map.owner, ADAPTER | INVOKER) || map.name != "createMap" {
                continue;
            }
            let [Value::One(Source::Made(array))] = map.arguments.as_slice() else {
                continue;
            };
            if direct && arguments.first() == Some(value) {
                unknown = false;
            }
            for ((_, index), key) in self.flow.placed.range((*array, 0)..=(*array, i32::MAX)) {
                self.budget.spend(1)?;
                if index % 2 == 0 {
                    self.budget.spend(key.sources().count())?;
                    if key.sources().any(property_name) {
                        return Some(Some(CHOSEN));
                    }
                    unknown |= key.sources().any(dynamic_property);
                }
            }
            unknown |= self.flow.scattered.contains(array);
        }
        if unknown {
            let relevant = match owner {
                Some(owner) => super::cryptographic_class(owner),
                None => reflection_context(self.class)?,
            };
            if relevant {
                return match self.unknown_selector(owner)? {
                    Outcome::Open(reason) => Some(Some(reason)),
                    _ => Some(None),
                };
            }
        }
        Some(None)
    }

    fn carrier(&self, value: &Value, escaped: &BTreeSet<u32>) -> Option<Vec<Value<'a>>> {
        let Value::One(Source::Made(array)) = value else {
            return None;
        };
        let length = self.flow.array_lengths.get(array).copied().flatten()?;
        if length > 255 || escaped.contains(array) || self.flow.scattered.contains(array) {
            return None;
        }
        self.budget.spend(1 + length)?;
        Some(
            (0..length as i32)
                .map(|index| {
                    self.flow
                        .placed
                        .get(&(*array, index))
                        .cloned()
                        .unwrap_or(super::flow::UNKNOWN)
                })
                .collect(),
        )
    }

    fn owner<'b>(&'b self, calls: &'b Calls, value: &Value<'a>, hint: &'b str) -> Option<&'b str> {
        if let Value::One(Source::Class(class)) = value {
            return Some(*class);
        }
        if let Value::One(Source::Made(at)) = value {
            if let Some(call) = calls.0.get(at).filter(|call| call.name == "<init>") {
                return Some(&call.owner);
            }
        }
        let kind = self.kind(calls, value, hint);
        if matches!(kind, OBJECT | CLASS) {
            return None;
        }
        kind.strip_prefix('L')?.strip_suffix(';')
    }

    fn unknown_selector(&self, owner: Option<&str>) -> Option<Outcome<'a>> {
        if let Some(owner) = owner {
            self.budget.spend(1 + owner.len())?;
            let owner = name(owner).replace('.', "/");
            if CRYPTOGRAPHY.iter().any(|prefix| owner.starts_with(prefix))
                || libraries::has_methods(&owner)
            {
                return Some(Outcome::Open(CHOSEN));
            }
        }
        Some(Outcome::Open(DYNAMIC))
    }

    fn unresolved(&self, owner: Option<&str>, method: &str, args: &[Value]) -> Option<Outcome<'a>> {
        self.budget
            .spend(1 + method.len() + owner.map_or(0, str::len))?;
        if let Some(reason) = contextual_reason(self.class, owner, method)? {
            return Some(Outcome::Open(reason));
        }
        if let Some(owner) = owner {
            let owner = name(owner).replace('.', "/");
            let reason = known_reason(&owner, method).or_else(|| {
                (intrinsic(method) && libraries::by_call(&owner, method).is_some())
                    .then_some(CHOSEN)
            });
            return Some(reason.map_or(Outcome::Other, Outcome::Open));
        }
        if intrinsic(method) {
            return Some(Outcome::Open(CHOSEN));
        }
        let (opens_address, starts_command, takes_name) = candidates(method);
        if !(opens_address || starts_command || takes_name) {
            return Some(Outcome::Other);
        }
        for value in args {
            for source in value.sources() {
                self.budget.spend(1)?;
                let Source::Text(text) = source else { continue };
                self.budget.spend(text.len())?;
                if starts_command && command_name(text) {
                    return Some(Outcome::Open(RUNS));
                }
                if opens_address && names::is_address(text) {
                    return Some(Outcome::Open(ADDRESS));
                }
                if takes_name && is_name(text) {
                    return Some(Outcome::Open(CHOSEN));
                }
            }
        }
        let mut reason = None;
        crypto_class_in(self.class, |class| {
            reason = known_reason(class, method);
            reason.is_some()
        })?;
        Some(reason.map_or(Outcome::Other, Outcome::Open))
    }

    fn kind<'b>(&'b self, calls: &'b Calls, value: &Value<'a>, hint: &'b str) -> &'b str {
        if hint != OBJECT {
            return hint;
        }
        match value {
            Value::One(Source::Text(_)) => TEXT,
            Value::One(Source::Field(_, _, kind)) => kind,
            Value::One(Source::Parameter(index)) => usize::from(*index)
                .checked_sub(usize::from(!self.is_static))
                .and_then(|at| self.params.get(at).copied())
                .unwrap_or(OBJECT),
            Value::One(Source::Made(at)) => {
                let kind = calls
                    .0
                    .get(at)
                    .map(|call| call.kind.as_str())
                    .or_else(|| self.flow.calls.get(at).map(|call| call.kind));
                kind.and_then(|kind| kind.rsplit_once(')'))
                    .map_or(OBJECT, |(_, kind)| if kind == "V" { OBJECT } else { kind })
            }
            _ => OBJECT,
        }
    }

    fn argument_kinds<'b>(
        &'b self,
        calls: &'b Calls,
        owner: &str,
        target: &str,
        arguments: &[Value<'a>],
        hints: impl Iterator<Item = &'b str>,
    ) -> Vec<&'b str> {
        let takes_name = asks(owner, target, FACTORY_KIND, 1).is_some();
        arguments
            .iter()
            .zip(hints)
            .enumerate()
            .map(|(index, (value, hint))| {
                let kind = self.kind(calls, value, hint);
                // An erased first argument to a named factory may be a text held elsewhere.
                if index == 0
                    && takes_name
                    && matches!(
                        kind,
                        OBJECT
                            | "Lgroovy/lang/GString;"
                            | "Lorg/codehaus/groovy/runtime/GStringImpl;"
                    )
                {
                    TEXT
                } else {
                    kind
                }
            })
            .collect()
    }

    fn make(
        &self,
        owner: String,
        target: &str,
        index: u16,
        kinds: &[&str],
        back: &str,
        arguments: Vec<Value<'a>>,
    ) -> Option<Outcome<'a>> {
        let factory = target == "getInstance" && asks(&owner, target, FACTORY_KIND, 1).is_some();
        let back_len = if factory { owner.len() + 2 } else { back.len() };
        let length = 2 + back_len + kinds.iter().map(|kind| kind.len()).sum::<usize>();
        self.budget
            .spend(1 + length + target.len() + arguments.len())?;
        if length > usize::from(u16::MAX) {
            return None;
        }
        let mut kind = String::with_capacity(length);
        kind.push('(');
        for item in kinds {
            kind.push_str(item);
        }
        kind.push(')');
        if factory {
            kind.push('L');
            kind.push_str(&owner);
            kind.push(';');
        } else {
            kind.push_str(back);
        }
        let (parameters, _) = types(&kind)?;
        let count = parameters.len();
        // A receiver, when present, precedes the declared arguments.
        if count != kinds.len() || !(count..=count + 1).contains(&arguments.len()) {
            return None;
        }
        Some(Outcome::Call(Resolved {
            owner,
            name: name(target),
            kind,
            index,
            arguments,
        }))
    }
}

fn text<'a>(value: &Value<'a>) -> Option<&'a str> {
    match value {
        Value::One(Source::Text(text)) => Some(*text),
        _ => None,
    }
}

fn named_property(name: &str) -> bool {
    matches!(name, "enabledProtocols" | "protocols")
}

fn property_name(source: Source) -> bool {
    matches!(source, Source::Text(name) if named_property(name))
}

fn dynamic_property(source: Source) -> bool {
    !matches!(
        source,
        Source::Text(_) | Source::Number(_) | Source::Nothing
    )
}

fn meta_class(owner: &str) -> bool {
    matches!(
        owner,
        "groovy/lang/MetaClass" | "groovy/lang/MetaClassImpl" | "groovy/lang/MetaObjectProtocol"
    )
}

fn candidates(method: &str) -> (bool, bool, bool) {
    let address = matches!(method, "uri" | "toURL")
        || OPEN.iter().any(|(_, names, _)| {
            names
                .iter()
                .any(|symbol| symbol.rsplit('.').next() == Some(method))
        });
    let command = matches!(method, "exec" | "execute" | "command" | "commandSplit");
    let algorithm = matches!(
        method,
        "get" | "create" | "digest" | "getDefault" | "<init>"
    );
    (address, command, algorithm)
}

/// Names that warrant a gap even when a compiler erased the receiver type.
pub(super) fn intrinsic(method: &str) -> bool {
    matches!(
        method,
        "getInstance"
            | "getDigest"
            | "getInitializedMac"
            | "setEnabledProtocols"
            | "setProtocols"
            | "setNamedGroups"
    ) || KEYS.iter().any(|(name, ..)| *name == method)
        || (method.len() < 64 && libraries::has_call_name(method))
}

fn crypto_class_in(class: &Class, mut matches: impl FnMut(&str) -> bool) -> Option<bool> {
    class.budget.spend(class.constants.len())?;
    Some(class.classes().any(&mut matches))
}

fn contextual_reason(
    class: &Class,
    owner: Option<&str>,
    selector: &str,
) -> Option<Option<&'static str>> {
    if let Some(owner) = owner {
        let lookup = reflective(selector)
            && (matches!(
                owner,
                "java/lang/Class" | "groovy/lang/MetaClass" | "groovy/lang/MetaClassImpl"
            ) || super::cryptographic_class(owner));
        return Some(runtime_code(owner, selector).or(lookup.then_some(super::LOOKED_UP)));
    }
    if selector == "parseClass" {
        // Only the class loader of Groovy has a method of this name.
        return Some(Some(CODE));
    }
    if code_selector(selector) {
        let mut reason = None;
        crypto_class_in(class, |owner| {
            reason = runtime_code(owner, selector);
            reason.is_some()
        })?;
        return Some(reason);
    }
    if reflective(selector) && reflection_context(class)? {
        return Some(Some(super::LOOKED_UP));
    }
    Some(None)
}

fn reflection_context(class: &Class) -> Option<bool> {
    if crypto_class_in(class, super::cryptographic_class)? {
        return Some(true);
    }
    class.budget.spend(class.constants.len())?;
    for text in class.texts() {
        class.budget.spend(1 + text.len())?;
        if text.len() < 256
            && text.contains(['.', '/'])
            && super::cryptographic_class(&text.replace('.', "/"))
        {
            return Some(true);
        }
    }
    Some(false)
}

fn known_reason(owner: &str, method: &str) -> Option<&'static str> {
    if let Some(reason) = runtime_code(owner, method) {
        Some(reason)
    } else if commands::starts(owner, method).is_some() {
        Some(RUNS)
    } else if opened(owner, method).is_some() {
        Some(ADDRESS)
    } else {
        (asks(owner, method, FACTORY_KIND, 1).is_some()
            || plain_tls(owner, method).is_some()
            || (owner, method) == (GROOVY_ENCODING, "digest")
            || OTHERS
                .iter()
                .any(|(class, name, ..)| *class == owner && *name == method))
        .then_some(CHOSEN)
    }
}

fn runtime_code(owner: &str, name: &str) -> Option<&'static str> {
    match (owner, name) {
        ("groovy/lang/GroovyShell", "evaluate" | "parse" | "run")
        | ("groovy/util/Eval", "me" | "x" | "xy" | "xyz")
        | ("groovy/lang/GroovyClassLoader", "parseClass")
        | ("javax/script/ScriptEngine" | "javax/script/AbstractScriptEngine", "eval")
        | (
            "clojure/core$eval"
            | "clojure/core$load_string"
            | "clojure/core$load_file"
            | "clojure/core$load_reader",
            "invoke" | "invokeStatic",
        )
        | ("clojure/lang/Compiler", "eval" | "load" | "loadFile") => Some(CODE),
        ("clojure/core$load", "invoke" | "invokeStatic") | ("clojure/lang/RT", "load") => {
            Some(RESOURCE)
        }
        (
            "clojure/core$resolve" | "clojure/core$requiring_resolve" | "clojure/core$ns_resolve",
            "invoke" | "invokeStatic",
        ) => Some(super::LOOKED_UP),
        _ => None,
    }
}

fn command_name(line: &str) -> bool {
    line.split_ascii_whitespace().next().is_some_and(|word| {
        matches!(
            word.rsplit(['/', '\\']).next(),
            Some("openssl" | "ssh" | "gpg" | "curl")
        )
    })
}
fn escaped_arrays(class: &Class, flow: &Flow, budget: &Budget) -> Option<BTreeSet<u32>> {
    let mut escaped = BTreeSet::new();
    let arguments = flow.calls.values().flat_map(|call| {
        let carrier = packed_arguments(class, call) && !call.arguments.is_empty();
        let count = call.arguments.len() - usize::from(carrier);
        &call.arguments[..count]
    });
    for value in arguments
        .chain(flow.fields.values())
        .chain(&flow.returned)
        .chain(&flow.inside)
    {
        for source in value.sources() {
            budget.spend(1)?;
            if let Source::Made(at) = source {
                escaped.insert(at);
            }
        }
    }
    Some(escaped)
}
