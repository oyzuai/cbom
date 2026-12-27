//! JVM calls whose target comes from Groovy or Clojure's runtime dispatch.

use super::{
    asks, chosen, commands, libraries, name, opened, plain_tls, types, Call, Class, Constant, Flow,
    Member, Source, Value, CRYPTOGRAPHY, FACTORY_KIND, GROOVY_ENCODING, KEYS, OPEN, OTHERS, TEXT,
};
use crate::{crypto::Cryptography, Budget, File};
use std::collections::{BTreeMap, BTreeSet};

const BOOTSTRAP: (&str, &str, &str) = (
    "org/codehaus/groovy/vmplugin/v8/IndyInterface",
    "bootstrap",
    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;I)Ljava/lang/invoke/CallSite;",
);
const OBJECT: &str = "Ljava/lang/Object;";
const CLASS: &str = "Ljava/lang/Class;";
const CHARACTERS: &str = "Ljava/lang/CharSequence;";
const BYTES: &str = "[B";

#[derive(Clone, Copy)]
enum Reflector {
    Constructor,
    Static,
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
        _ => None,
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

impl<'a> Calls<'a> {
    pub(super) fn read(
        into: &mut Cryptography,
        file: &File,
        class: &Class<'a>,
        member: &Member<'a>,
        flow: &Flow<'a>,
    ) -> Option<Self> {
        let budget = file.budget;
        budget.spend(flow.calls.len())?;
        let escaped = if flow.calls.values().any(|call| reflector(call).is_some()) {
            escaped_arrays(flow, budget)?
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
            let outcome = if call.owner.is_empty()
                && matches!(call.name, "invoke" | "init")
                && class.bootstrap(call.index) == Some(BOOTSTRAP)
            {
                method.groovy(&calls, at, call)
            } else if let Some(reflector) = reflector(call) {
                method.clojure(&calls, at, call, reflector, &escaped)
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
                Some(Outcome::Open) => chosen(into, file.path),
                Some(Outcome::Other) => {}
                None => into.missed(
                    file.path,
                    "has a dynamic call whose target could not be read",
                ),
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
    Open,
    Other,
}

impl<'a> Method<'a, '_> {
    fn groovy(&self, calls: &Calls, at: u32, call: &Call<'a>) -> Option<Outcome<'a>> {
        let [target, flags] = self.class.binding(call.index)? else {
            return None;
        };
        let (Constant::String(target), Constant::Int(flags)) =
            (self.class.get(*target), self.class.get(*flags))
        else {
            return None;
        };
        let target = self.class.text(target)?;
        self.budget.spend(1 + call.kind.len())?;
        let (kinds, back) = types(call.kind)?;
        let [receiver, arguments @ ..] = call.arguments.as_slice() else {
            return None;
        };
        let (hint, kinds) = kinds.split_first()?;
        let is_constructor = call.name == "init";
        if is_constructor != (target == "<init>") {
            return None;
        }
        let is_static = matches!(receiver, Value::One(Source::Class(_)));
        let receiver_kind = self.kind(calls, receiver, hint);
        let owner = match receiver {
            Value::One(Source::Class(class)) => Some(*class),
            _ if !is_constructor && receiver_kind != CLASS => receiver_kind
                .strip_prefix('L')
                .and_then(|kind| kind.strip_suffix(';')),
            _ => None,
        };
        // Groovy adds these static library methods to text and byte arrays.
        let extension_receiver = !is_static
            && matches!(
                receiver_kind,
                TEXT | CHARACTERS
                    | "Ljava/lang/StringBuilder;"
                    | "Ljava/lang/StringBuffer;"
                    | BYTES
            );
        if flags & 16 != 0 {
            return Some(
                if extension_receiver && matches!(target, "md5" | "sha256" | "digest") {
                    Outcome::Open
                } else {
                    unresolved(owner, target)
                },
            );
        }
        if extension_receiver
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
                    return Some(Outcome::Open);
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
        let owner = match receiver {
            Value::One(Source::Made(at))
                if owner.is_none_or(|owner| owner == "java/lang/Object") =>
            {
                calls
                    .0
                    .get(at)
                    .filter(|made| made.name == "<init>")
                    .map(|made| &*made.owner)
            }
            _ => owner,
        };
        let Some(owner) = owner.filter(|owner| *owner != "java/lang/Object") else {
            return Some(unresolved(None, target));
        };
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
        let (receiver, target, carrier) = match (reflector, call.arguments.as_slice()) {
            (Reflector::Constructor, [receiver, carrier]) => (receiver, Some("<init>"), carrier),
            (Reflector::Static, [receiver, selector, carrier]) => {
                let target = match selector {
                    Value::One(Source::Text("new")) => Some("<init>"),
                    Value::One(Source::Text(name)) => Some(*name),
                    _ => None,
                };
                (receiver, target, carrier)
            }
            _ => return None,
        };
        let owner = match receiver {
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
        };
        let owner = match owner {
            Some(owner) => {
                self.budget.spend(1 + owner.len())?;
                Some(name(owner).replace('.', "/"))
            }
            None => None,
        };
        let Some(target) = target else {
            return Some(
                if owner.as_deref().is_none_or(|owner| {
                    CRYPTOGRAPHY.iter().any(|prefix| owner.starts_with(prefix))
                        || libraries::has_methods(owner)
                }) {
                    Outcome::Open
                } else {
                    Outcome::Other
                },
            );
        };
        let Some(owner) = owner else {
            return Some(unresolved(None, target));
        };
        let Value::One(Source::Made(array)) = carrier else {
            return Some(unresolved(Some(&owner), target));
        };
        let length = self.flow.array_lengths.get(array).copied().flatten();
        let Some(length) = length.filter(|n| {
            *n <= 255 && !escaped.contains(array) && !self.flow.scattered.contains(array)
        }) else {
            return Some(unresolved(Some(&owner), target));
        };
        self.budget.spend(1 + length)?;
        let mut args: Vec<_> = (0..length as i32)
            .map(|index| {
                self.flow
                    .placed
                    .get(&(*array, index))
                    .cloned()
                    .unwrap_or(super::flow::UNKNOWN)
            })
            .collect();
        let kinds = self.argument_kinds(calls, &owner, target, &args, std::iter::repeat(OBJECT));
        if target == "<init>" {
            args.insert(0, Value::One(Source::Made(at)));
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
                if index == 0 && kind == OBJECT && takes_name {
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
        let length = 2 + back.len() + kinds.iter().map(|kind| kind.len()).sum::<usize>();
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
        kind.push_str(back);
        Some(Outcome::Call(Resolved {
            owner,
            name: name(target),
            kind,
            index,
            arguments,
        }))
    }
}

fn unresolved<'a>(owner: Option<&str>, method: &str) -> Outcome<'a> {
    let known = match owner {
        Some(owner) => {
            asks(owner, method, FACTORY_KIND, 1).is_some()
                || opened(owner, method).is_some()
                || plain_tls(owner, method).is_some()
                || commands::starts(owner, method).is_some()
                || libraries::by_call(owner, method).is_some()
                || (owner, method) == (GROOVY_ENCODING, "digest")
        }
        None => {
            matches!(
                method,
                "getInstance" | "digest" | "getDefault" | "exec" | "uri"
            ) || libraries::has_call_name(method)
                || OTHERS.iter().any(|(_, name, ..)| *name == method)
                || KEYS.iter().any(|(name, ..)| *name == method)
                || OPEN.iter().any(|(_, names, _)| {
                    names
                        .iter()
                        .any(|name| name.rsplit('.').next() == Some(method))
                })
        }
    };
    if known {
        Outcome::Open
    } else {
        Outcome::Other
    }
}

fn escaped_arrays(flow: &Flow, budget: &Budget) -> Option<BTreeSet<u32>> {
    let mut escaped = BTreeSet::new();
    let arguments = flow.calls.values().flat_map(|call| {
        let carrier = reflector(call).is_some() && !call.arguments.is_empty();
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
