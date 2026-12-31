//! BEAM files are decoded as data. Only a call instruction can
//! connect an imported operation or an argument to a finding.

mod calls;
mod format;
pub(super) mod source;
mod terms;

use self::{
    calls::{dispatch, Dispatch, Site, DYNAMIC, ESCAPED},
    format::{literal_data, Arg, Bytes, Instruction, Line, Module, Target},
    terms::{Terms, Value},
};
use super::{material, name, Cryptography};
use crate::{File, Look, SPENT};
use std::collections::{BTreeMap, BTreeSet};

pub(super) use format::{is_beam, release_boot, release_manifest};

const OPERAND: &str = "has a malformed BEAM instruction operand";
const CALL: &str = "has a malformed BEAM call target";
const CODE: &str = "has an incomplete or malformed BEAM code stream";

pub(super) fn read(into: &mut Cryptography, file: &File<'_>) -> Look {
    let module = Module::read(file.bytes, file.budget)?;
    let data = literal_data(module.literal_chunk, file.budget)?;
    let mut terms = Terms::default();
    if module.literal_chunk.is_some() {
        // A key is one of the texts in the table, which is packed as a rule.
        file.budget.spend(data.len()).ok_or(SPENT)?;
        let texts = File {
            bytes: &data,
            ..*file
        };
        material::embedded(into, &texts, false);
    }
    let literals = terms.literals(&data, file.budget)?;
    let mut registers = Registers::default();
    let mut code = Bytes(module.code);
    let mut line = Line::default();
    let mut caller = String::new();
    let mut functions = 0;
    let mut labels = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    loop {
        if code.0.is_empty() {
            return Err(CODE.into());
        }
        file.budget.spend(1).ok_or(SPENT)?;
        let instruction = Instruction::read(&mut code, &module, literals.len(), file.budget)?;
        let [a, b, c, d, e, f, ..] = instruction.args;
        let mut site = Site {
            source: false,
            into,
            file,
            caller: &caller,
            line,
        };
        let value = |arg| registers.get(arg, &module, &literals);
        for &operand in instruction
            .args
            .iter()
            .chain(instruction.extra.iter().flatten())
        {
            if operand.tag == 8 {
                if let Value::Remote(target) = value(operand) {
                    site.capture(target)?;
                }
            }
        }
        match instruction.opcode {
            1 => {
                if a.tag != 0 || a.value == 0 || a.value >= module.labels || !labels.insert(a.value)
                {
                    return Err(CODE.into());
                }
                // Code from elsewhere gets here too, so what is known ends.
                file.budget.spend(registers.0.len()).ok_or(SPENT)?;
                escape(&mut site, registers.0.values().copied(), &terms)?;
                registers.clear();
            }
            2 => {
                let owner = a
                    .as_atom()
                    .and_then(|index| module.atom(index))
                    .ok_or(OPERAND)?;
                let function = b
                    .as_atom()
                    .and_then(|index| module.atom(index))
                    .ok_or(OPERAND)?;
                let arity = arity(c)?;
                if a.value != 1 {
                    return Err(CODE.into());
                }
                file.budget
                    .spend(owner.len() + function.len())
                    .ok_or(SPENT)?;
                caller = format!("{}:{}/{arity}", name(owner), name(function));
                functions += 1;
                registers.clear();
            }
            3 => {
                if functions != module.functions
                    || !code.0.is_empty()
                    || !destinations
                        .iter()
                        .chain(&module.funs)
                        .all(|label| labels.contains(label))
                {
                    return Err(CODE.into());
                }
                if terms.limited() {
                    into.missed(file.path, "has too many BEAM literal values to follow");
                }
                return Ok(());
            }
            4..=6 => {
                if b.tag != 5 || b.value == 0 {
                    return Err(CALL.into());
                }
                destinations.insert(b.value);
                let arguments = registers.arguments(arity(a)?, file)?;
                escape(&mut site, arguments, &terms)?;
                registers.after_call(instruction.opcode != 4, file)?;
            }
            7 | 8 | 78 => {
                let arity = arity(a)?;
                let target = module.import(b, arity).ok_or(CALL)?;
                let args = registers.arguments(arity, file)?;
                let result = invoke(&mut site, target, &args, &terms, 0)?;
                registers.after_call(instruction.opcode != 7, file)?;
                if instruction.opcode == 7 {
                    registers.set_x(0, result);
                } else {
                    escape(&mut site, [result], &terms)?;
                }
            }
            9..=11 | 124 | 125 | 152 => {
                let (operand, args, dst, live) = match instruction.opcode {
                    9 => (a, [Arg::OTHER; 3], b, None),
                    10 => (b, [c, Arg::OTHER, Arg::OTHER], d, None),
                    11 => (b, [c, d, Arg::OTHER], e, None),
                    124 => (c, [d, Arg::OTHER, Arg::OTHER], e, b.as_unsigned()),
                    125 => (c, [d, e, Arg::OTHER], f, b.as_unsigned()),
                    _ => (c, [d, e, f], instruction.args[6], b.as_unsigned()),
                };
                let arity = match instruction.opcode {
                    9 => 0,
                    10 | 124 => 1,
                    11 | 125 => 2,
                    _ => 3,
                };
                let target = module.import(operand, arity).ok_or(CALL)?;
                let values = args.map(value);
                let result = invoke(&mut site, target, &values[..arity], &terms, 0)?;
                if let Some(live) = live {
                    registers.live_x(live, file)?;
                }
                registers.set(dst, result)?;
            }
            12..=16 => {
                let live = if matches!(instruction.opcode, 13 | 15) {
                    c
                } else {
                    b
                };
                registers.live_x(live.as_unsigned().ok_or(OPERAND)?, file)?;
                if instruction.opcode != 16 {
                    registers.only_bank(3, file)?;
                }
            }
            17 => registers.set(a, Value::Nil)?,
            18 | 136 => registers.only_bank(3, file)?,
            19 => {
                escape(&mut site, [registers.x(0)], &terms)?;
                registers.clear();
            }
            39..=58 | 77 | 114 | 115 | 129 | 131 | 156 | 157 | 159 => {}
            64 | 128 => registers.set(b, value(a))?,
            65 => {
                let (head, tail) = terms.pair(value(a)).unwrap_or_default();
                registers.set(b, head)?;
                registers.set(c, tail)?;
            }
            66 => {
                let index = b.as_unsigned().ok_or(OPERAND)?;
                let item = terms
                    .elements(value(a))
                    .and_then(|items| items.get(index))
                    .copied();
                registers.set(c, item.unwrap_or_default())?;
            }
            69 => {
                let result = terms.cons(value(a), value(b));
                registers.set(c, result)?;
            }
            75 | 178 => {
                let (arity, fun) = if instruction.opcode == 75 {
                    let arity = arity(a)?;
                    (arity, registers.x(arity))
                } else {
                    let arity = arity(b)?;
                    let mut fun = value(c);
                    if let Some(index) = a.as_unsigned() {
                        module.funs.get(index).ok_or(CALL)?;
                        if matches!(fun, Value::Remote(_)) {
                            return Err(CALL.into());
                        }
                        fun = Value::Local;
                    } else if !a
                        .as_atom()
                        .and_then(|index| module.atom(index))
                        .is_some_and(calls::fun_hint)
                    {
                        return Err(CALL.into());
                    }
                    (arity, fun)
                };
                let args = registers.arguments(arity, file)?;
                let result = invoke_fun(&mut site, fun, &args, &terms, 0)?;
                registers.after_call(false, file)?;
                registers.set_x(0, result);
            }
            76 => return Err("has an obsolete BEAM make_fun instruction".into()),
            103 | 171 => {
                module.funs.get(a.as_unsigned().ok_or(CALL)?).ok_or(CALL)?;
                let dst = if instruction.opcode == 171 {
                    escape(
                        &mut site,
                        instruction.extra.ok_or(OPERAND)?.into_iter().map(value),
                        &terms,
                    )?;
                    b
                } else {
                    Arg { tag: 3, value: 0 }
                };
                registers.set(dst, Value::Local)?;
            }
            112 | 113 => {
                let arity = arity(a)?;
                let args = registers.arguments(arity, file)?;
                let result = invoke_mfa(
                    &mut site,
                    registers.x(arity),
                    registers.x(arity + 1),
                    &args,
                    &terms,
                    0,
                )?;
                registers.after_call(instruction.opcode == 113, file)?;
                if instruction.opcode == 112 {
                    registers.set_x(0, result);
                } else {
                    escape(&mut site, [result], &terms)?;
                }
            }
            153 | 183 | 184 => {
                let at = if instruction.opcode == 184 { b } else { a };
                let index = at.as_unsigned().ok_or(OPERAND)?;
                if !module.lines.is_empty() {
                    line = *module.lines.get(index).ok_or(OPERAND)?;
                }
            }
            162 | 163 => {
                let result = terms.pair(value(a)).map(|(head, tail)| {
                    if instruction.opcode == 162 {
                        head
                    } else {
                        tail
                    }
                });
                registers.set(b, result.unwrap_or_default())?;
            }
            164 => {
                let result = terms.tuple(
                    instruction
                        .extra
                        .ok_or(OPERAND)?
                        .into_iter()
                        .map(value)
                        .collect(),
                );
                registers.set(a, result)?;
            }
            169 => {
                let left = value(a);
                let right = value(b);
                registers.set(a, right)?;
                registers.set(b, left)?;
            }
            172 => {
                for register in instruction.extra.ok_or(OPERAND)? {
                    if register.tag != 4 {
                        return Err(OPERAND.into());
                    }
                    registers.set(register, Value::Nil)?;
                }
            }
            149 | 179 => {} // on_load marks a local function and nif_start marks its stub.
            _ => {
                // Known instructions in the rest of the table cannot invoke
                // code. Discard values when their writes are not modeled here.
                file.budget.spend(registers.0.len()).ok_or(SPENT)?;
                escape(&mut site, registers.0.values().copied(), &terms)?;
                let written = instruction.args.iter();
                let written = written.chain(instruction.extra.iter().flatten());
                let written = written.filter(|arg| arg.tag == 8);
                escape(&mut site, written.map(|&arg| value(arg)), &terms)?;
                registers.clear();
            }
        }
    }
}

#[derive(Default)]
struct Registers<'a>(BTreeMap<(u8, usize), Value<'a>>);

impl<'a> Registers<'a> {
    fn get(&self, arg: Arg, module: &'a Module<'_>, literals: &[Value<'a>]) -> Value<'a> {
        match arg.tag {
            0 | 1 => Value::Integer(arg.value),
            2 if arg.value == 0 => Value::Nil,
            2 => module.atom(arg.value).map_or(Value::Unknown, Value::Atom),
            3 | 4 => self
                .0
                .get(&(arg.tag, arg.value))
                .copied()
                .unwrap_or_default(),
            8 => literals[arg.value],
            _ => Value::Unknown,
        }
    }

    fn x(&self, index: usize) -> Value<'a> {
        self.0.get(&(3, index)).copied().unwrap_or_default()
    }

    fn arguments(&self, arity: usize, file: &File<'_>) -> Result<Vec<Value<'a>>, &'static str> {
        file.budget.spend(arity).ok_or(SPENT)?;
        Ok((0..arity).map(|index| self.x(index)).collect())
    }

    fn set(&mut self, destination: Arg, value: Value<'a>) -> Result<(), &'static str> {
        let key = destination.register().ok_or(OPERAND)?;
        if matches!(value, Value::Unknown) {
            self.0.remove(&key);
        } else {
            self.0.insert(key, value);
        }
        Ok(())
    }

    fn set_x(&mut self, index: usize, value: Value<'a>) {
        if !matches!(value, Value::Unknown) {
            self.0.insert((3, index), value);
        }
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    fn only_bank(&mut self, bank: u8, file: &File<'_>) -> Result<(), &'static str> {
        file.budget.spend(self.0.len()).ok_or(SPENT)?;
        self.0.retain(|&(tag, _), _| tag == bank);
        Ok(())
    }

    fn after_call(&mut self, tail: bool, file: &File<'_>) -> Result<(), &'static str> {
        if tail {
            self.clear();
            Ok(())
        } else {
            self.only_bank(4, file)
        }
    }

    fn live_x(&mut self, live: usize, file: &File<'_>) -> Result<(), &'static str> {
        file.budget.spend(self.0.len()).ok_or(SPENT)?;
        self.0.retain(|&(tag, index), _| tag != 3 || index < live);
        Ok(())
    }
}

fn arity(arg: Arg) -> Result<usize, &'static str> {
    arg.as_unsigned().filter(|&arity| arity <= 255).ok_or(CALL)
}

fn escape<'a>(
    site: &mut Site<'_, '_, '_>,
    values: impl IntoIterator<Item = Value<'a>>,
    terms: &Terms<'a>,
) -> Result<(), &'static str> {
    for value in values {
        if let Value::Remote(target) = value {
            if dispatch(target).is_some() || calls::relevant(target) && !site.capture(target)? {
                site.missed(ESCAPED);
            }
        } else if terms.external(value) {
            site.missed(ESCAPED);
        }
    }
    Ok(())
}

fn invoke<'a>(
    site: &mut Site<'_, '_, '_>,
    target: Target<'a>,
    args: &[Value<'a>],
    terms: &Terms<'a>,
    depth: usize,
) -> Result<Value<'a>, &'static str> {
    let get = |index| args.get(index).copied().unwrap_or_default();
    if depth == 8 {
        site.missed(DYNAMIC);
        return Ok(Value::Unknown);
    }
    match dispatch(target) {
        Some(Dispatch::MakeFun) => {
            if let (Some(module), Some(function), Some(arity)) = (
                get(0).atom(),
                get(1).atom(),
                get(2).integer().filter(|&arity| arity <= 255),
            ) {
                let target = Target {
                    module,
                    function,
                    arity,
                };
                site.capture(target)?;
                return Ok(Value::Remote(target));
            }
            site.missed(DYNAMIC);
        }
        Some(Dispatch::Apply) => {
            let Some(values) = terms.list(get(target.arity - 1), 255, site.file.budget) else {
                site.missed(DYNAMIC);
                return Ok(Value::Unknown);
            };
            return if target.arity == 3 {
                invoke_mfa(site, get(0), get(1), &values, terms, depth + 1)
            } else {
                let fun = get(0);
                if !callable(fun, values.len()) {
                    site.missed(DYNAMIC);
                }
                invoke_fun(site, fun, &values, terms, depth + 1)
            };
        }
        Some(Dispatch::Spawn(offset, mfa)) => {
            if mfa {
                if let Some(values) = terms.list(get(offset + 2), 255, site.file.budget) {
                    invoke_mfa(
                        site,
                        get(offset),
                        get(offset + 1),
                        &values,
                        terms,
                        depth + 1,
                    )?;
                } else {
                    site.missed(DYNAMIC);
                }
            } else {
                let fun = get(offset);
                if !callable(fun, 0) {
                    site.missed(DYNAMIC);
                }
                invoke_fun(site, fun, &[], terms, depth + 1)?;
            }
        }
        None => {
            let skipped = if calls::unary_list_callback(target) {
                invoke_fun(site, get(0), &[Value::Unknown], terms, depth + 1)?;
                1
            } else {
                0
            };
            escape(site, args.iter().copied().skip(skipped), terms)?;
            if named(args, terms, site.file) {
                site.missed(ESCAPED);
            }
            site.call(target, get, terms)?;
        }
    }
    Ok(Value::Unknown)
}

fn invoke_mfa<'a>(
    site: &mut Site<'_, '_, '_>,
    module: Value<'a>,
    function: Value<'a>,
    args: &[Value<'a>],
    terms: &Terms<'a>,
    depth: usize,
) -> Result<Value<'a>, &'static str> {
    match (module.atom(), function.atom()) {
        (Some(module), Some(function)) => invoke(
            site,
            Target {
                module,
                function,
                arity: args.len(),
            },
            args,
            terms,
            depth,
        ),
        (None, Some(function)) => {
            site.file.budget.spend(32).ok_or(SPENT)?;
            if calls::possible(function, args.len()) {
                site.missed(DYNAMIC);
            }
            escape(site, args.iter().copied(), terms)?;
            Ok(Value::Unknown)
        }
        _ => {
            site.missed(DYNAMIC);
            Ok(Value::Unknown)
        }
    }
}

/// Whether a call is handed the module, the function and the arguments of another
/// one that it makes, as those of `timer`, `rpc` and `proc_lib` are.
fn named(args: &[Value<'_>], terms: &Terms<'_>, file: &File<'_>) -> bool {
    args.windows(3).any(|args| {
        let Some(module) = args[0].atom() else {
            return false;
        };
        let Some(function) = args[1].atom() else {
            // Others, such as `ssl`, are handed on to say how to connect.
            let is_list = !matches!(args[2], Value::Integer(_) | Value::Atom(_));
            return matches!(args[1], Value::Unknown) && is_list && calls::only_makes(module);
        };
        let arities = match args[2] {
            Value::Integer(_) => return false,
            list => match terms.list(list, 255, file.budget) {
                Some(values) => values.len()..=values.len(),
                None => 0..=7,
            },
        };
        arities.into_iter().any(|arity| {
            calls::makes(Target {
                module,
                function,
                arity,
            })
        })
    })
}

/// A fun that is handed in is told where it is made, so not knowing which one it is
/// leaves no gap. One that doesn't take this many arguments isn't understood.
fn callable(fun: Value<'_>, arity: usize) -> bool {
    !matches!(fun, Value::Remote(target) if target.arity != arity)
}

fn invoke_fun<'a>(
    site: &mut Site<'_, '_, '_>,
    fun: Value<'a>,
    args: &[Value<'a>],
    terms: &Terms<'a>,
    depth: usize,
) -> Result<Value<'a>, &'static str> {
    match fun {
        Value::Remote(target) if target.arity == args.len() => {
            invoke(site, target, args, terms, depth)
        }
        _ => {
            escape(site, args.iter().copied(), terms)?;
            Ok(Value::Unknown)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::algorithms, Budget};

    fn scan(action: impl FnOnce(&mut Site<'_, '_, '_>)) -> Cryptography {
        let mut into = Cryptography::default();
        let budget = Budget::of(1 << 20);
        let file = File {
            path: "calls.beam",
            bytes: &[],
            budget: &budget,
        };
        action(&mut Site {
            source: false,
            into: &mut into,
            file: &file,
            caller: "test:call/1",
            line: Line::default(),
        });
        into
    }

    #[test]
    fn only_relevant_dynamic_module_calls_leave_a_gap() {
        let terms = Terms::default();
        let input = [Value::Atom("sha"), Value::Unknown];
        for (function, args, incomplete) in [
            (Value::Atom("hash"), input.as_slice(), true),
            (Value::Atom("hash"), &input[..1], false),
            (Value::Atom("handle_call"), &input[..1], false),
            (Value::Unknown, &input[..1], true),
        ] {
            let into = scan(|site| {
                invoke_mfa(site, Value::Unknown, function, args, &terms, 0).unwrap();
                invoke_fun(site, Value::Unknown, args, &terms, 0).unwrap();
            });
            assert_eq!(into.unread.has(DYNAMIC), incomplete);
            assert!(into.findings.is_empty());
        }
        let into = scan(|site| {
            invoke_mfa(
                site,
                Value::Atom("crypto"),
                Value::Atom("hash"),
                &input,
                &terms,
                0,
            )
            .unwrap();
            invoke(
                site,
                Target {
                    module: "erlang",
                    function: "apply",
                    arity: 3,
                },
                &[Value::Unknown, Value::Unknown, Value::Nil],
                &terms,
                0,
            )
            .unwrap();
        });
        assert!(into.unread.has(DYNAMIC));
        assert!(into
            .findings
            .contains_key(&algorithms::named("SHA-1").unwrap()));
    }

    #[test]
    fn httpc_request_and_ssl_socket_calls_keep_tls_options() {
        let mut terms = Terms::default();
        let verify = terms.tuple(Box::new([
            Value::Atom("verify"),
            Value::Atom("verify_none"),
        ]));
        let options = terms.cons(verify, Value::Nil);
        let ssl = terms.tuple(Box::new([Value::Atom("ssl"), options]));
        let http_options = terms.cons(ssl, Value::Nil);
        let request = terms.tuple(Box::new([
            Value::String(b"https://example.org"),
            Value::Nil,
        ]));
        let into = scan(|site| {
            invoke(
                site,
                Target {
                    module: "httpc",
                    function: "request",
                    arity: 4,
                },
                &[Value::Atom("get"), request, http_options, Value::Nil],
                &terms,
                0,
            )
            .unwrap();
            for function in ["listen", "handshake"] {
                invoke(
                    site,
                    Target {
                        module: "ssl",
                        function,
                        arity: 2,
                    },
                    &[Value::Unknown, options],
                    &terms,
                    0,
                )
                .unwrap();
            }
        });
        assert!(into.unread.is_empty());
        let tls = &into.findings[&algorithms::tls()];
        assert_eq!(tls.places.all.len(), 3);
        assert!(tls
            .places
            .all
            .values()
            .all(|facts| facts.checks.word() == Some("off")));
    }

    #[test]
    fn unknown_crypto_and_jose_exports_are_reported() {
        let terms = Terms::default();
        let into = scan(|site| {
            for module in ["crypto", "jose_jws", "Elixir.JOSE.JWK"] {
                let target = Target {
                    module,
                    function: "unknown_export",
                    arity: 1,
                };
                invoke(site, target, &[Value::Unknown], &terms, 0).unwrap();
            }
        });
        assert_eq!(into.unread.entries.len(), 3);
        assert!(into.findings.is_empty());
    }
}
