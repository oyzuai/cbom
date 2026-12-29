//! The parts of a class file that are needed here (JVM specification, chapter 4).

use crate::Budget;

/// The Java machine takes no more code in one method.
const MAX_CODE: usize = 65_535;

#[derive(Clone, Copy)]
pub(super) enum Constant<'a> {
    Text(&'a [u8]),
    Int(i32),
    Long(i64),
    /// The text's index, for a class or a string.
    Class(u16),
    String(u16),
    /// The class's index and the name and type's.
    Member(u16, u16),
    NameAndType(u16, u16),
    /// A method or field that is passed on as a value, by its member's index.
    Handle(u8, u16),
    /// What binds a call when it runs, and the name and type's index.
    Dynamic(u16, u16),
    Other,
}

/// Reads big-endian values; `None` once the bytes run out.
pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    pub at: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub(super) fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let taken = self.bytes.get(self.at..self.at.checked_add(count)?)?;
        self.at += count;
        Some(taken)
    }

    pub(super) fn u1(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub(super) fn u2(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    pub(super) fn u4(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
}

fn natural(reader: &mut Reader) -> Option<usize> {
    let mut value = 0_u32;
    for _ in 0..5 {
        let byte = reader.u1()?;
        value = value.checked_mul(128)?.checked_add(u32::from(byte & 127))?;
        if byte >= 128 {
            return usize::try_from(value).ok();
        }
    }
    None
}

pub(super) fn tasty_names(bytes: &[u8], budget: &Budget) -> Option<bool> {
    let mut reader = Reader::new(bytes.get(4..)?);
    for _ in 0..3 {
        natural(&mut reader)?;
    }
    let version = natural(&mut reader)?;
    reader.take(version)?;
    reader.take(16)?;
    let length = natural(&mut reader)?;
    let mut names = Reader::new(reader.take(length)?);
    let (mut java, mut security) = (false, false);
    let (mut library, mut selector, mut algorithm) = (false, false, false);
    while names.at < length {
        let tag = names.u1()?;
        let size = natural(&mut names)?;
        budget.spend(1 + size)?;
        let word = names.take(size)?;
        if tag != 1 {
            continue;
        }
        match word {
            b"java" | b"javax" => java = true,
            b"crypto" | b"security" | b"ssl" => security = true,
            b"Cipher" | b"MessageDigest" | b"KeyFactory" | b"SSLContext" | b"KeyGenerator" => {
                return Some(true);
            }
            _ => {
                let Ok(word) = std::str::from_utf8(word) else {
                    continue;
                };
                if word.len() < 256
                    && word.contains(['.', '/'])
                    && super::cryptographic_class(&word.replace('.', "/"))
                {
                    return Some(true);
                }
                library |= super::libraries::has_simple_class(word);
                selector |= super::dispatch::intrinsic(word);
                algorithm |= super::is_name(word);
            }
        }
    }
    Some((java && security) || (selector && (library || algorithm)))
}

pub(super) struct Class<'a> {
    pub budget: &'a Budget,
    pub constants: Vec<Constant<'a>>,
    pub name: &'a str,
    /// The class it extends, and the interfaces it has.
    pub above: Vec<&'a str>,
    pub fields: Vec<Member<'a>>,
    pub methods: Vec<Member<'a>>,
    /// What each way to bind a call is given, by the indexes of constants.
    bindings: Vec<Binding>,
    pub named: Named<'a>,
}

struct Binding {
    handle: u16,
    arguments: Vec<u16>,
}

/// What a class names. A class file has it among its constants, and an Android
/// file, which has one list for all of its classes, in the code of each.
#[derive(Default)]
pub(super) struct Named<'a> {
    pub texts: Vec<&'a str>,
    pub classes: Vec<&'a str>,
    /// Fields of other classes that name something, by class and name.
    pub constants: Vec<(&'a str, &'a str)>,
    /// Methods that are passed on as a value, by class, name and type.
    pub handles: Vec<(&'a str, &'a str, &'a str)>,
    /// The file of the source, where the class is one of many in its file.
    pub source: Option<String>,
}

/// A field or method of the class itself.
pub(super) struct Member<'a> {
    pub flags: u16,
    pub name: &'a str,
    pub kind: &'a str,
    pub code: Option<Code<'a>>,
}

impl Member<'_> {
    pub(super) fn is_static(&self) -> bool {
        self.flags & 0x8 != 0
    }

    /// Whether a class below can have its own in place of this one.
    pub(super) fn is_open(&self) -> bool {
        // Private and static ones, and what makes an object, are never replaced.
        self.flags & 0xa == 0 && !self.name.starts_with('<')
    }
}

pub(super) struct Code<'a> {
    pub bytes: &'a [u8],
    pub locals: usize,
    pub handlers: Vec<Handler>,
    /// Where each line of the source starts in the code, in this order.
    pub lines: Vec<(u32, u32)>,
}

/// Where code goes when something fails between two places.
pub(super) struct Handler {
    pub start: usize,
    pub end: usize,
    pub target: usize,
}

impl<'a> Class<'a> {
    pub(super) fn read(bytes: &'a [u8], budget: &'a Budget) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        reader.take(8)?;
        let mut class = Self {
            budget,
            constants: constants(&mut reader)?,
            name: "",
            above: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            bindings: Vec::new(),
            named: Named::default(),
        };
        reader.take(2)?;
        class.name = class.class(reader.u2()?)?;
        // Only the class of all objects has none above it.
        let above = reader.u2()?;
        if above != 0 {
            class.above.push(class.class(above)?);
        }
        for _ in 0..reader.u2()? {
            class.above.push(class.class(reader.u2()?)?);
        }
        class.fields = class.members(&mut reader)?;
        class.methods = class.members(&mut reader)?;
        class.named.source = class.source_name(Reader::new(&bytes[reader.at..]));
        class.bindings = class.bindings(&mut reader).unwrap_or_default();
        Some(class)
    }

    // JVMS 21 §4.7.10. Groovy can compile get.groovy to G.class.
    // Only an unambiguous basename may contribute to a source join.
    fn source_name(&self, mut attributes: Reader<'a>) -> Option<String> {
        let mut source = None;
        for _ in 0..attributes.u2()? {
            self.budget.spend(16)?;
            let attribute = self.text(attributes.u2()?);
            let length = attributes.u4()? as usize;
            let mut content = Reader::new(attributes.take(length)?);
            if attribute != Some("SourceFile") {
                continue;
            }
            if length != 2 || source.is_some() {
                return None;
            }
            let file = self.text(content.u2()?)?;
            if file.len() > 200
                || !(super::groovy::matches(file)
                    || super::scala::matches(file)
                    || file.ends_with(".clj")
                    || file.ends_with(".cljc"))
                || file.starts_with('.')
                || !file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return None;
            }
            source = Some(file.to_owned());
        }
        source
    }

    fn bindings(&self, reader: &mut Reader<'a>) -> Option<Vec<Binding>> {
        for _ in 0..reader.u2()? {
            self.budget.spend(1)?;
            let name = self.text(reader.u2()?);
            let length = reader.u4()? as usize;
            let mut content = Reader::new(reader.take(length)?);
            if name != Some("BootstrapMethods") {
                continue;
            }
            let mut all = Vec::new();
            for _ in 0..content.u2()? {
                let handle = content.u2()?;
                let count = content.u2()?;
                self.budget.spend(1 + usize::from(count))?;
                let mut arguments = Vec::new();
                for _ in 0..count {
                    let argument = content.u2()?;
                    if argument == 0 || usize::from(argument) >= self.constants.len() {
                        return None;
                    }
                    arguments.push(argument);
                }
                all.push(Binding { handle, arguments });
            }
            return (content.at == length).then_some(all);
        }
        None
    }

    /// What a call that is only bound when it runs is given for that.
    pub(super) fn binding(&self, index: u16) -> Option<&[u16]> {
        Some(&self.bootstrap_entry(index)?.arguments)
    }

    pub(super) fn bootstrap(&self, index: u16) -> Option<(&'a str, &'a str, &'a str)> {
        let Constant::Handle(6, member) = self.get(self.bootstrap_entry(index)?.handle) else {
            return None;
        };
        self.member(member)
    }

    pub(super) fn bindings_valid(&self) -> Option<bool> {
        self.budget.spend(self.constants.len())?;
        for (index, constant) in self.constants.iter().enumerate() {
            let Constant::Dynamic(binding, _) = constant else {
                continue;
            };
            let Some(binding) = self.bindings.get(usize::from(*binding)) else {
                return Some(false);
            };
            let Constant::Handle(6 | 8, member) = self.get(binding.handle) else {
                return Some(false);
            };
            if !self
                .member(member)
                .is_some_and(|(_, _, kind)| kind.starts_with('('))
                || self.dynamic(index as u16).is_none()
            {
                return Some(false);
            }
        }
        Some(true)
    }

    fn bootstrap_entry(&self, index: u16) -> Option<&Binding> {
        let Constant::Dynamic(binding, _) = self.get(index) else {
            return None;
        };
        self.bindings.get(usize::from(binding))
    }

    /// No class, for what isn't in any.
    pub(super) fn outside(budget: &'a Budget) -> Self {
        Self {
            budget,
            constants: Vec::new(),
            name: "",
            above: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            bindings: Vec::new(),
            named: Named::default(),
        }
    }

    fn members(&self, reader: &mut Reader<'a>) -> Option<Vec<Member<'a>>> {
        let mut members = Vec::new();
        for _ in 0..reader.u2()? {
            let flags = reader.u2()?;
            let (name, kind) = (self.text(reader.u2()?)?, self.text(reader.u2()?)?);
            let mut code = None;
            for _ in 0..reader.u2()? {
                let name = self.text(reader.u2()?);
                let length = reader.u4()? as usize;
                let content = reader.take(length)?;
                if name == Some("Code") {
                    code = Some(self.code(content)?);
                }
            }
            members.push(Member {
                flags,
                name,
                kind,
                code,
            });
        }
        Some(members)
    }

    fn code(&self, content: &'a [u8]) -> Option<Code<'a>> {
        let mut reader = Reader::new(content);
        reader.take(2)?;
        let locals = reader.u2()?.into();
        let length = reader.u4()? as usize;
        if length > MAX_CODE {
            return None;
        }
        let bytes = reader.take(length)?;
        let mut handlers = Vec::new();
        for _ in 0..reader.u2()? {
            handlers.push(Handler {
                start: reader.u2()?.into(),
                end: reader.u2()?.into(),
                target: reader.u2()?.into(),
            });
            reader.take(2)?;
        }
        let mut lines = Vec::new();
        for _ in 0..reader.u2()? {
            let name = self.text(reader.u2()?);
            let length = reader.u4()? as usize;
            let mut about = Reader::new(reader.take(length)?);
            if name == Some("LineNumberTable") {
                for _ in 0..about.u2()? {
                    lines.push((about.u2()?.into(), about.u2()?.into()));
                }
            }
        }
        // By where they start, and the last one stays the last.
        lines.sort_by_key(|(start, _)| *start);
        Some(Code {
            bytes,
            locals,
            handlers,
            lines,
        })
    }

    /// All texts that its code has.
    pub(super) fn texts(&self) -> impl Iterator<Item = &'a str> + '_ {
        let constants = self.constants.iter();
        let own = constants.filter_map(|constant| match constant {
            Constant::String(text) => self.text(*text),
            _ => None,
        });
        own.chain(self.named.texts.iter().copied())
    }

    /// All classes that it names.
    pub(super) fn classes(&self) -> impl Iterator<Item = &'a str> + '_ {
        let constants = self.constants.iter();
        let own = constants.filter_map(|constant| match constant {
            Constant::Class(name) => self.text(*name),
            _ => None,
        });
        own.chain(self.named.classes.iter().copied())
    }

    /// The class and name of each field that it uses.
    pub(super) fn constants_used(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        let constants = self.constants.iter();
        let own = constants.filter_map(|constant| match constant {
            Constant::Member(owner, member) => {
                let (name, kind) = self.name_and_type(*member)?;
                let owner = self.class(*owner)?;
                (!kind.starts_with('(')).then_some((owner, name))
            }
            _ => None,
        });
        own.chain(self.named.constants.iter().copied())
    }

    /// The class and name of each method that a class file calls.
    pub(super) fn called(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        let constants = self.constants.iter();
        constants.filter_map(|constant| match constant {
            Constant::Member(owner, member) => {
                let (name, kind) = self.name_and_type(*member)?;
                let owner = self.class(*owner)?;
                kind.starts_with('(').then_some((owner, name))
            }
            _ => None,
        })
    }

    /// All methods that it passes on as a value.
    pub(super) fn handles(&self) -> impl Iterator<Item = (&'a str, &'a str, &'a str)> + '_ {
        let constants = self.constants.iter();
        let own = constants.filter_map(|constant| match constant {
            Constant::Handle(_, member) => self.member(*member),
            _ => None,
        });
        own.chain(self.named.handles.iter().copied())
    }

    pub(super) fn get(&self, index: u16) -> Constant<'a> {
        let constant = self.constants.get(usize::from(index));
        constant.copied().unwrap_or(Constant::Other)
    }

    /// Any number of things can have the same long text, so each time it is
    /// asked for counts as work.
    pub(super) fn text(&self, index: u16) -> Option<&'a str> {
        match self.get(index) {
            Constant::Text(text) => {
                self.budget.spend(1 + text.len() / 4)?;
                std::str::from_utf8(text).ok()
            }
            _ => None,
        }
    }

    pub(super) fn class(&self, index: u16) -> Option<&'a str> {
        match self.get(index) {
            Constant::Class(name) => self.text(name),
            _ => None,
        }
    }

    /// The class, name and descriptor of a method or field.
    pub(super) fn member(&self, index: u16) -> Option<(&'a str, &'a str, &'a str)> {
        let Constant::Member(class, member) = self.get(index) else {
            return None;
        };
        let (name, kind) = self.name_and_type(member)?;
        Some((self.class(class)?, name, kind))
    }

    /// The name and descriptor of a call that is only bound when it runs.
    pub(super) fn dynamic(&self, index: u16) -> Option<(&'a str, &'a str)> {
        match self.get(index) {
            Constant::Dynamic(_, member) => self.name_and_type(member),
            _ => None,
        }
    }

    fn name_and_type(&self, index: u16) -> Option<(&'a str, &'a str)> {
        match self.get(index) {
            Constant::NameAndType(name, kind) => Some((self.text(name)?, self.text(kind)?)),
            _ => None,
        }
    }
}

fn constants<'a>(reader: &mut Reader<'a>) -> Option<Vec<Constant<'a>>> {
    let count = usize::from(reader.u2()?);
    let mut constants = vec![Constant::Other];
    while constants.len() < count {
        let tag = reader.u1()?;
        let constant = match tag {
            1 => {
                let length = usize::from(reader.u2()?);
                Constant::Text(reader.take(length)?)
            }
            3 => Constant::Int(reader.u4()? as i32),
            5 | 6 => {
                let bytes = reader.take(8)?;
                // These two take up two places, and the first is asked for.
                constants.push(match tag {
                    5 => Constant::Long(i64::from_be_bytes(bytes.try_into().ok()?)),
                    _ => Constant::Other,
                });
                Constant::Other
            }
            7 => Constant::Class(reader.u2()?),
            8 => Constant::String(reader.u2()?),
            9..=11 => Constant::Member(reader.u2()?, reader.u2()?),
            12 => Constant::NameAndType(reader.u2()?, reader.u2()?),
            4 => {
                reader.take(4)?;
                Constant::Other
            }
            15 => Constant::Handle(reader.u1()?, reader.u2()?),
            17 | 18 => Constant::Dynamic(reader.u2()?, reader.u2()?),
            16 | 19 | 20 => {
                reader.take(2)?;
                Constant::Other
            }
            _ => return None,
        };
        constants.push(constant);
    }
    Some(constants)
}
