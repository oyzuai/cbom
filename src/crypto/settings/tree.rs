//! Settings in settings, which is what YAML, JSON and Terraform's language all
//! come down to. Each reader fills one of these, and what the settings mean is
//! told in one place.

mod ansible;
mod azure;
mod cloudformation;
mod inventory;
pub(super) mod pulumi;

pub(super) use cloudformation::function;

use super::{
    meaning::{self, low, names_any, Reader, Setting, BESIDE, KEYED, OPEN, OPEN_NAMED, UNKNOWN},
    names, word, Format,
};
use crate::shortened;
use std::{borrow::Cow, collections::HashMap, ops::Range, rc::Rc};

/// More than any file has that people write.
const MAX_SETTINGS: usize = 1 << 20;
/// Settings in settings.
const MAX_DEEP: u16 = 200;
/// How many of the names that a setting is in are shown with it.
const SHOWN: usize = 3;
/// No name is longer. Each setting in a group or thing uses the group's again.
/// In Kubernetes they have at most 253 letters.
const MAX_NAME: usize = 1 << 8;

pub(super) fn cut(name: &str) -> Cow<'_, str> {
    shortened(name, MAX_NAME)
}

const LABELS: &[&str] = &[
    "default_tags",
    "labels",
    "matchLabels",
    "nodeSelector",
    "required_providers",
    "selector",
    "tags",
    "tags_all",
];

struct Level {
    up: usize,
    deep: u16,
    name: Rc<str>,
    is_item: bool,
    /// A document's own mapping with a single scalar `suite`.
    direct_suite: bool,
    tls: bool,
    named: bool,
    signature_excluded: bool,
    /// What is in it only says what something is called.
    is_label: bool,
    group_inventory: bool,
    /// What belongs together: a resource, or a document.
    thing: usize,
    /// It is in a list of tasks, as Ansible has them.
    is_task: bool,
    /// How many settings were before it.
    start: usize,
}

struct Leaf {
    level: usize,
    name: Rc<str>,
    value: String,
    line: u32,
    /// Its line ends are written as `\n`.
    flat: bool,
    /// The one before it is in the same list.
    follows: bool,
}

/// A resource of Kubernetes or Terraform.
#[derive(Default)]
pub(super) struct Thing {
    pub kind: String,
    pub name: String,
    pub line: u32,
    /// It sets nothing.
    pub skip: bool,
}

pub(super) struct Tree {
    levels: Vec<Level>,
    leaves: Vec<Leaf>,
    things: Vec<Thing>,
    modules: Vec<ansible::Module>,
}

impl Tree {
    pub(super) fn new() -> Self {
        Self {
            levels: vec![Level {
                up: 0,
                deep: 0,
                name: "".into(),
                is_item: false,
                direct_suite: false,
                tls: false,
                named: false,
                signature_excluded: false,
                is_label: false,
                group_inventory: false,
                thing: 0,
                is_task: false,
                start: 0,
            }],
            leaves: Vec::new(),
            things: vec![Thing::default()],
            modules: Vec::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.leaves.len()
    }

    pub(super) fn list_document(&mut self, level: usize) {
        self.levels[level].is_item = true;
    }

    pub(super) fn skip_level(&mut self, level: usize) {
        self.levels[level].is_label = true;
    }

    pub(super) fn envoy_list(name: Option<&str>) -> bool {
        matches!(
            name,
            Some("ecdh_curves" | "ecdhCurves" | "cipher_suites" | "cipherSuites")
        )
    }

    pub(super) fn envoy_types(&self) -> HashMap<usize, bool> {
        self.leaves
            .iter()
            .filter_map(|leaf| {
                if &*leaf.name != "@type" {
                    return None;
                }
                let name = leaf.value.strip_prefix(
                    "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.",
                )?;
                match name {
                    "TlsParameters" => Some((leaf.level, true)),
                    "CommonTlsContext" | "UpstreamTlsContext" | "DownstreamTlsContext" => {
                        Some((leaf.level, false))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    pub(super) fn envoy_field(
        &self,
        level: usize,
        types: &HashMap<usize, bool>,
        document: Option<usize>,
    ) -> bool {
        let owner = self.levels[level].up;
        let named = |level| document == Some(level);
        if types.get(&owner) == Some(&true) || named(owner) {
            return true;
        }
        let scope = &self.levels[owner];
        if !matches!(&*scope.name, "tls_params" | "tlsParams") {
            return false;
        }
        let parent = &self.levels[scope.up];
        types.get(&scope.up) == Some(&false)
            || named(scope.up)
            || matches!(&*parent.name, "common_tls_context" | "commonTlsContext")
                && (types.get(&parent.up) == Some(&false)
                    || document.is_some_and(|doc| self.levels[doc].thing == parent.thing))
    }

    pub(super) fn keep_envoy_group_inventory(&mut self, level: usize) -> bool {
        let level = &mut self.levels[level];
        let curves = matches!(&*level.name, "ecdh_curves" | "ecdhCurves");
        level.group_inventory = curves;
        curves
    }

    pub(super) fn field_location(&self, level: usize) -> String {
        self.shown_name(level, &self.levels[level].name)
    }

    /// A new group of settings in another. An item of a list has the name of the
    /// list. `None` when there is too much of it.
    pub(super) fn inside(&mut self, up: usize, name: Option<&str>) -> Option<usize> {
        let name = name.map(cut);
        let name = name.as_deref();
        let above = &self.levels[up];
        if above.deep >= MAX_DEEP || self.levels.len() >= MAX_SETTINGS {
            return None;
        }
        self.levels.push(Level {
            up,
            deep: above.deep + 1,
            is_item: name.is_none(),
            direct_suite: false,
            tls: above.tls || name.is_some_and(meaning::is_tls),
            named: above.named || name.is_some_and(|name| word(name.as_bytes()).is_some()),
            signature_excluded: above.signature_excluded
                || name.is_some_and(meaning::signature_group_path),
            is_label: above.is_label || name.is_some_and(|name| LABELS.contains(&name)),
            group_inventory: false,
            name: name.map_or_else(|| above.name.clone(), Into::into),
            thing: above.thing,
            is_task: false,
            start: self.leaves.len(),
        });
        Some(self.levels.len() - 1)
    }

    /// The same for what is a thing of its own.
    pub(super) fn thing(&mut self, up: usize, thing: Thing) -> Option<usize> {
        let thing = thing.cut();
        let level = self.inside(up, Some(""))?;
        self.things.push(thing);
        self.levels[level].thing = self.things.len() - 1;
        Some(level)
    }

    pub(super) fn add(
        &mut self,
        level: usize,
        name: Option<&str>,
        value: String,
        line: u32,
        flat: bool,
    ) -> Option<()> {
        if self.leaves.len() >= MAX_SETTINGS {
            return None;
        }
        let own = name.map_or_else(|| self.levels[level].name.clone(), |name| cut(name).into());
        let before = self.leaves.last();
        let follows = name.is_none() && before.is_some_and(|before| before.level == level);
        self.leaves.push(Leaf {
            level,
            name: own,
            value,
            line,
            flat,
            follows,
        });
        Some(())
    }

    /// Kubernetes says in each document what it is. A document is its level and
    /// where its settings begin.
    pub(super) fn documents(&mut self, documents: &[(usize, usize)]) {
        let ends = documents
            .iter()
            .skip(1)
            .copied()
            .chain([(self.levels.len(), self.leaves.len())]);
        for ((level, start), (next_level, end)) in documents.iter().zip(ends) {
            self.mark_direct_suites(*level..next_level, *start..end);
            let leaves = &self.leaves[*start..end];
            let find = |up: &str, name: &str| {
                leaves.iter().find(|leaf| {
                    let at = &self.levels[leaf.level];
                    *leaf.name == *name
                        && match up {
                            "" => leaf.level == *level,
                            _ => *at.name == *up && at.up == *level,
                        }
                })
            };
            let (Some(kind), Some(_)) = (find("", "kind"), find("", "apiVersion")) else {
                // A schema describes settings, and sets none.
                if find("", "$schema").is_some_and(|leaf| leaf.value.contains("json-schema.org")) {
                    let thing = self.levels[*level].thing;
                    self.things[thing].skip = true;
                } else if find("", "bomFormat").is_some_and(|leaf| leaf.value == "CycloneDX") {
                    self.checksums(*level, *start..end, inventory::Bill::CycloneDx);
                } else if find("", "spdxVersion").is_some_and(|leaf| {
                    matches!(
                        leaf.value.as_str(),
                        "SPDX-2.0" | "SPDX-2.1" | "SPDX-2.2" | "SPDX-2.3"
                    )
                }) {
                    self.checksums(*level, *start..end, inventory::Bill::Spdx);
                }
                continue;
            };
            let made = Thing {
                kind: cut(&kind.value).into_owned(),
                name: find("metadata", "name")
                    .map_or(String::new(), |leaf| cut(&leaf.value).into_owned()),
                line: kind.line,
                skip: kind.value == "CustomResourceDefinition",
            };
            let thing = self.levels[*level].thing;
            self.things[thing] = made;
        }
    }

    /// YAML and JSON retain their document mappings. Other readers may use a
    /// tree level for the arguments to a function such as Terraform's `merge`.
    fn mark_direct_suites(&mut self, levels: Range<usize>, leaves: Range<usize>) {
        let document = levels.start;
        if self.levels[document].is_item {
            return;
        }
        for name in ["crypto", "cryptography", "tls"] {
            let mut groups = levels.clone().skip(1).filter(|&at| {
                let level = &self.levels[at];
                level.up == document && level.name.eq_ignore_ascii_case(name)
            });
            let Some(group) = groups.next() else {
                continue;
            };
            if self.levels[group].is_item || groups.next().is_some() {
                continue;
            }
            let leaves = &self.leaves[leaves.clone()];
            let mut suites = leaves
                .iter()
                .filter(|leaf| leaf.level == group && leaf.name.eq_ignore_ascii_case("suite"));
            if suites.next().is_none() || suites.next().is_some() {
                continue;
            }
            let other_group = leaves
                .iter()
                .any(|leaf| leaf.level == document && leaf.name.eq_ignore_ascii_case(name));
            let other_suite = levels.clone().skip(1).any(|at| {
                let level = &self.levels[at];
                level.up == group && level.name.eq_ignore_ascii_case("suite")
            });
            self.levels[group].direct_suite = !other_group && !other_suite;
        }
    }

    /// A plan of Terraform has each resource with its kind beside its values, and
    /// much of it twice: how it was, how it will be, and how it is written.
    pub(super) fn plan(&mut self) {
        let is_top = |level: &Level| level.deep == 2;
        if !self
            .levels
            .iter()
            .any(|at| is_top(at) && &*at.name == "planned_values")
        {
            return;
        }
        let mut kinds: HashMap<usize, (&str, &str)> = HashMap::new();
        for leaf in &self.leaves {
            match &*leaf.name {
                "type" => kinds.entry(leaf.level).or_default().0 = &leaf.value,
                "name" => kinds.entry(leaf.level).or_default().1 = &leaf.value,
                _ => {}
            }
        }
        let mut made = vec![Thing {
            skip: true,
            ..Thing::default()
        }];
        let skipped = self.things.len();
        // `algorithm: true` in it means that it is only known once it is made.
        made.push(Thing::default());
        let unknown = skipped + 1;
        let mut of: Vec<usize> = self.levels.iter().map(|level| level.thing).collect();
        for (at, level) in self.levels.iter().enumerate().skip(1) {
            if is_top(level) && &*level.name != "planned_values"
                || &*level.name == "sensitive_values"
                || of[level.up] == skipped && &*level.name != "after_unknown"
            {
                of[at] = skipped;
            } else if &*level.name == "after_unknown" {
                of[at] = unknown;
            } else if let Some((kind, name)) =
                kinds.get(&level.up).filter(|_| &*level.name == "values")
            {
                of[at] = skipped + made.len();
                made.push(Thing {
                    kind: cut(kind).into_owned(),
                    name: cut(name).into_owned(),
                    line: 1,
                    skip: false,
                });
            } else {
                of[at] = of[level.up];
            }
        }
        for leaf in &mut self.leaves {
            if of[leaf.level] == unknown {
                let is_choice = leaf.value == "true" && meaning::chooses(&leaf.name);
                leaf.value = if is_choice {
                    OPEN.to_string()
                } else {
                    String::new()
                };
            }
        }
        for (level, thing) in self.levels.iter_mut().zip(of) {
            level.thing = thing;
        }
        self.things.extend(made);
    }

    /// The names that lead to a setting, without the ones furthest out.
    fn shown(&self, leaf: &Leaf) -> String {
        self.shown_name(leaf.level, &leaf.name)
    }

    fn shown_name(&self, mut level: usize, name: &str) -> String {
        let mut names = vec![name];
        while level != 0 && names.len() < SHOWN {
            let name = &*self.levels[level].name;
            if !name.is_empty() && names.last() != Some(&name) {
                names.push(name);
            }
            level = self.levels[level].up;
        }
        names.reverse();
        names.join(".").replace([OPEN, OPEN_NAMED], "?")
    }

    /// Whether each group is in one like `tls: {enabled: false}`, where nothing
    /// that is set counts.
    fn off(&self) -> Vec<bool> {
        let mut off: Vec<_> = self.levels.iter().map(|level| level.is_label).collect();
        for leaf in &self.leaves {
            let is_switch = matches!(&*leaf.name, "enabled" | "enable" | "Enabled");
            if is_switch && meaning::switch(&leaf.value) == Some(false) {
                let name = low(&self.levels[leaf.level].name);
                off[leaf.level] |= matches!(&*name, "ssl" | "tls" | "https");
            }
        }
        for at in 1..off.len() {
            off[at] |= off[self.levels[at].up];
        }
        off
    }

    /// Match only a resource's own EndpointConfiguration.Types list.
    fn gateway_owner(&self, leaf: &Leaf) -> Option<usize> {
        let types = &self.levels[leaf.level];
        let config = &self.levels[types.up];
        let owner = &self.levels[config.up];
        let kind = self.things[owner.thing].kind.as_str();
        match (kind, &*owner.name, &*config.name, &*types.name, &*leaf.name) {
            (
                "AWS::ApiGateway::DomainName"
                | "AWS::ApiGateway::RestApi"
                | "AWS::ApiGateway::DomainNameV2",
                "Properties",
                "EndpointConfiguration",
                "Types",
                "Types",
            )
            | (
                "aws_api_gateway_domain_name" | "aws_api_gateway_rest_api",
                "",
                "endpoint_configuration",
                "types",
                "types",
            ) => Some(config.up),
            _ => None,
        }
    }

    /// Tells what all the settings mean.
    pub(super) fn tell(&self, reader: &mut Reader) {
        let outer = reader.caller.clone();
        // Only what can say more about a setting beside it.
        let mut endpoints = HashMap::new();
        let mut beside: HashMap<(usize, String), Cow<str>> = HashMap::new();
        let mut previous = None;
        for leaf in &self.leaves {
            if matches!(&*leaf.name, "Types" | "types") {
                if let Some(owner) = self.gateway_owner(leaf) {
                    // Multiple declarations or list items leave the choice unknown.
                    endpoints
                        .entry(owner)
                        .and_modify(|e| *e = "")
                        .or_insert(leaf.value.as_str());
                }
            }
            // Only the first value is kept for a neighboring setting. Endpoint
            // lists above still need to see every entry, including duplicates.
            let key = (leaf.level, &*leaf.name);
            if previous == Some(key) {
                continue;
            }
            previous = Some(key);
            let low = low(&leaf.name);
            if BESIDE.iter().any(|names| names.contains(&&*low))
                || FILES.contains(&&*low)
                || RUNS_IN.contains(&&*low)
            {
                beside
                    .entry((leaf.level, low))
                    .or_insert_with(|| cut(&leaf.value));
            }
        }
        // `defaults: {run: {shell: pwsh}}` counts for what `defaults` is in.
        for (at, level) in self.levels.iter().enumerate() {
            let up = &self.levels[level.up];
            if &*level.name == "run" && &*up.name == "defaults" {
                if let Some(shell) = beside.get(&(at, "shell".to_owned())).cloned() {
                    beside.insert((up.up, DEFAULT.to_owned()), shell);
                }
            }
        }
        let off = self.off();
        let mut said = vec![false; self.things.len()];
        // A list can repeat one long field name for every item. Keep only
        // its spelling and display path, never its value or source location.
        let mut previous = None;
        let mut field = String::new();
        let mut display = String::new();
        let mut at = 0;
        while let Some(leaf) = self.leaves.get(at) {
            let more = &self.leaves[at + 1..];
            let count = 1 + more.iter().take_while(|leaf| leaf.follows).count();
            let list = &self.leaves[at..at + count];
            at += count;
            let level = &self.levels[leaf.level];
            let thing = &self.things[level.thing];
            // `kubernetes.io/tls` says what else is in it.
            let is_type = &*leaf.name == "type";
            let is_type = is_type && (thing.kind == "Secret" || thing.kind == leaf.value);
            if thing.skip || level.is_label || is_type || off[leaf.level] {
                continue;
            }
            let before = reader.said;
            reader.caller = thing.caller().or_else(|| outer.clone());
            let is_words = list.len() > 1 || !level.is_task;
            // Commands of cloud-init can be written as lists of words.
            let is_list = matches!(&*leaf.name, "bootcmd" | "runcmd")
                && self.levels[level.up].name == level.name;
            if is_list
                || &*leaf.name == "argv" && level.is_task
                || matches!(&*leaf.name, "command" | "args" | "entrypoint") && is_words
            {
                let words = list.iter().map(|leaf| leaf.value.clone()).collect();
                super::shell::command(reader, words, leaf.line);
            } else if thing.kind == "Secret" && matches!(&*level.name, "data" | "stringData") {
                // Certificates in it are found, and nothing else is looked at.
                if &*level.name == "data" {
                    super::hidden(reader, &leaf.value, leaf.line);
                }
            } else {
                for leaf in list {
                    let find = |names: &[&str]| {
                        let find = |name: &&str| beside.get(&(leaf.level, (*name).to_owned()));
                        names.iter().find_map(find).map(|value| &**value)
                    };
                    let own = |names: &[&str]| find(names).map(str::to_owned);
                    if self.task(reader, leaf, &own) {
                        continue;
                    }
                    // `- name: TLS_MIN_VERSION` with its `value` beside it.
                    let pair = (&*leaf.name == "value")
                        .then(|| find(&["name", "key"]))
                        .flatten();
                    let key = (leaf.level, &*leaf.name);
                    if previous != Some(key) {
                        field = low(&leaf.name);
                        display = self.shown(leaf);
                        previous = Some(key);
                    }
                    let named = pair.map(|name| (low(name), name.replace([OPEN, OPEN_NAMED], "?")));
                    let (normalized, shown) = named
                        .as_ref()
                        .map_or((&field, &display), |(key, path)| (key, path));
                    let mut setting = Setting {
                        name: pair.unwrap_or(&leaf.name),
                        shown,
                        value: &leaf.value,
                        line: leaf.line,
                        tls: level.tls,
                        named: level.named,
                        kind: &thing.kind,
                        beside: &find,
                    };
                    let within = |level, name: &str| {
                        let value = beside.get(&(level, name.to_owned()));
                        value.map(|value| &**value)
                    };
                    if matches!(&*leaf.name, "SecurityPolicy" | "security_policy")
                        && endpoints
                            .get(&leaf.level)
                            .is_some_and(|e| super::cloud::gateway(reader, &setting, e))
                    {
                        continue;
                    }
                    let script = self.script(leaf, &field, &within);
                    if super::tls_groups::selector(normalized, level.tls) && script.is_none() {
                        let values = (count > 1).then(|| {
                            list.iter()
                                .map(|leaf| leaf.value.as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                        });
                        if let Some(values) = &values {
                            setting.value = values;
                        }
                        reader.at_setting(format!("setting {}", at - count + 1), |reader| {
                            if level.group_inventory {
                                super::tls_groups::group_inventory(
                                    reader,
                                    setting.value,
                                    setting.shown,
                                    setting.line,
                                );
                            } else {
                                self.one(reader, &setting, leaf, script, normalized);
                            }
                        });
                        break;
                    } else {
                        self.one(reader, &setting, leaf, script, normalized);
                    }
                }
            }
            said[level.thing] |= reader.said != before;
        }
        // Some kinds do cryptography by being there.
        for (thing, _) in self.things.iter().zip(&said).filter(|(_, said)| !**said) {
            if !thing.skip {
                reader.caller = thing.caller();
                thing.by_itself(reader);
            }
        }
        reader.caller = outer;
        for module in &self.modules {
            module.tell(reader);
        }
    }

    /// The language of a step in a pipeline, if that is what a setting is.
    fn script<'a>(
        &self,
        leaf: &Leaf,
        field: &str,
        beside: &dyn Fn(usize, &str) -> Option<&'a str>,
    ) -> Option<Format> {
        let of = |shell: &str| {
            let shell = shell.to_ascii_lowercase();
            let program = shell.split_whitespace().next().unwrap_or_default();
            match program {
                "pwsh" | "powershell" => Format::Powershell,
                "cmd" => Format::Batch,
                _ => Format::Shell,
            }
        };
        let level = &self.levels[leaf.level];
        match field {
            "pwsh" | "powershell" => Some(Format::Powershell),
            // `task: PowerShell@2`, with its script in `inputs`.
            "script" | "inline" if &*level.name == "inputs" => {
                let task = beside(level.up, "task")?.to_ascii_lowercase();
                match task.split('@').next().unwrap_or_default() {
                    "powershell" | "azurepowershell" => Some(Format::Powershell),
                    "azurecli" => match beside(leaf.level, "scripttype") {
                        Some("ps" | "pscore") => Some(Format::Powershell),
                        Some("batch") => Some(Format::Batch),
                        _ => Some(Format::Shell),
                    },
                    _ => Some(Format::Shell),
                }
            }
            "run" => {
                if let Some(shell) = beside(leaf.level, "shell") {
                    return Some(of(shell));
                }
                // The job or the whole workflow says it for all steps.
                let mut at = leaf.level;
                while at != 0 {
                    at = self.levels[at].up;
                    if let Some(shell) = beside(at, DEFAULT) {
                        return Some(of(shell));
                    }
                    let machine = beside(at, "runson").unwrap_or_default();
                    if machine.to_ascii_lowercase().starts_with("windows") {
                        return Some(Format::Powershell);
                    }
                }
                Some(Format::Shell)
            }
            // `actions/github-script` has JavaScript there.
            "script" if &*level.name == "with" => None,
            "bootcmd" | "runcmd" => Some(Format::Shell),
            "script" | "beforescript" | "afterscript" | "scriptcontent" | "commandtoexecute" => {
                Some(super::powershell::guess(&leaf.value))
            }
            _ => None,
        }
    }

    fn one(
        &self,
        reader: &mut Reader,
        setting: &Setting,
        leaf: &Leaf,
        script: Option<Format>,
        low: &str,
    ) {
        let Setting {
            name, value, line, ..
        } = *setting;
        // A workflow step identifies the signer, never a successful signing.
        if name == "uses" && &*self.levels[leaf.level].name == "steps" {
            if let Some((action, _)) = value
                .split_once('@')
                .filter(|(_, version)| !version.is_empty())
            {
                if matches!(
                    action,
                    "actions/attest"
                        | "actions/attest-build-provenance"
                        | "actions/attest-sbom"
                        | "sigstore/gh-action-sigstore-python"
                ) {
                    return reader.missed(action, line, super::shell::SIGNING_KEY);
                }
            }
        }
        if name == "aud"
            && value == "sigstore"
            && &*self.levels[leaf.level].name == "SIGSTORE_ID_TOKEN"
            && reader.file.name() == ".gitlab-ci.yml"
        {
            reader.into.note(
                reader.file.path,
                "declares a GitLab Sigstore identity token, which alone does not show signing",
            );
            return;
        }
        // What encrypts the things that Kubernetes keeps is known by its name.
        if setting.kind == "EncryptionConfiguration" && self.provider(reader, leaf) {
            return;
        }
        if pulumi::secrets(reader, name, value, line) {
            return;
        }
        if value.starts_with("$ANSIBLE_VAULT;") {
            return super::vault(reader, value, line);
        }
        let level = &self.levels[leaf.level];
        match (setting.kind, low, &*level.name) {
            (_, "location", "Parameters")
                if matches!(&*self.levels[level.up].name, "Transform" | "Fn::Transform") =>
            {
                return reader.includes(value, line);
            }
            ("AWS::CloudFormation::Stack", "templateurl", _)
            | ("AWS::Serverless::Application", "location", _)
            | (_, "uri" | "relativepath", "templateLink")
            // Envoy watches these.
            | (_, "path", "path_config_source") => return reader.includes(value, line),
            (_, "apitype", "ads_config") => {
                return reader.missed("ads_config", line, REMOTE);
            }
            (_, "apitype", "api_config_source")
                if matches!(
                    &*self.levels[level.up].name,
                    "cds_config" | "config_source" | "lds_config"
                ) =>
            {
                return reader.missed("api_config_source", line, REMOTE);
            }
            _ => {}
        }
        // The name of the file that it goes into says more.
        let name = if low == "content" {
            let file = (setting.beside)(&FILES[..4]).unwrap_or(&level.name);
            if file.contains(['.', '/']) {
                file
            } else {
                name
            }
        } else {
            name
        };
        if script.is_some() || value.trim_end().contains('\n') {
            return super::embedded(reader, name, value, line, leaf.flat, script);
        }
        let signature_excluded =
            level.signature_excluded || meaning::qualified_signature_group(setting.name);
        // `--tls-min-version=VersionTLS12`, wherever arguments are written.
        if let Some((name, value)) = value.split_once('=').filter(|(name, _)| is_flag(name)) {
            return reader.scoped_setting(
                &Setting {
                    name,
                    shown: name,
                    value,
                    named: false,
                    tls: false,
                    ..*setting
                },
                signature_excluded || meaning::qualified_signature_group(name),
            );
        }
        if level.direct_suite && leaf.name.eq_ignore_ascii_case("suite") {
            if !reader.value_fits(value) {
                return reader.missed(setting.shown, line, meaning::TOO_MUCH);
            }
            let value = value.trim();
            if matches!(value, "" | "null" | "~") {
                return;
            }
            if meaning::is_open(value) {
                return reader.missed(setting.shown, line, meaning::CHOSEN);
            }
            let is_literal = value.split(['-', '_']).all(|part| {
                !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
            });
            let algorithms = is_literal.then(|| names::algorithms(value)).flatten();
            if let Some(algorithms) = algorithms.filter(|items| {
                matches!(items.as_slice(), [one] if matches!(one.primitive, Some("block-cipher" | "stream-cipher" | "ae")))
            }) {
                return reader.set(&algorithms, setting.shown, line);
            }
            return reader.missed(setting.shown, line, UNKNOWN);
        }
        reader.scoped_setting(setting, signature_excluded);
    }

    /// `aescbc: {keys: [...]}`. The keys are never looked at.
    fn provider(&self, reader: &mut Reader, leaf: &Leaf) -> bool {
        let mut level = leaf.level;
        while level != 0 {
            let name = &*self.levels[level].name;
            let algorithm = match name {
                "aescbc" => "AES-CBC",
                "aesgcm" => "AES-GCM",
                "secretbox" => "XSalsa20-Poly1305",
                _ => {
                    level = self.levels[level].up;
                    continue;
                }
            };
            let algorithms = names::algorithms(algorithm).unwrap_or_default();
            reader.set(&algorithms, name, leaf.line);
            return true;
        }
        false
    }
}

const REMOTE: &str = "takes settings from another program when it runs";
/// Where the content beside one of these goes.
/// What says which language the scripts of a pipeline are in.
const RUNS_IN: &[&str] = &["runson", "scripttype", "shell", "task"];
const DEFAULT: &str = "defaults.run.shell";

const FILES: &[&str] = &["path", "dest", "destfile", "filename", "state"];

fn is_flag(name: &str) -> bool {
    let rest = name.strip_prefix("--").unwrap_or_default();
    !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

impl Thing {
    fn cut(self) -> Self {
        Self {
            kind: cut(&self.kind).into_owned(),
            name: cut(&self.name).into_owned(),
            ..self
        }
    }

    fn caller(&self) -> Option<String> {
        let is_known = |text: &str| !text.contains([OPEN, OPEN_NAMED]);
        let name = if is_known(&self.name) {
            &self.name
        } else {
            "?"
        };
        match (&*self.kind, name) {
            ("", _) => None,
            (kind, "") => Some(kind.to_owned()),
            (kind, name) => Some(format!("{kind}/{name}")),
        }
    }

    /// Nothing in it said anything about cryptography.
    fn by_itself(&self, reader: &mut Reader) {
        let line = self.line;
        let same = pulumi::terraform(&self.kind);
        match same.as_deref().unwrap_or(&self.kind) {
            // What Amazon makes when nothing else is said, by its documentation.
            "aws_kms_key"
            | "aws_kms_external_key"
            | "aws_kms_replica_key"
            | "AWS::KMS::Key"
            | "AWS::KMS::ReplicaKey" => {
                let algorithms = names::algorithms("SYMMETRIC_DEFAULT").unwrap_or_default();
                reader.set(&algorithms, &self.kind, line);
            }
            // The issuer makes a key, and its default says of which kind.
            "AWS::CertificateManager::Certificate"
            | "Certificate"
            | "aws_acm_certificate"
            | "google_kms_crypto_key" => {
                reader.missed(&self.kind, line, KEYED);
            }
            // They take what the key beside them has.
            "tls_self_signed_cert"
            | "tls_locally_signed_cert"
            | "tls_cert_request"
            | "tls_public_key"
            | "tls_certificate" => {}
            _ if names_any(&self.kind) => reader.missed(&self.kind, line, UNKNOWN),
            _ => {}
        }
    }
}
