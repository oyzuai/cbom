//! Values in a saved detector state. Labels resolve to known static strings,
//! and maps with structured keys are saved as ordered pairs.

use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};
use std::{borrow::Cow, cell::RefCell, collections::BTreeSet};

const LABELS: &[&str] = include!(concat!(env!("OUT_DIR"), "/cache-labels.rs"));

pub(crate) struct Label(pub(crate) &'static str);

impl Label {
    fn find(text: &str) -> Option<&'static str> {
        LABELS.binary_search(&text).ok().map(|index| LABELS[index])
    }
}

impl<'de> Deserialize<'de> for Label {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::find(&text)
            .map(Self)
            .ok_or_else(|| D::Error::custom("unknown label"))
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Reason(pub(crate) Cow<'static, str>);

impl Serialize for Reason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (matches!(self.0, Cow::Borrowed(_)), self.0.as_ref()).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Reason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (fixed, text) = <(bool, String)>::deserialize(deserializer)?;
        if fixed {
            let label = Label::find(&text).ok_or_else(|| D::Error::custom("unknown reason"))?;
            Ok(Self(Cow::Borrowed(label)))
        } else {
            Ok(Self(Cow::Owned(text)))
        }
    }
}

/// Serde takes a field that is written as `Option<&str>` for one that borrows.
pub(crate) type Static = &'static str;

pub(crate) fn label<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Static>, D::Error> {
    Ok(Option::<Label>::deserialize(deserializer)?.map(|label| label.0))
}

pub(crate) fn static_label<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Static, D::Error> {
    Ok(Label::deserialize(deserializer)?.0)
}

pub(crate) fn labels<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<&'static str>, D::Error> {
    Ok(Vec::<Label>::deserialize(deserializer)?
        .into_iter()
        .map(|label| label.0)
        .collect())
}

pub(crate) fn labeled_paths<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<(&'static str, String)>, D::Error> {
    Ok(Vec::<(Label, Path)>::deserialize(deserializer)?
        .into_iter()
        .map(|(label, path)| (label.0, path.0))
        .collect())
}

pub(crate) fn save_labeled_paths<S: Serializer>(
    paths: &BTreeSet<(&'static str, String)>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(paths.iter().map(|(label, path)| (*label, Relative(path))))
}

pub(crate) fn set<'a, C, K, S>(set: &'a C, serializer: S) -> Result<S::Ok, S::Error>
where
    &'a C: IntoIterator<Item = &'a K>,
    K: 'a + Ord + Serialize,
    S: Serializer,
{
    let mut values: Vec<_> = set.into_iter().collect();
    values.sort_unstable();
    values.serialize(serializer)
}

thread_local! {
    static PREFIX: RefCell<String> = const { RefCell::new(String::new()) };
}

pub(crate) fn within<T>(prefix: &str, operation: impl FnOnce() -> T) -> T {
    struct Restore(String);
    impl Drop for Restore {
        fn drop(&mut self) {
            PREFIX.replace(std::mem::take(&mut self.0));
        }
    }
    let _restore = Restore(PREFIX.replace(prefix.to_owned()));
    operation()
}

pub(crate) struct Relative<'a>(pub(crate) &'a str);
pub(crate) struct Path(pub(crate) String);

/// The archive itself, its top folder, or something in it.
fn is_relative(path: &str) -> bool {
    matches!(path, "" | "!") || path.starts_with("!/") || path.starts_with('/')
}

impl Serialize for Relative<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PREFIX.with_borrow(|prefix| {
            let relative = self
                .0
                .strip_prefix(prefix)
                .filter(|path| is_relative(path))
                .ok_or_else(|| <S::Error as serde::ser::Error>::custom("path outside the layer"))?;
            serializer.serialize_str(relative)
        })
    }
}

impl<'de> Deserialize<'de> for Path {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let relative = String::deserialize(deserializer)?;
        if relative.len() > 4096 || !is_relative(&relative) {
            return Err(D::Error::custom("invalid layer path"));
        }
        Ok(Self(
            PREFIX.with_borrow(|prefix| format!("{prefix}{relative}")),
        ))
    }
}

pub(crate) mod path {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(path: &str, serializer: S) -> Result<S::Ok, S::Error> {
        Relative(path).serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<String, D::Error> {
        Ok(Path::deserialize(deserializer)?.0)
    }
}

pub(crate) mod paths {
    use super::*;

    pub(crate) fn serialize<'a, C, S>(paths: &'a C, serializer: S) -> Result<S::Ok, S::Error>
    where
        &'a C: IntoIterator<Item = &'a String>,
        S: Serializer,
    {
        serializer.collect_seq(paths.into_iter().map(|path| Relative(path)))
    }

    pub(crate) fn deserialize<'de, C: FromIterator<String>, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<C, D::Error> {
        Ok(Vec::<Path>::deserialize(deserializer)?
            .into_iter()
            .map(|path| path.0)
            .collect())
    }
}

pub(crate) mod path_values {
    use super::*;

    pub(crate) fn serialize<'a, M, K, S>(map: &'a M, serializer: S) -> Result<S::Ok, S::Error>
    where
        &'a M: IntoIterator<Item = (&'a K, &'a String)>,
        K: 'a + Serialize + Ord,
        S: Serializer,
    {
        let mut pairs: Vec<_> = map.into_iter().collect();
        pairs.sort_unstable_by(|one, other| one.0.cmp(other.0));
        serializer.collect_seq(pairs.into_iter().map(|(key, path)| (key, Relative(path))))
    }

    pub(crate) fn deserialize<'de, M, K, D>(deserializer: D) -> Result<M, D::Error>
    where
        M: FromIterator<(K, String)>,
        K: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Ok(Vec::<(K, Path)>::deserialize(deserializer)?
            .into_iter()
            .map(|(key, path)| (key, path.0))
            .collect())
    }
}

pub(crate) mod path_keys {
    use super::*;

    pub(crate) fn serialize<'a, M, V, S>(map: &'a M, serializer: S) -> Result<S::Ok, S::Error>
    where
        &'a M: IntoIterator<Item = (&'a String, &'a V)>,
        V: 'a + Serialize,
        S: Serializer,
    {
        let mut pairs: Vec<_> = map.into_iter().collect();
        pairs.sort_unstable_by(|one, other| one.0.cmp(other.0));
        serializer.collect_seq(
            pairs
                .into_iter()
                .map(|(path, value)| (Relative(path), value)),
        )
    }

    pub(crate) fn deserialize<'de, M, V, D>(deserializer: D) -> Result<M, D::Error>
    where
        M: FromIterator<(String, V)>,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Ok(Vec::<(Path, V)>::deserialize(deserializer)?
            .into_iter()
            .map(|(path, value)| (path.0, value))
            .collect())
    }
}

pub(crate) mod path_pairs {
    use super::*;

    pub(crate) fn serialize<T: Serialize, S: Serializer>(
        pairs: &[(String, T)],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(pairs.iter().map(|(path, value)| (Relative(path), value)))
    }

    pub(crate) fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<(String, T)>, D::Error> {
        Ok(Vec::<(Path, T)>::deserialize(deserializer)?
            .into_iter()
            .map(|(path, value)| (path.0, value))
            .collect())
    }
}

pub(crate) mod path_set_pairs {
    use super::*;

    pub(crate) fn serialize<T: Serialize, S: Serializer>(
        pairs: &BTreeSet<(T, String)>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(pairs.iter().map(|(value, path)| (value, Relative(path))))
    }

    pub(crate) fn deserialize<'de, T: Deserialize<'de> + Ord, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeSet<(T, String)>, D::Error> {
        Ok(Vec::<(T, Path)>::deserialize(deserializer)?
            .into_iter()
            .map(|(value, path)| (value, path.0))
            .collect())
    }
}

pub(crate) mod pairs {
    use super::*;

    pub(crate) fn serialize<'a, M, K, V, S>(map: &'a M, serializer: S) -> Result<S::Ok, S::Error>
    where
        &'a M: IntoIterator<Item = (&'a K, &'a V)>,
        K: 'a + Ord + Serialize,
        V: 'a + Serialize,
        S: Serializer,
    {
        let mut pairs: Vec<_> = map.into_iter().collect();
        pairs.sort_unstable_by(|one, other| one.0.cmp(other.0));
        pairs.serialize(serializer)
    }

    pub(crate) fn deserialize<'de, M, K, V, D>(deserializer: D) -> Result<M, D::Error>
    where
        M: FromIterator<(K, V)>,
        K: Deserialize<'de>,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(deserializer)?
            .into_iter()
            .collect())
    }
}
