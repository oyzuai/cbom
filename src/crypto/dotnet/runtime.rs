//! Which .NET a program is for, and which one is there to run it.

use super::super::{knowledge::checked, Cryptography, File};
use std::sync::LazyLock;

/// `11.0.1`. The first two are the line.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) struct Version(pub [u32; 3]);

impl Version {
    /// What comes out before a release, such as `12.0.0-rc.1.26451.7`, counts as it.
    fn read(version: &str) -> Option<Self> {
        let mut numbers = version.split('-').next()?.split('.');
        let mut number = || numbers.next()?.parse().ok();
        let version = Self([number()?, number()?, number()?]);
        numbers.next().is_none().then_some(version)
    }

    fn line(self) -> [u32; 2] {
        [self.0[0], self.0[1]]
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        let [major, minor, patch] = self.0;
        write!(out, ".NET {major}.{minor}.{patch}")
    }
}

static CHECKED: LazyLock<Vec<Version>> = LazyLock::new(|| {
    let known = checked("dotnet").map(|one| Version::read(one).expect("this is a version"));
    known.collect()
});

pub(super) fn read(into: &mut Cryptography, file: &File, made_for: Option<Version>) {
    let Some(newest) = CHECKED.iter().max() else {
        return;
    };
    // Where .NET itself is: `shared/Microsoft.NETCore.App/11.0.1/`. One file of it
    // is enough to say it once.
    let mut parts = file.path.rsplit('/');
    if parts.next() == Some("System.Security.Cryptography.dll") {
        let version = parts.next().and_then(Version::read);
        if let Some(version) = version.filter(|_| parts.next() == Some("Microsoft.NETCore.App")) {
            runs(into, file.path, version, *newest);
        }
        return;
    }
    if let Some(version) = made_for.filter(|version| version.line() > newest.line()) {
        let [major, minor] = version.line();
        let reason = format!(
            "was compiled for .NET {major}.{minor}, and only {newest} and older were checked"
        );
        into.missed(file.path, reason);
    }
}

fn runs(into: &mut Cryptography, path: &str, version: Version, newest: Version) {
    let same = CHECKED.iter().find(|one| one.line() == version.line());
    match same {
        Some(same) if version > *same => into.note(
            path,
            format!("is {version}, and of that line only {same} and older were checked"),
        ),
        Some(_) => {}
        None if version > newest => into.missed(
            path,
            format!("is {version}, and only {newest} and older were checked"),
        ),
        None => into.note(path, format!("is {version}, and that line isn't checked")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_read() {
        assert_eq!(Version::read("11.0.1"), Some(Version([11, 0, 1])));
        assert_eq!(
            Version::read("12.0.0-rc.1.26451.7"),
            Some(Version([12, 0, 0]))
        );
        for text in ["", "11", "11.0", "11.0.1.2", "a.b.c", "99999999999.0.0"] {
            assert_eq!(Version::read(text), None, "{text}");
        }
    }
}
