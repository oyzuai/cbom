//! PHP archives (phar): a PHP program with the files it uses behind it. The
//! layout is that of <https://www.php.net/manual/en/phar.fileformat.phar.php>.
//! Those that are kept as a tar or a zip are opened as such.

use crate::bundle::Packed;
use aho_corasick::AhoCorasick;
use std::sync::LazyLock;

/// PHP takes what is behind this for the list of files.
const END: &[u8] = b"__HALT_COMPILER();";
/// The program that runs PHP can be put before it, with these words in it too.
const MAX_ENDS: usize = 64;
/// What a file takes in the list, at least.
const LISTED: usize = 28;
const GZIP: u32 = 0x1000;
const BZIP2: u32 = 0x2000;
const DAMAGED: &str = "is a PHP archive whose list of files could not be read";
/// Why a file in one is not read.
pub const BZIP2_PACKED: &str = "is packed with bzip2, which is not opened yet";

/// What is packed behind this program, and what is wrong with it.
pub fn files(bytes: &[u8]) -> (Vec<Packed<'_>>, Option<&'static str>) {
    let (_, files, wrong) = parts(bytes);
    (files, wrong)
}

/// The program without what is packed behind it.
pub fn program(bytes: &[u8]) -> &[u8] {
    parts(bytes).0
}

fn parts(bytes: &[u8]) -> (&[u8], Vec<Packed<'_>>, Option<&'static str>) {
    // Made once, since an artifact can have a million files in it.
    static SEARCH: LazyLock<AhoCorasick> =
        LazyLock::new(|| AhoCorasick::new([END]).expect("one fixed word"));
    let mut wrong = None;
    for found in SEARCH.find_iter(bytes).take(MAX_ENDS) {
        let behind = &bytes[found.end()..];
        match list(behind) {
            Some(files) => return (&bytes[..found.end()], files, None),
            // Source can name it too, with more source behind it. The list
            // begins with small numbers, so it has zeros.
            None if is_program(&bytes[..found.start()]) && has_zeros(behind) => {
                wrong = Some(DAMAGED);
            }
            None => {}
        }
    }
    (bytes, Vec::new(), wrong)
}

fn is_program(before: &[u8]) -> bool {
    crate::contains(before, b"<?") && !before.contains(&0)
}

fn has_zeros(behind: &[u8]) -> bool {
    behind[..behind.len().min(64)].contains(&0)
}

fn list(mut rest: &[u8]) -> Option<Vec<Packed<'_>>> {
    let closed = [&b" ?>"[..], b"\n?>"];
    if let Some(end) = closed.iter().find(|end| rest.starts_with(end)) {
        rest = &rest[end.len()..];
        for line in [&b"\r\n"[..], b"\n"] {
            if let Some(after) = rest.strip_prefix(line) {
                rest = after;
                break;
            }
        }
    }
    let size = length(&mut rest)?;
    let (mut listed, mut content) = rest.split_at_checked(size)?;
    let count = length(&mut listed)?;
    // The version, and what holds for the whole archive.
    take(&mut listed, 6)?;
    text(&mut listed)?;
    text(&mut listed)?;
    if count > listed.len() / LISTED {
        return None;
    }
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        let name = String::from_utf8_lossy(text(&mut listed)?).into_owned();
        // Its size when unpacked, and its time.
        take(&mut listed, 8)?;
        let size = length(&mut listed)?;
        // Its checksum.
        take(&mut listed, 4)?;
        let flags = number(&mut listed)?;
        text(&mut listed)?;
        files.push(Packed {
            name,
            bytes: take(&mut content, size)?,
            compressed: flags & GZIP != 0,
            skipped: (flags & BZIP2 != 0).then_some(BZIP2_PACKED),
        });
    }
    Some(files)
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (taken, after) = rest.split_at_checked(count)?;
    *rest = after;
    Some(taken)
}

fn number(rest: &mut &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(take(rest, 4)?.try_into().ok()?))
}

fn length(rest: &mut &[u8]) -> Option<usize> {
    usize::try_from(number(rest)?).ok()
}

/// Its length comes first.
fn text<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = length(rest)?;
    take(rest, size)
}
