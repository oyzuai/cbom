//! A program whose source is read as well. What each use has behind it is the
//! answer that the join has to give for its line.

mod auth;

use md5::Digest;

fn main() {
    let text = std::env::args().next().unwrap_or_default();
    let digest = md5::Md5::digest(&text); // ships: yes
    let sealed = auth::Sealed::new([1; 32]).seal(text.as_bytes());
    println!("{:?} {sealed:?}", auth::sign(text.as_bytes(), &digest));
}
