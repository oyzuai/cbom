//! Decoders on top of each other. Each ends where its stream does, whatever follows in
//! what it reads from. Once all is unpacked, [`rest`] shows what was left over.

use super::{
    compress::{Input, Stream, Streams},
    damaged, Meter, Out,
};
use flate2::bufread::DeflateDecoder;
use lzma_rust2::{
    filter::{bcj::BcjReader, bcj2::Bcj2Reader, delta::DeltaReader},
    Lzma2Reader, LzmaReader,
};
use std::io::{self, Read};

pub trait Layer<'a>: Read {
    /// What it reads from, once it has nothing more to give.
    fn below(self: Box<Self>) -> io::Result<Vec<Input<Content<'a>>>>;
}

pub type Content<'a> = Box<dyn Layer<'a> + 'a>;

/// What isn't packed, or as it is in the file.
pub struct Plain<R>(pub R);

impl<R: Read> Read for Plain<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.0.read(into)
    }
}

impl<'a, R: Read> Layer<'a> for Plain<R> {
    fn below(self: Box<Self>) -> io::Result<Vec<Input<Content<'a>>>> {
        Ok(Vec::new())
    }
}

/// A decoder that pays for all that comes out of it. It isn't asked again once it
/// failed, because some of them never answer then.
pub struct Paid<'a> {
    content: Content<'a>,
    meter: Meter,
    has_failed: bool,
}

impl<'a> Paid<'a> {
    pub fn new(content: Content<'a>, meter: Meter) -> Self {
        Self {
            content,
            meter,
            has_failed: false,
        }
    }
}

impl Read for Paid<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.has_failed {
            return Err(damaged());
        }
        let count = self.content.read(into);
        self.has_failed = count.is_err();
        let count = count?;
        self.meter.pay(count)?;
        Ok(count)
    }
}

impl<'a> Layer<'a> for Paid<'a> {
    fn below(self: Box<Self>) -> io::Result<Vec<Input<Content<'a>>>> {
        self.content.below()
    }
}

macro_rules! layers {
    ($($decoder:ident),*) => {$(
        impl<'a> Layer<'a> for $decoder<Input<Content<'a>>> {
            fn below(self: Box<Self>) -> io::Result<Vec<Input<Content<'a>>>> {
                Ok(vec![self.into_inner()])
            }
        }
    )*};
}

layers!(DeflateDecoder, Lzma2Reader, BcjReader, DeltaReader);

impl<'a> Layer<'a> for LzmaReader<Input<Content<'a>>> {
    fn below(self: Box<Self>) -> io::Result<Vec<Input<Content<'a>>>> {
        Ok(vec![Stream::rest(self)])
    }
}

/// It checks by itself that nothing is left.
impl<'a> Layer<'a> for Bcj2Reader<Input<Content<'a>>> {
    fn below(self: Box<Self>) -> io::Result<Vec<Input<Content<'a>>>> {
        self.finish()
    }
}

impl<'a> Layer<'a> for Streams<'a, Content<'a>> {
    fn below(self: Box<Self>) -> io::Result<Vec<Input<Content<'a>>>> {
        Ok(self.into_input().into_iter().collect())
    }
}

/// Show what is left of all of them, unless it is zeros. Nobody reads what is behind
/// the end of a stream, which makes it a good place to hide something.
pub fn rest(content: Content, name: &str, out: &mut dyn Out) {
    if left(content, name, out).is_err() {
        out.missed(name, "is damaged, or more than its size says");
    }
}

/// Go to the end of something, for which whoever got it may have had enough.
pub fn drain(content: &mut dyn Read, meter: &Meter) -> io::Result<()> {
    let mut buffer = [0; 8 << 10];
    loop {
        match content.read(&mut buffer)? {
            0 => return Ok(()),
            count => meter.pay(count)?,
        }
    }
}

fn left(content: Content, name: &str, out: &mut dyn Out) -> io::Result<()> {
    let meter = out.meter();
    let mut waiting = vec![Input::new(content)];
    while let Some(mut input) = waiting.pop() {
        if input.skip_zeros(&meter)? {
            out.file(name, &mut input);
            drain(&mut input, &meter)?;
        }
        waiting.extend(input.into_inner().below()?);
    }
    Ok(())
}
