use crate::{
    contents::Contents,
    crypto::Cryptography,
    image::Images,
    links::{Links, Trace},
};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread::JoinHandle,
};

pub(super) struct Pool {
    bytes: AtomicU64,
    limit: u64,
}

impl Pool {
    pub(super) fn new(limit: u64) -> Self {
        Self {
            bytes: AtomicU64::new(0),
            limit,
        }
    }
}

/// The memory a reader owns, plus the enclosing archive's serial footprint.
pub(super) struct Held {
    pool: Option<Arc<Pool>>,
    base: u64,
    bytes: u64,
    pub(super) peak: u64,
}

impl Held {
    pub(super) fn new(pool: Option<Arc<Pool>>, base: u64) -> Self {
        Self {
            pool,
            base,
            bytes: 0,
            peak: base,
        }
    }

    pub(super) fn child(&self) -> Self {
        Self::new(self.pool.clone(), self.get())
    }

    pub(super) fn reserve(&self, bytes: u64) -> Option<Self> {
        let mut reserved = Self::new(self.pool.clone(), 0);
        reserved.take(bytes)?;
        Some(reserved)
    }

    pub(super) fn get(&self) -> u64 {
        self.base + self.bytes
    }

    pub(super) fn take(&mut self, bytes: u64) -> Option<()> {
        if let Some(pool) = &self.pool {
            pool.bytes
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                    held.checked_add(bytes).filter(|held| *held <= pool.limit)
                })
                .ok()?;
        }
        self.bytes += bytes;
        self.peak = self.peak.max(self.get());
        Some(())
    }

    pub(super) fn release(&mut self, bytes: u64) {
        self.bytes -= bytes;
        if let Some(pool) = &self.pool {
            pool.bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    pub(super) fn restore(&mut self, before: u64) {
        self.release(self.get() - before);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release(self.bytes);
    }
}

pub(super) struct Layer {
    pub(super) detector: Cryptography,
    pub(super) contents: Contents,
    pub(super) images: Images,
    pub(super) links: Links,
    pub(super) files: usize,
    pub(super) doubts: u64,
    pub(super) bytes: u64,
    pub(super) work: u64,
    pub(super) aot_work: u64,
    pub(super) memory: u64,
    pub(super) reused: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Saved<D, C, I, L> {
    detector: D,
    contents: C,
    images: I,
    links: L,
    files: usize,
    doubts: u64,
    bytes: u64,
    work: u64,
    aot_work: u64,
    memory: u64,
}

pub(super) type Snapshot = Saved<Cryptography, Contents, Images, Trace>;

impl Snapshot {
    pub(super) fn open(self, linking: &Links) -> Option<Layer> {
        let Self {
            mut detector,
            contents,
            images,
            links: trace,
            files,
            doubts,
            bytes,
            work,
            aot_work,
            memory,
        } = self;
        detector.restore_cache()?;
        let mut links = linking.for_layer(false);
        links.restore(trace)?;
        Some(Layer {
            detector,
            contents,
            images,
            links,
            files,
            doubts,
            bytes,
            work,
            aot_work,
            memory,
            reused: true,
        })
    }
}

impl Layer {
    pub(super) fn snapshot(&self) -> Option<Saved<&Cryptography, &Contents, &Images, &Trace>> {
        if !self.detector.cacheable() {
            return None;
        }
        Some(Saved {
            detector: &self.detector,
            contents: &self.contents,
            images: &self.images,
            links: self.links.trace()?,
            files: self.files,
            doubts: self.doubts,
            bytes: self.bytes,
            work: self.work,
            aot_work: self.aot_work,
            memory: self.memory,
        })
    }
}

#[derive(Default)]
pub(super) struct Pending(VecDeque<JoinHandle<Layer>>);

impl Pending {
    pub(super) fn push(&mut self, layer: JoinHandle<Layer>) {
        self.0.push_back(layer);
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn pop(&mut self) -> Option<std::thread::Result<Layer>> {
        Some(self.0.pop_front()?.join())
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        // A retry must start with every worker and its memory gone.
        for layer in self.0.drain(..) {
            let _ = layer.join();
        }
    }
}
