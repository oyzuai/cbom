use crate::{contents::Contents, crypto::Cryptography, image::Images, links::Links};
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
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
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
    pub(super) memory: u64,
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
