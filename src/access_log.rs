//! Access logs are best effort. Slow stdout must not stall request workers.
//! Bound both the number of records and the queued payload, including large headers.
use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    thread,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

pub const RECORDS: usize = 4096;
pub const BYTES: usize = 16 << 20;
type Record = (Box<str>, OwnedSemaphorePermit);
pub struct AccessLog {
    tx: mpsc::Sender<Record>,
    budget: Arc<Semaphore>,
    pub dropped: AtomicU64,
    pub write_errors: Arc<AtomicU64>,
}
impl AccessLog {
    fn channel(records: usize, bytes: usize) -> (Self, mpsc::Receiver<Record>) {
        let (tx, rx) = mpsc::channel(records);
        (
            Self {
                tx,
                budget: Arc::new(Semaphore::new(bytes)),
                dropped: AtomicU64::new(0),
                write_errors: Arc::default(),
            },
            rx,
        )
    }
    pub fn start() -> io::Result<(Self, thread::JoinHandle<()>)> {
        let (log, rx) = Self::channel(RECORDS, BYTES);
        let errors = log.write_errors.clone();
        let handle = thread::Builder::new()
            .name("access-log".into())
            .spawn(move || drain(rx, io::stdout(), &errors))?;
        Ok((log, handle))
    }
    pub fn enqueue(&self, line: String) {
        if let Ok(size) = u32::try_from(line.len())
            && let Ok(permit) = self.budget.clone().try_acquire_many_owned(size)
            && self.tx.try_send((line.into_boxed_str(), permit)).is_ok()
        {
            return;
        }
        self.dropped.fetch_add(1, Relaxed);
    }
    pub fn queued(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }
    pub fn bytes(&self) -> usize {
        BYTES - self.budget.available_permits()
    }
}

fn drain(mut rx: mpsc::Receiver<Record>, mut out: impl Write, errors: &AtomicU64) {
    let mut batch = Vec::with_capacity(64 * 1024);
    while let Some(first) = rx.blocking_recv() {
        batch.clear();
        for (line, _) in std::iter::once(first)
            .chain(std::iter::from_fn(|| rx.try_recv().ok()))
            .take(64)
        {
            batch.extend_from_slice(line.as_bytes());
            batch.push(b'\n');
            if batch.len() >= 64 * 1024 {
                break;
            }
        }
        if out.write_all(&batch).and_then(|_| out.flush()).is_err() {
            errors.fetch_add(1, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_by_bytes_and_records_then_drains_in_order() {
        let (log, rx) = AccessLog::channel(2, 6);
        let errors = log.write_errors.clone();
        for s in ["one", "too long", "2", "3"] {
            log.enqueue(s.into())
        }
        assert_eq!(log.dropped.load(Relaxed), 2);
        assert_eq!(log.queued(), 2);
        assert_eq!(log.budget.available_permits(), 2);
        drop(log);
        let mut output = Vec::new();
        drain(rx, &mut output, &errors);
        assert_eq!(output, b"one\n2\n");
        assert_eq!(errors.load(Relaxed), 0);
    }
    #[test]
    fn counts_failed_batches() {
        let (log, rx) = AccessLog::channel(2, 16);
        let errors = log.write_errors.clone();
        log.enqueue("record".into());
        drop(log);
        drain(rx, &mut [0u8; 0][..], &errors);
        assert_eq!(errors.load(Relaxed), 1);
    }
}
