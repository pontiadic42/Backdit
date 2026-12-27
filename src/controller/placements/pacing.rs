//! Decides how many pieces cross the owner's connection at once.
//!
//! A host gives one exchange 60 seconds. Several 8 MiB pieces sharing a slow connection all miss
//! that limit, although each would finish if it had the connection to itself. So pieces only start
//! together when the measured rate says they will all finish well within the limit.
use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

/// Pieces in flight together should finish in this time, leaving a wide margin below the limit.
const TARGET: Duration = Duration::from_secs(25);
/// Bytes per second assumed until a transfer has been measured.
const UNMEASURED_RATE: f64 = 256.0 * 1024.0;
const MIN_RATE: f64 = 32.0 * 1024.0;
/// The time of a smaller transfer is mostly round trips, so it cannot show that a link is slow.
const MIN_SLOW_SAMPLE_BYTES: u64 = 1024 * 1024;
/// A host that is simply offline fails faster than this and says nothing about the link.
const SLOW_FAILURE: Duration = Duration::from_secs(30);

struct Link {
    rate: Option<f64>,
    transfers: usize,
    bytes: u64,
    /// Sum over time of `transfers`, in transfer-seconds up to `updated`.
    shared: f64,
    updated: Instant,
}
impl Link {
    fn advance(&mut self, now: Instant) {
        self.shared +=
            self.transfers as f64 * now.saturating_duration_since(self.updated).as_secs_f64();
        self.updated = now;
    }
    fn fits(&self, bytes: u64) -> bool {
        self.transfers == 0
            || (self.bytes + bytes) as f64 / self.rate.unwrap_or(UNMEASURED_RATE)
                <= TARGET.as_secs_f64()
    }
    fn measured(&mut self, sample: f64, bytes: u64) {
        let rate = match self.rate {
            Some(rate) if sample > rate => (rate + sample) / 2.0,
            // One slow host must not hold back transfers to all the others.
            Some(rate) if bytes >= MIN_SLOW_SAMPLE_BYTES => (rate * 3.0 + sample) / 4.0,
            None if bytes >= MIN_SLOW_SAMPLE_BYTES || sample > UNMEASURED_RATE => sample,
            unchanged => {
                self.rate = unchanged;
                return;
            }
        };
        self.rate = Some(rate.max(MIN_RATE));
    }
}

/// One direction of the owner's connection.
pub(crate) struct LinkPacer {
    link: Mutex<Link>,
    /// Held while waiting, so that turns are given in order and large pieces are not overtaken.
    queue: tokio::sync::Mutex<()>,
    finished: Notify,
}
impl Default for LinkPacer {
    fn default() -> Self {
        Self {
            link: Mutex::new(Link {
                rate: None,
                transfers: 0,
                bytes: 0,
                shared: 0.0,
                updated: Instant::now(),
            }),
            queue: tokio::sync::Mutex::new(()),
            finished: Notify::new(),
        }
    }
}
impl LinkPacer {
    fn link(&self) -> MutexGuard<'_, Link> {
        self.link.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Wait until `bytes` can be transferred next to what is already in flight.
    pub(crate) async fn turn(self: &Arc<Self>, bytes: u64) -> Turn {
        let _queue = self.queue.lock().await;
        loop {
            let finished = self.finished.notified();
            {
                let mut link = self.link();
                if link.fits(bytes) {
                    let started = Instant::now();
                    link.advance(started);
                    link.transfers += 1;
                    link.bytes += bytes;
                    return Turn {
                        pacer: self.clone(),
                        bytes,
                        started,
                        shared_before: link.shared,
                    };
                }
            }
            finished.await;
        }
    }
    /// How long everything in flight should take, once the link has been measured.
    pub(crate) fn expected(&self) -> Option<Duration> {
        let link = self.link();
        link.rate
            .map(|rate| Duration::from_secs_f64(link.bytes as f64 / rate))
    }
}

/// Space on the connection, given back on drop. An abandoned transfer is not measured.
pub(crate) struct Turn {
    pacer: Arc<LinkPacer>,
    bytes: u64,
    started: Instant,
    shared_before: f64,
}
impl Turn {
    pub(crate) fn finish(self, succeeded: bool) {
        self.finish_at(succeeded, Instant::now());
    }
    fn finish_at(self, succeeded: bool, now: Instant) {
        let mut link = self.pacer.link();
        link.advance(now);
        let elapsed = now.saturating_duration_since(self.started);
        if succeeded {
            // Transfers share the link, so its rate is this one's times their average number:
            // (bytes / elapsed) * (shared / elapsed).
            let elapsed = elapsed.as_secs_f64().max(0.001);
            let shared = (link.shared - self.shared_before).max(elapsed);
            link.measured(self.bytes as f64 * shared / (elapsed * elapsed), self.bytes);
        } else if elapsed >= SLOW_FAILURE {
            link.rate = Some((link.rate.unwrap_or(UNMEASURED_RATE) / 2.0).max(MIN_RATE));
        }
    }
}
impl Drop for Turn {
    fn drop(&mut self) {
        let mut link = self.pacer.link();
        link.advance(Instant::now());
        link.transfers -= 1;
        link.bytes -= self.bytes;
        drop(link);
        self.pacer.finished.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    const PIECE: u64 = 8 * 1024 * 1024;

    fn pacer(rate: Option<f64>) -> Arc<LinkPacer> {
        let pacer = Arc::new(LinkPacer::default());
        pacer.link().rate = rate;
        pacer
    }
    fn at_once(pacer: &Arc<LinkPacer>, bytes: u64) -> usize {
        let mut turns = Vec::new();
        while turns.len() < 9
            && let Some(turn) = pacer.turn(bytes).now_or_never()
        {
            turns.push(turn);
        }
        turns.len()
    }

    #[test]
    fn pieces_in_flight_follow_the_measured_rate() {
        let mbit = 125_000.0;
        assert_eq!(at_once(&pacer(None), PIECE), 1);
        assert_eq!(at_once(&pacer(None), PIECE / 4), 3);
        assert_eq!(at_once(&pacer(Some(mbit)), PIECE), 1);
        assert_eq!(at_once(&pacer(Some(4.0 * mbit)), PIECE), 1);
        assert_eq!(at_once(&pacer(Some(8.0 * mbit)), PIECE), 2);
        assert_eq!(at_once(&pacer(Some(100.0 * mbit)), PIECE), 9);
    }

    #[test]
    fn transfers_that_shared_the_link_measure_its_whole_rate() {
        let pacer = pacer(Some(PIECE as f64));
        let mut turns: Vec<_> = (0..4)
            .map(|_| pacer.turn(PIECE).now_or_never().unwrap())
            .collect();
        // Four pieces in eight seconds: half a piece per second in total.
        pacer.link().rate = None;
        let first = turns.pop().unwrap();
        let end = first.started + Duration::from_secs(8);
        first.finish_at(true, end);
        let rate = pacer.link().rate.unwrap();
        assert!((rate / (PIECE as f64 / 2.0) - 1.0).abs() < 0.01, "{rate}");
    }

    #[test]
    fn only_long_failures_slow_the_link_down() {
        let pacer = pacer(Some(1_000_000.0));
        for (seconds, expected) in [(2, 1_000_000.0), (60, 500_000.0)] {
            let turn = pacer.turn(PIECE).now_or_never().unwrap();
            let end = turn.started + Duration::from_secs(seconds);
            turn.finish_at(false, end);
            assert_eq!(pacer.link().rate, Some(expected));
        }
    }

    #[tokio::test]
    async fn an_abandoned_turn_lets_the_next_one_start() {
        let pacer = pacer(None);
        let first = pacer.turn(PIECE).await;
        let waiting = tokio::spawn({
            let pacer = pacer.clone();
            async move { pacer.turn(PIECE).await.finish(true) }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        drop(first);
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
    }
}
