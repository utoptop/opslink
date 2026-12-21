//! One write at a time per host. The DB enforces the 8/host and 64 total
//! backlog limits before this queue. A cancelled waiter never blocks a lane.
use super::*;
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Default)]
pub(super) struct Lane {
    state: Mutex<State>,
    ready: Notify,
}
#[derive(Default)]
struct State {
    next: u64,
    active: Option<u64>,
    waiting: Vec<(u64, u8, Instant)>,
}
pub(super) struct Ticket {
    id: u64,
    lane: Arc<Lane>,
}
impl Traffic {
    pub(super) fn join(&self, host: &str, priority: u8) -> Ticket {
        let mut map = self.2.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, w| w.strong_count() > 0);
        let lane = map.get(host).and_then(|w| w.upgrade()).unwrap_or_else(|| {
            let lane = Arc::new(Lane::default());
            map.insert(host.into(), Arc::downgrade(&lane));
            lane
        });
        let id = {
            let mut state = lane.state.lock().unwrap_or_else(|e| e.into_inner());
            state.next += 1;
            let id = state.next;
            state.waiting.push((id, priority, Instant::now()));
            id
        };
        Ticket { id, lane }
    }
}
impl Ticket {
    pub(super) async fn enter(&self) {
        loop {
            let ready = self.lane.ready.notified();
            {
                let mut state = self.lane.state.lock().unwrap_or_else(|e| e.into_inner());
                // Prefer higher priority, break ties FIFO and boost older jobs.
                let now = Instant::now();
                if state.active.is_none()
                    && state
                        .waiting
                        .iter()
                        .min_by_key(|(id, p, start)| {
                            (
                                std::cmp::Reverse(
                                    *p as u64 + now.duration_since(*start).as_secs() / 15,
                                ),
                                *id,
                            )
                        })
                        .is_some_and(|(id, ..)| *id == self.id)
                {
                    state.active = Some(self.id);
                    return;
                }
            }
            ready.await
        }
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = self.lane.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.active == Some(self.id) {
            state.active = None
        }
        state.waiting.retain(|(id, ..)| *id != self.id);
        drop(state);
        self.lane.ready.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};
    #[tokio::test]
    async fn lanes_are_independent_prioritized_and_fifo() {
        let t = Traffic::default();
        let busy = t.join("a", 0);
        busy.enter().await;
        let low = t.join("a", 0);
        let first = t.join("a", 2);
        let second = t.join("a", 2);
        let other = t.join("b", 0);
        let wait = Duration::from_millis(60);
        timeout(wait, other.enter()).await.unwrap();
        assert!(
            timeout(Duration::from_millis(2), first.enter())
                .await
                .is_err()
        );
        drop(busy);
        assert!(
            timeout(Duration::from_millis(2), second.enter())
                .await
                .is_err()
        );
        timeout(wait, first.enter()).await.unwrap();
        drop(second);
        drop(first);
        timeout(wait, low.enter()).await.unwrap();
    }
}
