//! Immutable per-route pools share load and connection health across snapshots.
use crate::proto::Route;
use arc_swap::ArcSwapOption;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

struct Failure {
    count: u32,
    at: Instant,
}
pub struct Upstream {
    pub address: SocketAddr,
    active: AtomicUsize,
    failure: ArcSwapOption<Failure>,
}
impl Upstream {
    fn new(address: SocketAddr) -> Self {
        Self {
            address,
            active: AtomicUsize::new(0),
            failure: ArcSwapOption::empty(),
        }
    }
    pub fn failed(&self) {
        self.failure.rcu(|old| {
            Some(Arc::new(Failure {
                count: old.as_ref().map_or(1, |f| f.count.saturating_add(1)),
                at: Instant::now(),
            }))
        });
    }
    pub fn succeeded(&self) {
        if self.failure.load().is_some() {
            self.failure.store(None)
        }
    }
    pub fn release(&self) {
        self.active.fetch_sub(1, Relaxed);
    }
}

#[derive(Default)]
pub struct Pool {
    members: Vec<Arc<Upstream>>,
    cursor: AtomicUsize,
}
impl Pool {
    pub fn single(address: SocketAddr) -> Self {
        Self {
            members: vec![Arc::new(Upstream::new(address))],
            ..Default::default()
        }
    }
    pub fn len(&self) -> usize {
        self.members.len()
    }
    pub fn select(&self, tried: &HashSet<SocketAddr>) -> Option<Arc<Upstream>> {
        if self.members.is_empty() {
            return None;
        }
        let start = if self.len() == 1 {
            0
        } else {
            self.cursor.fetch_add(1, Relaxed) % self.len()
        };
        let (before, after) = self.members.split_at(start);
        let mut best = None;
        let mut lowest = usize::MAX;
        for u in after.iter().chain(before) {
            if tried.contains(&u.address)
                || u.failure
                    .load()
                    .as_ref()
                    .is_some_and(|f| f.count >= 3 && f.at.elapsed() <= Duration::from_secs(10))
            {
                continue;
            }
            let load = u.active.load(Relaxed);
            if load < lowest {
                best = Some(u);
                lowest = load;
                if load == 0 {
                    break;
                }
            }
        }
        let chosen = best?;
        chosen.active.fetch_add(1, Relaxed);
        Some(chosen.clone())
    }
}

// Build indexes only while applying a snapshot. An in-flight request owns its
// pool even after its route is removed.
pub fn pools(routes: &[Route], previous: &[Arc<Pool>]) -> Vec<Arc<Pool>> {
    let mut known = HashMap::new();
    for member in previous.iter().flat_map(|pool| &pool.members) {
        known.insert(member.address, member.clone());
    }
    routes
        .iter()
        .enumerate()
        .map(|(i, route)| {
            let members: Vec<_> = route
                .upstreams
                .iter()
                .map(|raw| {
                    let address = raw.parse().expect("validated upstream");
                    known
                        .entry(address)
                        .or_insert_with(|| Arc::new(Upstream::new(address)))
                        .clone()
                })
                .collect();
            if let Some(old) = previous.get(i)
                && members.len() == old.len()
                && members
                    .iter()
                    .zip(&old.members)
                    .all(|(a, b)| Arc::ptr_eq(a, b))
            {
                return old.clone();
            }
            Arc::new(Pool {
                members,
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ties_load_failover_and_snapshot_refresh() {
        let mut routes = [Route {
            upstreams: vec!["127.0.0.1:10".into(), "127.0.0.1:11".into()],
            ..Default::default()
        }];
        let initial = pools(&routes, &[]);
        let pool = &initial[0];
        let empty = HashSet::new();
        for port in [10, 11, 10, 11] {
            let u = pool.select(&empty).unwrap();
            assert_eq!(u.address.port(), port);
            u.release();
        }
        let busy = pool.select(&empty).unwrap();
        routes[0].upstreams.reverse();
        let refreshed = pools(&routes, &initial);
        let next = &refreshed[0];
        for _ in 0..2 {
            let idle = next.select(&empty).unwrap();
            assert_ne!(busy.address, idle.address);
            idle.release();
        }
        let tried = HashSet::from([busy.address]);
        let other = next.select(&tried).unwrap();
        for _ in 0..3 {
            other.failed()
        }
        other.release();
        assert!(next.select(&tried).is_none());
        other.succeeded();
        next.select(&tried).unwrap().release();
        busy.release();
        assert_eq!(busy.active.load(Relaxed), 0);
    }
}
