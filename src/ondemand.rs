use crate::{
    control,
    proto::{Route, Snapshot},
    state::State,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::watch;

#[derive(Default)]
pub struct Activity {
    active: usize,
    idle_since: Option<Instant>,
    allocation: String,
    reporting: bool,
    suppressed: String,
    waking_until: Option<Instant>,
    rejected_until: Option<Instant>,
}
#[derive(Default)]
pub struct Services {
    entries: arc_swap::ArcSwap<HashMap<String, Arc<Mutex<Activity>>>>,
    changed: watch::Sender<u64>,
}
pub struct Request(Arc<Mutex<Activity>>);
impl Drop for Request {
    fn drop(&mut self) {
        let mut a = self.0.lock().unwrap();
        a.active -= 1;
        if a.active == 0 && !a.allocation.is_empty() {
            a.idle_since = Some(Instant::now());
        }
    }
}
impl Services {
    fn notify(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }
    pub fn apply(&self, snapshot: &Snapshot) {
        // Keep each service's activity across refreshes without locking the
        // whole registry while requests arrive or the idle monitor walks it.
        let mut entries = (**self.entries.load()).clone();
        let mut seen = HashSet::new();
        for r in &snapshot.routes {
            let Some(i) = &r.identity else { continue };
            if r.response_status != 0 || !r.redirect_host.is_empty() || !seen.insert(&i.service_id)
            {
                continue;
            }
            let mut a = entries
                .entry(i.service_id.clone())
                .or_default()
                .lock()
                .unwrap();
            let allocation = if r.wakeable {
                r.allocation.as_str()
            } else {
                ""
            };
            if allocation != a.allocation {
                a.allocation = allocation.to_owned();
                a.idle_since = (!allocation.is_empty() && a.active == 0).then(Instant::now);
                if !allocation.is_empty() && allocation != a.suppressed {
                    a.suppressed.clear();
                    a.waking_until = None;
                    a.rejected_until = None;
                }
            }
        }
        entries.retain(|id, _| seen.contains(id));
        self.entries.store(Arc::new(entries));
        self.notify();
    }
    pub fn begin(&self, id: &str) -> Option<Request> {
        let entry = self.entries.load().get(id)?.clone();
        let mut a = entry.lock().unwrap();
        a.active += 1;
        a.idle_since = None;
        drop(a);
        Some(Request(entry))
    }
}

pub async fn monitor(state: Arc<State>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {_=stop.changed()=>return,_=tick.tick()=>{}}
        let Some(config) = state.config.load_full() else {
            continue;
        };
        let idle = Duration::from_secs(config.snapshot.ondemand_idle_timeout_sec.max(1) as u64);
        let entries = state.services.entries.load();
        for (id, entry) in entries.iter() {
            let mut a = entry.lock().unwrap();
            if a.reporting
                || a.active != 0
                || a.allocation.is_empty()
                || a.allocation == a.suppressed
                || !a.idle_since.is_some_and(|t| t.elapsed() >= idle)
            {
                continue;
            }
            a.reporting = true;
            let (entry, id, allocation, state) = (
                entry.clone(),
                id.clone(),
                a.allocation.clone(),
                state.clone(),
            );
            tokio::spawn(async move {
                let result = control::report_idle(&state, &id, &allocation).await;
                let mut a = entry.lock().unwrap();
                a.reporting = false;
                if a.allocation == allocation && !matches!(result, Ok(false)) {
                    // A lost reply may mean the backend already retired this allocation.
                    a.suppressed = allocation;
                    a.waking_until = None;
                }
                a.idle_since = (a.active == 0).then(Instant::now);
                state.services.notify();
            });
        }
    }
}

// A request passed the security policy on its original route. Only refresh the upstreams.
fn same_policy(old: &Route, new: &Route) -> bool {
    old.identity == new.identity
        && old.traffic == new.traffic
        && old.anubis_enabled == new.anubis_enabled
        && old.path == new.path
        && old.strip_path == new.strip_path
        && old.exact == new.exact
        && new.redirect_host.is_empty()
        && new.response_status == 0
        && old.https_only == new.https_only
}
pub async fn upstreams(
    state: &Arc<State>,
    request: &Request,
    original: &Route,
    host: &str,
    path: &str,
) -> Result<Arc<crate::balance::Pool>, u64> {
    let mut changed = state.services.changed.subscribe();
    let timeout = state
        .config
        .load()
        .as_ref()
        .map_or(60, |c| c.snapshot.ondemand_wake_timeout_sec.max(1));
    let deadline = Instant::now() + Duration::from_secs(timeout as u64);
    loop {
        {
            let config = state.config.load_full().ok_or(1u64)?;
            let (route, pool) = config
                .route_with_pool(host, path)
                .filter(|(r, _)| same_policy(original, r))
                .ok_or(1u64)?;
            let mut a = request.0.lock().unwrap();
            if !a.reporting {
                if !route.upstreams.is_empty()
                    && (a.suppressed.is_empty() || route.allocation != a.suppressed)
                {
                    return Ok(pool.clone());
                }
                if !route.wakeable {
                    return Err(1);
                }
                let now = Instant::now();
                if let Some(until) = a.rejected_until.filter(|u| *u > now) {
                    return Err((until - now).as_millis().div_ceil(1000) as u64);
                }
                if a.waking_until.is_none_or(|u| u <= now) && now < deadline {
                    let until = now + Duration::from_secs(timeout as u64);
                    a.waking_until = Some(until);
                    let (state, entry, id) = (
                        state.clone(),
                        request.0.clone(),
                        route.identity.as_ref().unwrap().service_id.clone(),
                    );
                    tokio::spawn(async move {
                        let result = control::wake(&state, &id).await;
                        let mut a = entry.lock().unwrap();
                        if a.waking_until != Some(until) {
                            return;
                        }
                        match result {
                            Ok(r) if r.status == "accepted" => {}
                            Ok(r) if r.status == "ready" => {
                                a.suppressed.clear();
                            }
                            other => {
                                let ms = other.ok().map_or(1000, |r| r.retry_after_ms.max(1));
                                a.rejected_until =
                                    Some(Instant::now() + Duration::from_millis(ms.into()));
                                a.waking_until = None;
                            }
                        }
                        state.services.notify();
                    });
                }
            }
        }
        if tokio::time::timeout_at(deadline.into(), changed.changed())
            .await
            .is_err()
        {
            return Err(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Identity, Route, Snapshot};

    fn snap(wakeable: bool, allocation: &str) -> Snapshot {
        Snapshot {
            routes: vec![Route {
                identity: Some(Identity {
                    service_id: "svc".into(),
                    ..Default::default()
                }),
                wakeable,
                allocation: allocation.into(),
                upstreams: vec!["10.0.0.1:8080".into()],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn quiet_wakeable_route_idles_until_a_request_and_a_new_cell_clears_suppression() {
        let services = Services::default();
        services.apply(&snap(true, "cell-a"));
        let entry = services.entries.load()["svc"].clone();
        assert_eq!(entry.lock().unwrap().allocation, "cell-a");
        assert!(entry.lock().unwrap().idle_since.is_some());

        let request = services.begin("svc").unwrap();
        assert!(entry.lock().unwrap().idle_since.is_none());
        drop(request);
        assert!(entry.lock().unwrap().idle_since.is_some());

        entry.lock().unwrap().suppressed = "cell-a".into();
        services.apply(&snap(true, "cell-b"));
        let activity = entry.lock().unwrap();
        assert_eq!(activity.allocation, "cell-b");
        assert!(activity.suppressed.is_empty());
        assert!(activity.idle_since.is_some());
    }

    #[test]
    fn a_route_that_cannot_wake_is_not_idle_tracked() {
        let services = Services::default();
        services.apply(&snap(false, "cell-a"));
        let entries = services.entries.load();
        let activity = entries["svc"].lock().unwrap();
        assert!(activity.allocation.is_empty());
        assert!(activity.idle_since.is_none());
    }
}
