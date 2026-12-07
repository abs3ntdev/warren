//! In-flight request coalescing ("singleflight").
//!
//! The first caller for a key spawns the work; concurrent callers for the same
//! key await the same shared result. The work runs in its own task so a caller
//! that goes away (client timeout) never cancels it for the others, and the
//! entry is removed from the map when the work finishes.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use futures::FutureExt;
use futures::future::{BoxFuture, Shared};

type Flight<V> = Shared<BoxFuture<'static, V>>;

pub struct Group<K, V: Clone> {
    map: Arc<Mutex<HashMap<K, Flight<V>>>>,
}

impl<K, V: Clone> Default for Group<K, V> {
    fn default() -> Self {
        Self {
            map: Arc::default(),
        }
    }
}

struct RemoveOnDrop<K: Eq + Hash, V: Clone> {
    map: Arc<Mutex<HashMap<K, Flight<V>>>>,
    key: Option<K>,
}

impl<K: Eq + Hash, V: Clone> Drop for RemoveOnDrop<K, V> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        }
    }
}

impl<K, V> Group<K, V>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// True when work for `key` is currently running.
    pub fn in_flight(&self, key: &K) -> bool {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(key)
    }

    /// Run `make()` for `key` unless already running; returns the result and
    /// whether this caller joined an existing flight (`true`) or led it.
    /// `make` is only invoked by the leader. Must be called inside a tokio runtime.
    pub async fn run<F, Fut>(&self, key: K, make: F) -> (V, bool)
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V> + Send + 'static,
    {
        let (flight, joined) = {
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(f) = map.get(&key) {
                (f.clone(), true)
            } else {
                let work = make();
                let guard = RemoveOnDrop {
                    map: self.map.clone(),
                    key: Some(key.clone()),
                };
                let handle = tokio::spawn(async move {
                    let _guard = guard;
                    work.await
                });
                let fut: BoxFuture<'static, V> = async move {
                    match handle.await {
                        Ok(v) => v,
                        Err(e) => {
                            if e.is_panic() {
                                std::panic::resume_unwind(e.into_panic());
                            }
                            panic!("singleflight leader task cancelled: {e}");
                        }
                    }
                }
                .boxed();
                let shared = fut.shared();
                map.insert(key, shared.clone());
                (shared, false)
            }
        };
        (flight.await, joined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn coalesces_and_cleans_up() {
        let g: Arc<Group<&'static str, Result<u32, Arc<str>>>> = Arc::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let tasks: Vec<_> = (0..50)
            .map(|_| {
                let (g, calls) = (g.clone(), calls.clone());
                tokio::spawn(async move {
                    g.run("k", move || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        Err::<u32, _>(Arc::from("boom"))
                    })
                    .await
                })
            })
            .collect();
        let mut joined = 0;
        for t in tasks {
            let (v, j) = t.await.unwrap();
            assert_eq!(v.unwrap_err().as_ref(), "boom");
            joined += j as usize;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(joined, 49);
        assert!(!g.in_flight(&"k"));
    }

    #[tokio::test]
    async fn leader_panic_cleans_up_key_for_subsequent_callers() {
        let g: Arc<Group<&'static str, u32>> = Arc::default();
        let g1 = g.clone();
        let panicked = tokio::spawn(async move {
            g1.run("k", || async move {
                panic!("simulated leader panic");
            })
            .await
        })
        .await;
        assert!(panicked.unwrap_err().is_panic());
        assert!(!g.in_flight(&"k"), "panicked leader must not poison key");
        let (val, joined) = g.run("k", || async { 42 }).await;
        assert_eq!((val, joined), (42, false));
        assert!(!g.in_flight(&"k"));
    }
}
