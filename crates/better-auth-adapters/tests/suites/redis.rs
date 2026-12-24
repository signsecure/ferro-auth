use async_trait::async_trait;
use better_auth_adapters::*;
use better_auth_core::error::{Error, Result};
use std::sync::{Arc, Mutex};
use tokio::time::{Duration, advance};

#[derive(Default)]
struct Mock {
    store: MemorySecondaryStorage,
    calls: Mutex<Vec<String>>,
    failure: Option<&'static str>,
    pages: Vec<Vec<String>>,
}
impl Mock {
    fn push(&self, s: String) {
        self.calls.lock().unwrap().push(s)
    }
    fn log(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
    fn client(self: &Arc<Self>, prefix: Option<&str>) -> RedisSecondaryStorage {
        RedisSecondaryStorage::new(RedisStorageConfig {
            client: self.clone(),
            key_prefix: prefix.map(Into::into),
        })
    }
}
#[async_trait]
impl RedisClient for Mock {
    async fn get(&self, k: &str) -> Result<Option<String>> {
        self.store.get(k).await
    }
    async fn set(&self, k: &str, v: &str, t: Option<u64>) -> Result<()> {
        self.push(format!("set {k} {t:?}"));
        self.store.set(k, v, t).await
    }
    async fn getdel(&self, k: &str) -> Result<Option<String>> {
        self.push(format!("getdel {k}"));
        if let Some(e) = self.failure {
            return Err(Error::msg(e));
        }
        self.store.get_and_delete(k).await
    }
    async fn del(&self, keys: &[String]) -> Result<()> {
        assert!(!keys.is_empty());
        self.push(format!("del {}", keys.join(",")));
        for k in keys {
            self.store.delete(k).await?
        }
        Ok(())
    }
    async fn scan(&self, cursor: u64, pattern: &str, count: u64) -> Result<(u64, Vec<String>)> {
        self.push(format!("scan {cursor} {pattern} {count}"));
        if self.failure == Some("scan") && cursor == 1 {
            return Err(Error::msg("scan"));
        }
        Ok((
            if cursor + 1 < self.pages.len() as u64 {
                cursor + 1
            } else {
                0
            },
            self.pages.get(cursor as usize).cloned().unwrap_or_default(),
        ))
    }
    async fn eval(&self, script: &str, k: &str, t: Option<u64>) -> Result<Option<String>> {
        self.push(format!("eval {k}"));
        if let Some(t) = t {
            assert!(
                script.contains("INCR") && script.contains("if v==1") && script.contains("EXPIRE")
            );
            Ok(Some(self.store.increment(k, t).await?.to_string()))
        } else {
            assert!(script.contains("GET") && script.contains("DEL"));
            self.store.get_and_delete(k).await
        }
    }
}
#[tokio::test]
async fn getdel_supported() {
    let m = Arc::new(Mock::default());
    let r = m.client(None);
    r.set("x", "v", None).await.unwrap();
    assert_eq!(r.get_and_delete("x").await.unwrap().as_deref(), Some("v"));
    assert_eq!(m.log()[1], "getdel better-auth:x");
    assert_eq!(r.get("x").await.unwrap(), None)
}
#[tokio::test]
async fn remember_lua_fallback() {
    let m = Arc::new(Mock {
        failure: Some("ERR Unknown Command GETDEL"),
        ..Default::default()
    });
    let r = m.client(Some("t:"));
    r.set("x", "v", Some(1)).await.unwrap();
    assert!(r.get_and_delete("x").await.unwrap().is_some());
    assert!(r.get_and_delete("x").await.unwrap().is_none());
    assert_eq!(&m.log()[1..], ["getdel t:x", "eval t:x", "eval t:x"])
}
#[tokio::test]
async fn rethrow_getdel() {
    let m = Arc::new(Mock {
        failure: Some("connection failure"),
        ..Default::default()
    });
    assert!(m.client(None).get_and_delete("x").await.is_err());
    assert_eq!(m.log().len(), 1);
}
#[tokio::test]
async fn atomic_increment() {
    let m = Arc::new(Mock::default());
    let r = m.client(None);
    assert_eq!(r.increment("n", 5).await.unwrap(), 1);
    assert_eq!(r.increment("n", 5).await.unwrap(), 2);
    assert_eq!(m.log(), ["eval better-auth:n", "eval better-auth:n"])
}
fn paged(failure: Option<&'static str>) -> Arc<Mock> {
    Arc::new(Mock {
        failure,
        pages: vec![
            vec!["p:a".into(), "p:b".into()],
            vec![],
            vec!["p:b".into(), "p:c".into(), "other".into()],
        ],
        ..Default::default()
    })
}
#[tokio::test]
async fn clear_pages() {
    let m = paged(None);
    m.client(Some("p:")).clear().await.unwrap();
    assert_eq!(
        m.log(),
        [
            "scan 0 p:* 100",
            "del p:a,p:b",
            "scan 1 p:* 100",
            "scan 2 p:* 100",
            "del p:b,p:c"
        ]
    )
}
#[tokio::test]
async fn empty_no_del() {
    let m = Arc::new(Mock::default());
    m.client(None).clear().await.unwrap();
    assert_eq!(m.log(), ["scan 0 better-auth:* 100"])
}
#[tokio::test]
async fn midway_failure() {
    let m = paged(Some("scan"));
    assert!(m.client(Some("p:")).clear().await.is_err());
    assert_eq!(m.log(), ["scan 0 p:* 100", "del p:a,p:b", "scan 1 p:* 100"])
}
#[tokio::test]
async fn dedup_scan() {
    let m = paged(None);
    assert_eq!(
        m.client(Some("p:")).list_keys().await.unwrap(),
        ["a", "b", "c"]
    )
}
#[tokio::test]
async fn glob_prefix() {
    let m = Arc::new(Mock::default());
    m.client(Some("p*?[]\\")).clear().await.unwrap();
    assert_eq!(m.log(), [r"scan 0 p\*\?\[\]\\* 100"])
}
#[tokio::test(start_paused = true)]
async fn fixed_expiration() {
    let m = Arc::new(Mock::default());
    let r = m.client(None);
    assert_eq!(r.increment("n", 5).await.unwrap(), 1);
    advance(Duration::from_secs(4)).await;
    assert_eq!(r.increment("n", 50).await.unwrap(), 2);
    advance(Duration::from_secs(1)).await;
    assert_eq!(r.increment("n", 5).await.unwrap(), 1)
}
#[tokio::test]
async fn invalid_increment_ttl() {
    let m = Arc::new(Mock::default());
    assert!(m.client(None).increment("k", 0).await.is_err());
    assert!(m.log().is_empty());
}
#[tokio::test(start_paused = true)]
async fn ttl_set_delete() {
    let m = Arc::new(Mock::default());
    let r = m.client(Some(""));
    r.set("x", "y", Some(5)).await.unwrap();
    r.set("z", "u", Some(0)).await.unwrap();
    advance(Duration::from_secs(6)).await;
    assert_eq!(r.get("x").await.unwrap(), None);
    assert_eq!(r.get("z").await.unwrap().as_deref(), Some("u"));
    r.delete("z").await.unwrap();
    assert!(m.store.list_keys().is_empty())
}
