use super::*;
use crate::internal_adapter::{ActionKind::*, stamped, ttl};
use crate::verification_token_storage::{get_storage_option, process_identifier};
use better_auth_core::{
    context::{current_transaction_context, run_with_transaction},
    db::{Verification, from_record, is_unique_violation, to_record},
    error::BetterAuthError,
    record,
};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;

fn text<'a>(row: &'a DbRecord, k: &str) -> Result<&'a str> {
    row.get(k)
        .and_then(DbValue::as_str)
        .ok_or_else(|| Error::msg(format!("Missing {k}")))
}
fn in_transaction() -> bool {
    current_transaction_context().is_some_and(|ctx| ctx.is_transaction_active())
}
impl InternalAdapterImpl {
    fn db_values(&self) -> bool {
        self.cache.is_none() || self.options.verification.store_in_database == Some(true)
    }
    async fn stored(&self, id: &str) -> Result<String> {
        process_identifier(
            id,
            get_storage_option(id, self.options.verification.store_identifier.as_ref()),
        )
        .await
    }
    async fn candidates(&self, id: &str) -> Result<Vec<String>> {
        let key = self.stored(id).await?;
        Ok(if key == id {
            vec![key]
        } else {
            vec![key, id.into()]
        })
    }
    fn decode(&self, mut v: Verification) -> Result<Verification> {
        v.value = self.tokens.load(&v.value)?;
        Ok(v)
    }
    fn protect(&self, data: &mut DbRecord) -> Result<()> {
        if let Some(DbValue::String(s)) = data.get_mut("value") {
            *s = self.tokens.store(s)?
        }
        Ok(())
    }
    async fn publish(&self, v: &Verification) -> Result<()> {
        if let Some(cache) = &self.cache {
            let key = format!("verification:{}", v.identifier);
            let seconds = ttl(v.expires_at);
            if seconds > 0 {
                cache
                    .set(&key, &serde_json::to_string(v)?, Some(seconds))
                    .await?
            } else {
                cache.delete(&key).await?
            }
        }
        Ok(())
    }
    async fn latest(&self, id: &str) -> Result<Option<DbRecord>> {
        let mut args = FindManyArgs::new("verification", [Where::eq("identifier", id)]);
        args.sort_by = Some(SortBy {
            field: "createdAt".into(),
            direction: SortDirection::Desc,
        });
        args.limit = Some(1);
        Ok(self.db().find_many(args).await?.pop())
    }
    pub(crate) async fn create_value(&self, data: DbRecord) -> Result<Option<Verification>> {
        self.write_value(data, false).await
    }
    async fn write_value(
        &self,
        mut data: DbRecord,
        restoring: bool,
    ) -> Result<Option<Verification>> {
        let id = self.stored(text(&data, "identifier")?).await?;
        data.insert("identifier".into(), id.into());
        let digest = if restoring {
            data.get("value")
                .and_then(DbValue::as_str)
                .filter(|v| self.tokens.is_stored_hash(v))
                .map(str::to_owned)
        } else {
            None
        };
        let Some(mut row) = self.before("verification", Create, stamped(data)).await? else {
            return Ok(None);
        };
        // Consumed hashes cannot be decoded. Restore the exact digest, but
        // still protect any new value supplied by a create hook.
        if digest.is_none() || row.get("value").and_then(DbValue::as_str) != digest.as_deref() {
            self.protect(&mut row)?;
        }
        if self.db_values() {
            row = self.insert("verification", row).await?
        } else {
            row.entry("id".into())
                .or_insert_with(|| self.generate("verification").into());
        }
        let v: Verification = from_record(row.clone())?;
        self.publish(&v).await?;
        self.after("verification", Create, &row).await?;
        self.decode(v).map(Some)
    }
    pub(crate) async fn find_value(&self, id: &str) -> Result<Option<Verification>> {
        let keys = self.candidates(id).await?;
        if let Some(cache) = &self.cache {
            for k in &keys {
                if let Some(v) = cache
                    .get(&format!("verification:{k}"))
                    .await?
                    .and_then(|s| serde_json::from_str(&s).ok())
                {
                    return self.decode(v).map(Some);
                }
            }
        }
        if !self.db_values() {
            return Ok(None);
        }
        let mut found = None;
        for k in keys {
            if let Some(row) = self.latest(&k).await? {
                found = Some(from_record::<Verification>(row)?);
                break;
            }
        }
        if self.options.verification.disable_cleanup != Some(true) {
            let now = Utc::now();
            let ms = now.timestamp_millis();
            let sweep = self
                .cleanup
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                    (next <= ms).then_some(ms + 60000)
                })
                .is_ok();
            let mut ws = vec![Where::new("expiresAt", Operator::Lt, now)];
            if sweep {
                self.remove("verification", ws).await?
            } else if let Some(v) = &found
                && v.expires_at < now
            {
                ws.push(Where::eq("identifier", &v.identifier));
                self.remove("verification", ws).await?
            }
        }
        found.map(|v| self.decode(v)).transpose()
    }
    pub(crate) async fn delete_value(&self, id: &str) -> Result<()> {
        let k = self.stored(id).await?;
        if let Some(cache) = &self.cache {
            cache.delete(&format!("verification:{k}")).await?;
        }
        if self.db_values() {
            self.remove("verification", vec![Where::eq("identifier", &k)])
                .await?;
        }
        Ok(())
    }
    pub(crate) async fn consume_value(&self, id: &str) -> Result<Option<Verification>> {
        let keys = self.candidates(id).await?;
        for k in &keys {
            let value = if self.db_values() {
                // Worker requests cannot wait on another request's pending I/O.
                let _guard = if self.workerd || in_transaction() {
                    None
                } else {
                    Some(self.lock(&format!("verification:{k}")).lock_owned().await)
                };
                run_with_transaction(&self.adapter, || async {
                    let Some(row) = self.latest(k).await? else {
                        return Ok(None);
                    };
                    if self
                        .before("verification", Delete, row.clone())
                        .await?
                        .is_none()
                    {
                        return Ok(None);
                    }
                    let latest: Verification = from_record(row)?;
                    self.db()
                        .delete_many(WhereArgs::new(
                            "verification",
                            [
                                Where::eq("identifier", k),
                                Where::new("id", Operator::Ne, &latest.id),
                                Where::new("createdAt", Operator::Lte, latest.created_at),
                            ],
                        ))
                        .await?;
                    let Some(taken) = self
                        .db()
                        .consume_one(WhereArgs::new("verification", [Where::eq("id", latest.id)]))
                        .await?
                    else {
                        return Ok(None);
                    };
                    self.after("verification", Delete, &taken).await?;
                    Ok(Some(from_record::<Verification>(taken)?))
                })
                .await?
            } else if let Some(cache) = &self.cache {
                let key = format!("verification:{k}");
                cache
                    .get_and_delete(&key)
                    .await?
                    .and_then(|s| serde_json::from_str::<Verification>(&s).ok())
            } else {
                None
            };
            if let Some(v) = value {
                if let Some(cache) = &self.cache {
                    for candidate in &keys {
                        if self.db_values() || candidate != k {
                            cache.delete(&format!("verification:{candidate}")).await?
                        }
                    }
                }
                return if v.expires_at <= Utc::now() {
                    Ok(None)
                } else {
                    self.decode(v).map(Some)
                };
            }
        }
        Ok(None)
    }
    pub(crate) async fn reserve_value(
        &self,
        id: &str,
        value: &str,
        expires: DateTime<Utc>,
    ) -> Result<bool> {
        if !self.db_values() {
            return Err(BetterAuthError::new("reserveVerificationValue requires database-backed verification storage. Set verification.storeInDatabase to true for flows that reserve verification values.").into());
        }
        let key = self.stored(id).await?;
        let mut row = stamped(
            record! {"identifier"=>&key,"value"=>self.tokens.store(value)?,"expiresAt"=>expires},
        );
        if matches!(
            self.options.advanced.database.generate_id,
            Some(GenerateId::Serial)
        ) {
            // A digest cannot be inserted into an auto-increment column.
            // SQLite holds a write transaction across the check and insert.
            let _guard = if in_transaction() {
                None
            } else {
                Some(self.lock(&format!("reserve:{key}")).lock_owned().await)
            };
            let created = run_with_transaction(&self.adapter, || async {
                if self.latest(&key).await?.is_some() {
                    return Ok(None);
                }
                self.insert("verification", row.clone()).await.map(Some)
            })
            .await?;
            if let Some(created) = created {
                self.publish(&from_record(created)?).await?;
                return Ok(true);
            }
            return Ok(false);
        }
        let pk = encode_deterministic_id(
            &Sha256::digest(format!("reserve:{id}")),
            &self.options,
            Some((self.adapter.as_ref(), "verification")),
        );
        row.insert("id".into(), pk.clone().into());
        match self.insert("verification", row).await {
            Ok(row) => {
                self.publish(&from_record(row)?).await?;
                Ok(true)
            }
            Err(e) => {
                if self
                    .db()
                    .find_one(FindOneArgs::new("verification", [Where::eq("id", pk)]))
                    .await?
                    .is_some()
                {
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        }
    }
    pub(crate) async fn update_value(
        &self,
        id: &str,
        data: DbRecord,
    ) -> Result<Option<Verification>> {
        let key = self.stored(id).await?;
        let Some(mut update) = self.before("verification", Update, data).await? else {
            return Ok(None);
        };
        self.protect(&mut update)?;
        let row = if self.db_values() {
            let Some(row) = self
                .db()
                .update(UpdateArgs::new(
                    "verification",
                    [Where::eq("identifier", key)],
                    update,
                ))
                .await?
            else {
                return Ok(None);
            };
            row
        } else {
            let Some(cache) = &self.cache else {
                return Ok(None);
            };
            let Some(v) = cache
                .get(&format!("verification:{key}"))
                .await?
                .and_then(|s| serde_json::from_str::<Verification>(&s).ok())
            else {
                return Ok(None);
            };
            let mut row = to_record(&v)?;
            row.extend(update);
            row
        };
        let v = from_record(row.clone())?;
        let result = self.publish(&v).await;
        self.after("verification", Update, &row).await?;
        result?;
        self.decode(v).map(Some)
    }
}
pub async fn create_or_find_verification(
    db: &InternalAdapterImpl,
    data: DbRecord,
) -> Result<Option<Verification>> {
    write_or_find(db, data, false).await
}
async fn write_or_find(
    db: &InternalAdapterImpl,
    mut data: DbRecord,
    restoring: bool,
) -> Result<Option<Verification>> {
    let id = text(&data, "identifier")?.to_owned();
    if db.db_values()
        && matches!(
            db.options.advanced.database.generate_id,
            None | Some(GenerateId::Uuid)
        )
    {
        let stored = db.stored(&id).await?;
        let digest = Sha256::digest(format!("verification:{stored}"));
        let pk = encode_deterministic_id(
            &digest[..24],
            &db.options,
            Some((db.adapter.as_ref(), "verification")),
        );
        data.insert("id".into(), pk.into());
    }
    match db.write_value(data, restoring).await {
        Err(e) if is_unique_violation(&e) => db.find_value(&id).await?.map(Some).ok_or(e),
        result => result,
    }
}
/// Restore a consumed value using its original lookup identifier. With
/// hashed token storage the consumed value is already a digest.
pub async fn restore_verification(
    db: &InternalAdapterImpl,
    data: DbRecord,
) -> Result<Option<Verification>> {
    let id = text(&data, "identifier")?;
    if let Some(v) = db.find_value(id).await?
        && v.identifier == db.stored(id).await?
        && v.expires_at > Utc::now()
    {
        return Ok(Some(v));
    }
    write_or_find(db, data, true).await
}
