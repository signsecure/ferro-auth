use super::*;
use better_auth_core::{
    context::current_transaction_context, db::User, record, types::InternalAdapter,
};
use chrono::{Duration, Utc};
pub async fn revoke_unproven_account_access(
    db: &dyn InternalAdapter,
    id: &str,
) -> Result<Option<User>> {
    let lock = format!("revoke-unproven-account-access:{id}");
    let acquired = match db
        .reserve_verification_value(&lock, id, Utc::now() + Duration::seconds(5))
        .await
    {
        Err(Error::BetterAuth(e))
            if e.message
                .contains("requires database-backed verification storage") =>
        {
            true
        }
        other => other?,
    };
    if !acquired {
        for _ in 0..8 {
            let Some(row) = db.find_verification_value(&lock).await? else {
                break;
            };
            if row.expires_at <= Utc::now() {
                db.delete_verification_by_identifier(&lock).await?;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        return db.find_user_by_id(id).await;
    }
    let result = async {
        let user = db.find_user_by_id(id).await?;
        if user.as_ref().is_none_or(|u| u.email_verified) {
            return Ok(user);
        }
        for a in db.find_accounts(id).await? {
            db.delete_account(&a.id).await?
        }
        db.delete_user_sessions(id).await?;
        // Secondary evictions are queued until commit. Check the transaction's
        // own rows instead, including when expired sessions are preserved.
        let sessions_remain = if let Some(tx) =
            current_transaction_context().filter(|ctx| ctx.is_transaction_active())
        {
            let adapter = tx.adapter();
            let factory = (adapter.as_ref() as &dyn std::any::Any).downcast_ref::<AdapterFactory>();
            if factory.is_none_or(|f| f.schema().contains_key("session")) {
                adapter
                    .count(WhereArgs::new(
                        "session",
                        [
                            Where::eq("userId", id),
                            Where::new("expiresAt", Operator::Gt, Utc::now()),
                        ],
                    ))
                    .await?
                    > 0
            } else {
                false
            }
        } else {
            !db.list_sessions(id, true).await?.is_empty()
        };
        if !db.find_accounts(id).await?.is_empty() || sessions_remain {
            return Err(Error::msg("Account cleanup was vetoed or incomplete"));
        }
        Ok(Some(
            db.update_user(id, record! {"emailVerified"=>true}).await?,
        ))
    }
    .await;
    let _ = db.delete_verification_by_identifier(&lock).await;
    result
}
