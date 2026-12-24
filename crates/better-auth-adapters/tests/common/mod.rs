use better_auth_adapters::*;
use better_auth_core::{db::adapter::*, db::*, record, types::*};
use chrono::{Duration, Utc};
use std::sync::Arc;

pub struct Schema(pub BetterAuthPluginDBSchema);
impl Plugin for Schema {
    fn id(&self) -> &str {
        "test-model"
    }
    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(self.0.clone())
    }
}
pub fn config() -> BetterAuthOptions {
    let widget = PluginTableSchema::new([
        ("name", DBFieldAttribute::string().required(false)),
        ("tag", DBFieldAttribute::string().required(false)),
        ("count", DBFieldAttribute::number().required(false)),
        ("remaining", DBFieldAttribute::number().required(false)),
    ]);
    BetterAuthOptions {
        plugins: vec![Arc::new(Schema(BetterAuthPluginDBSchema::from([(
            "widget".into(),
            widget,
        )])))],
        ..Default::default()
    }
}
pub fn memory(o: BetterAuthOptions) -> Arc<AdapterFactory> {
    MemoryDb::default().adapter(o).unwrap()
}
pub fn internal(o: BetterAuthOptions) -> InternalAdapterImpl {
    InternalAdapterImpl::new(memory(o.clone()), o)
}
pub fn source() -> UserProvisioningSource {
    UserProvisioningSource {
        method: ValidateUserInfoMethod::EmailPassword,
        oauth: None,
        sso: None,
    }
}
pub async fn user(db: &InternalAdapterImpl) -> User {
    db.create_user(
        record! {"id"=>"ada","email"=>"ADA@example.com","name"=>"Ada"},
        source(),
    )
    .await
    .unwrap()
}
pub fn verification(id: &str, v: &str) -> DbRecord {
    record! {"identifier"=>id,"value"=>v,"expiresAt"=>Utc::now()+Duration::minutes(2)}
}
pub async fn seed(a: &dyn DbAdapter, id: &str, n: i64) -> DbRecord {
    let mut args = CreateArgs::new("widget", record! {"id"=>id,"name"=>id,"count"=>n});
    args.force_allow_id = true;
    a.create(args).await.unwrap()
}
pub fn by(id: &str) -> Vec<Where> {
    vec![Where::eq("id", id)]
}
pub async fn row(a: &dyn DbAdapter, id: &str) -> DbRecord {
    a.find_one(FindOneArgs::new("widget", by(id)))
        .await
        .unwrap()
        .unwrap()
}
pub async fn count(a: &dyn DbAdapter) -> u64 {
    a.count(WhereArgs::new("widget", [])).await.unwrap()
}
