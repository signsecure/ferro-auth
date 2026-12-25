//! Explicit pairing of an SSO registration and a directory.
use super::*;
use better_auth_sso::{UserHooks, provider_reference};

/// Pin both the provider record and its authentication configuration. A
/// provider id alone is reusable and does not prove ownership of a directory.
pub struct ScimSsoLink {
    pub reference: Value,
    pub connection_id: String,
    pub provisioning_domain_id: String,
}
#[async_trait]
impl UserHooks for ScimSsoLink {
    async fn resolve_user(
        &self,
        ctx: &AuthEndpointContext,
        provider: &Value,
        claims: &Value,
    ) -> Result<Option<String>> {
        let denied = || fail(403, "", "SSO user resolution failed");
        if self.reference != provider_reference(provider) {
            return Err(denied());
        }
        let cid = &self.connection_id;
        let db = current_adapter(&ctx.context.adapter);
        let guard = [
            Where::eq("connectionId", cid.clone()),
            Where::eq("provisioningDomainId", self.provisioning_domain_id.clone()),
            Where::eq("active", true),
        ];
        if db
            .update_many(UpdateArgs::new(
                "scimConnection",
                guard.clone(),
                record(json!({"active":true})),
            ))
            .await?
            != 1
        {
            return Err(denied());
        }
        let mut pred = guard.to_vec();
        pred.push(Where::eq(
            "externalIdKey",
            scoped_key(&["scim-user-external-id", cid, text(claims, "sub")?]),
        ));
        let row = value(
            db.find_one(FindOneArgs::new("scimUser", pred))
                .await?
                .ok_or_else(denied)?,
        );
        Ok(Some(text(&row, "userId")?.to_owned()))
    }
    async fn before_mutation(
        &self,
        _ctx: &AuthEndpointContext,
        p: &Value,
        replacement: Option<&Value>,
    ) -> Result<()> {
        if provider_reference(p) == self.reference
            && replacement.is_none_or(|v| provider_reference(v) != self.reference)
        {
            return Err(concurrent());
        }
        Ok(())
    }
}
