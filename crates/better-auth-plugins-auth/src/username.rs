use crate::common::*;
better_auth_core::define_error_codes! { pub struct UsernameErrorCodes; pub const USERNAME_ERROR_CODES; {
    INVALID_USERNAME_OR_PASSWORD: "Invalid username or password",
    EMAIL_NOT_VERIFIED: "Email not verified",
    UNEXPECTED_ERROR: "Unexpected error",
    USERNAME_IS_ALREADY_TAKEN: "Username is already taken. Please try another.",
    USERNAME_TOO_SHORT: "Username is too short",
    USERNAME_TOO_LONG: "Username is too long",
    INVALID_USERNAME: "Username is invalid",
    INVALID_DISPLAY_USERNAME: "Display username is invalid",
    USERNAME_IS_IMMUTABLE: "Username cannot be updated",
}}
use USERNAME_ERROR_CODES as E;

pub type Normalizer = Arc<dyn Fn(&str) -> String + Send + Sync>;
#[derive(Clone)]
pub struct UsernamePlugin {
    pub min_username_length: usize,
    pub max_username_length: usize,
    pub username_validator: Option<AsyncCallback<String, bool>>,
    pub display_username_validator: Option<AsyncCallback<String, bool>>,
    pub username_normalization: Normalizer,
    pub display_username_normalization: Normalizer,
    pub validate_after_normalization: bool,
    pub validate_display_after_normalization: bool,
    pub immutable_username: bool,
    pub display_username: bool,
}
impl Default for UsernamePlugin {
    fn default() -> Self {
        Self {
            min_username_length: 3,
            max_username_length: 30,
            username_validator: None,
            display_username_validator: None,
            username_normalization: Arc::new(str::to_lowercase),
            display_username_normalization: Arc::new(str::to_owned),
            validate_after_normalization: false,
            validate_display_after_normalization: false,
            immutable_username: false,
            display_username: true,
        }
    }
}
impl UsernamePlugin {
    async fn validate(&self, name: &str, status: Status) -> Result<()> {
        let name = if self.validate_after_normalization {
            (self.username_normalization)(name)
        } else {
            name.into()
        };
        let len = name.encode_utf16().count();
        if len < self.min_username_length {
            return Err(fail(status, E.USERNAME_TOO_SHORT));
        }
        if len > self.max_username_length {
            return Err(fail(status, E.USERNAME_TOO_LONG));
        }
        let valid = match &self.username_validator {
            Some(f) => f(name).await?,
            None => name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.')),
        };
        if !valid {
            return Err(fail(status, E.INVALID_USERNAME));
        }
        Ok(())
    }
    async fn display(&self, name: &str) -> Result<()> {
        if self.display_username
            && let Some(f) = &self.display_username_validator
        {
            let value = if self.validate_display_after_normalization {
                (self.display_username_normalization)(name)
            } else {
                name.into()
            };
            if !f(value).await? {
                return Err(bad(E.INVALID_DISPLAY_USERNAME));
            }
        }
        Ok(())
    }
    async fn before(self, c: Hook) -> Result<Outcome> {
        let create = c.path == "/sign-up/email";
        let mut body = c.body.clone();
        if let Some(display) = c.body["displayUsername"].as_str() {
            self.display(display).await?;
            if create
                && c.body.get("username").is_none()
                && self.validate(display, Status::BAD_REQUEST).await.is_ok()
            {
                body["username"] = display.into()
            }
        }
        if let Some(name) = body["username"].as_str() {
            self.validate(name, Status::BAD_REQUEST).await?;
            if create {
                if find_user(&c, "username", &(self.username_normalization)(name))
                    .await?
                    .is_some()
                {
                    return Err(bad(E.USERNAME_IS_ALREADY_TAKEN));
                }
                if self.display_username
                    && c.body["displayUsername"].as_str().is_none_or(str::is_empty)
                {
                    body["displayUsername"] = name.into()
                }
            }
        }
        Ok(Outcome::Patch(Box::new(EndpointContextPatch {
            body: Some(body),
            ..Default::default()
        })))
    }
    fn database_hook(
        &self,
        create: bool,
        adapter: Arc<dyn better_auth_core::db::DbAdapter>,
    ) -> AsyncCallback<HookData, HookDecision> {
        let p = self.clone();
        AsyncCallback::from_async(move |h: HookData| {
            let p = p.clone();
            let adapter = adapter.clone();
            async move {
                let mut changes = DbRecord::new();
                let ctx = h.context.as_ref();
                let path = ctx.map(|c| c.path.as_str());
                let check = !matches!(path, Some("/sign-up/email" | "/update-user"));
                let username = h.data.get("username");
                let name = username.and_then(DbValue::as_str);
                if check && let Some(name) = name {
                    p.validate(name, Status::BAD_REQUEST).await?
                }
                let normalized = name.map(|name| (p.username_normalization)(name));
                let session = ctx.and_then(|c| c.session());
                if username.is_some()
                    && p.immutable_username
                    && path == Some("/update-user")
                    && let Some(old) = session
                        .as_ref()
                        .and_then(|s| s.user.additional_fields.get("username"))
                        .and_then(Value::as_str)
                    && !old.is_empty()
                    && Some(old) != normalized.as_deref()
                {
                    return Err(bad(E.USERNAME_IS_IMMUTABLE));
                }
                if let (Some(name), Some(normalized)) = (name, normalized) {
                    if !create || check {
                        let target = if create {
                            None
                        } else if path == Some("/admin/update-user") {
                            ctx.and_then(|c| c.body["userId"].as_str())
                        } else {
                            session
                                .as_ref()
                                .map(|s| s.user.id.as_str())
                                .or_else(|| h.data.get("id").and_then(DbValue::as_str))
                        };
                        let db = better_auth_core::context::current_adapter(&adapter);
                        if let Some(row) = db
                            .find_one(FindOneArgs::new(
                                "user",
                                [Where::eq("username", &normalized)],
                            ))
                            .await?
                            && row.get("id").and_then(DbValue::as_str) != target
                        {
                            return Err(bad(E.USERNAME_IS_ALREADY_TAKEN));
                        }
                    }
                    changes.insert("username".into(), normalized.into());
                    if create && p.display_username {
                        changes.insert("displayUsername".into(), name.into());
                    }
                }
                if p.display_username
                    && let Some(v) = h.data.get("displayUsername").and_then(DbValue::as_str)
                {
                    if check {
                        p.display(v).await?
                    }
                    changes.insert(
                        "displayUsername".into(),
                        (p.display_username_normalization)(v).into(),
                    );
                }
                Ok(HookDecision::Replace(changes))
            }
        })
    }
    async fn sign_in(self, c: Shared) -> Result<Value> {
        let (name, pw) = (field(&c, "username")?, field(&c, "password")?);
        let reject = || fail(Status::UNAUTHORIZED, E.INVALID_USERNAME_OR_PASSWORD);
        if name.is_empty() || pw.is_empty() {
            return Err(reject());
        }
        self.validate(name, Status::UNPROCESSABLE_ENTITY).await?;
        password::assert_password_not_too_long(&c, pw)?;
        let Some(user) = find_user(&c, "username", &(self.username_normalization)(name)).await?
        else {
            password::hash_password(&c.context, pw).await?;
            return Err(reject());
        };
        if !password::validate_password(&c, &user.id, pw).await? {
            return Err(reject());
        }
        let opts = &c.context.options;
        if opts.email_and_password.require_email_verification == Some(true) && !user.email_verified
        {
            if opts.email_verification.send_on_sign_in == Some(true)
                && opts.email_verification.send_verification_email.is_some()
            {
                better_auth::api::routes::email_verification::send_verification_email_to(&c, user)
                    .await?
            }
            return Err(fail(Status::FORBIDDEN, E.EMAIL_NOT_VERIFIED));
        }
        let url = c.body["callbackURL"].as_str().filter(|s| !s.is_empty());
        if let Some(url) = url {
            c.set_header(http::header::LOCATION, url.parse().map_err(Error::other)?);
        }
        let s = issue(&c, user, c.body["rememberMe"] == false).await?;
        let mut out = signed_in(&c, &s)?;
        out["redirect"] = url.is_some().into();
        if let Some(url) = url {
            out["url"] = url.into()
        }
        Ok(out)
    }
}
#[async_trait::async_trait]
impl Plugin for UsernamePlugin {
    fn id(&self) -> &str {
        "username"
    }
    fn error_codes(&self) -> &[RawError] {
        UsernameErrorCodes::ALL
    }
    fn schema(&self) -> Option<Schema> {
        let mut table = Table::new([(
            "username",
            Field::string()
                .required(false)
                .unique()
                .sortable()
                .returned(true),
        )]);
        if self.display_username {
            table
                .fields
                .insert("displayUsername".into(), Field::string().required(false));
        }
        Some(Schema::from([("user".into(), table)]))
    }
    async fn init(&self, c: &AuthContext) -> Result<PluginInit> {
        let mut hooks = DatabaseHooks::default();
        hooks.user.create.before = Some(self.database_hook(true, c.adapter.clone()));
        hooks.user.update.before = Some(self.database_hook(false, c.adapter.clone()));
        Ok(PluginInit {
            options: Some(PartialBetterAuthOptions {
                database_hooks: Some(hooks),
                ..Default::default()
            }),
            ..Default::default()
        })
    }
    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            before: vec![hook(
                self,
                &["/sign-up/email", "/update-user"],
                Self::before,
            )],
            ..Default::default()
        }
    }
    fn endpoints(&self) -> Routes {
        let mut sign_in = route(self, "/sign-in/username", Self::sign_in);
        sign_in
            .middlewares
            .push(better_auth::api::middlewares::origin_check(|c| {
                c.body["callbackURL"]
                    .as_str()
                    .map(str::to_owned)
                    .into_iter()
                    .collect()
            }));
        Routes::from([
            ("signInUsername".into(), sign_in),
            (
                "isUsernameAvailable".into(),
                route(self, "/is-username-available", |p, c| async move {
                    let name = field(&c, "username")?;
                    if name.is_empty() {
                        return Err(fail(Status::UNPROCESSABLE_ENTITY, E.INVALID_USERNAME));
                    }
                    p.validate(name, Status::UNPROCESSABLE_ENTITY).await?;
                    Ok(
                        json!({"available":find_user(&c,"username",&(p.username_normalization)(name)).await?.is_none()}),
                    )
                }),
            ),
        ])
    }
}
