use super::*;

fn run_admin(plugins: Value) -> (tempfile::TempDir, Output) {
    let d = tempdir().unwrap();
    config(d.path(), json!({"plugins":plugins,"database":"admin.db"}));
    success(d.path(), &["migrate", "--yes"]);
    let out = cli(
        d.path(),
        &[
            "create-admin",
            "--email",
            "ADMIN@example.com",
            "--password",
            "test-password",
        ],
    );
    (d, out)
}
#[test]
fn requires_plugin() {
    let (_, o) = run_admin(json!([]));
    assert!(!o.status.success())
}
#[tokio::test]
async fn create_credentials() {
    let (d, o) = run_admin(json!(["admin"]));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let db = better_auth_adapters::SqliteAdapter::open(d.path().join("admin.db")).unwrap();
    use better_auth_core::types::InternalAdapter;
    let opts = std::sync::Arc::new(get_config(d.path(), None).unwrap().unwrap().auth);
    let internal_adapter =
        better_auth_adapters::InternalAdapterImpl::new(db.adapter(opts.clone()).unwrap(), opts);
    let user = internal_adapter
        .find_user_by_email("admin@example.com", false)
        .await
        .unwrap()
        .unwrap()
        .user;
    let account = internal_adapter
        .find_credential_account(&user.id)
        .await
        .unwrap();
    assert!(account.is_some());
    let account = account.unwrap();
    assert_eq!(account.account_id, user.id);
    assert_eq!(account.provider_id, "credential");
    db.with_connection(|c|{
        let sql="SELECT name,role,password FROM user JOIN account ON user.id=account.userId WHERE email='admin@example.com' AND emailVerified=1";
        let (name,role,hash):(String,String,String)=c.query_row(sql,[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(name,"Admin");
        assert_eq!(role,"admin");
        assert!(better_auth_crypto::verify_password(&hash,"test-password").unwrap());
        Ok(())
    }).await.unwrap();
    assert_eq!(
        cli(
            d.path(),
            &[
                "create-admin",
                "--email",
                "ADMIN@example.com",
                "--password",
                "test-password",
                "--force"
            ]
        )
        .status
        .code(),
        Some(1)
    );
    assert_eq!(
        cli(
            d.path(),
            &[
                "create-admin",
                "--email",
                "admin2@example.com",
                "--password",
                "test-password"
            ]
        )
        .status
        .code(),
        Some(2)
    );
}

fn admin_error(args: &[&str], expected: &str) {
    let d = tempdir().unwrap();
    config(
        d.path(),
        json!({"plugins":["admin"],"database":"admin.db","emailAndPassword":{"minPasswordLength":10,"maxPasswordLength":16}}),
    );
    success(d.path(), &["migrate", "--yes"]);
    let mut cmd = vec!["create-admin"];
    cmd.extend_from_slice(args);
    let out = cli(d.path(), &cmd);
    assert!(!out.status.success());
    let msg = String::from_utf8_lossy(&out.stderr);
    assert!(msg.contains(expected), "{msg}");
    assert!(!msg.contains("samplePass"));
}
#[test]
fn invalid_email() {
    admin_error(&["--email", "incomplete"], "Invalid email")
}
#[test]
fn missing_email() {
    admin_error(&["--password", "samplePass"], "--email")
}
#[test]
fn missing_password() {
    admin_error(&["--email", "user@example.org"], "--password")
}
#[test]
fn too_short() {
    admin_error(
        &["--email", "user@example.org", "--password", "123456789"],
        "too short",
    )
}
#[test]
fn too_long() {
    admin_error(
        &[
            "--email",
            "user@example.org",
            "--password",
            "samplePasswordTooLong",
        ],
        "too long",
    )
}
#[test]
fn invalid_user_data() {
    admin_error(
        &[
            "--email",
            "user@example.org",
            "--password",
            "samplePass",
            "--data",
            "[]",
        ],
        "invalid type",
    )
}

#[test]
fn missing_user_table_has_actionable_error() {
    let d = tempdir().unwrap();
    config(d.path(), json!({"database":"empty.db","plugins":["admin"]}));
    let output = cli(
        d.path(),
        &[
            "create-admin",
            "--email",
            "admin@example.org",
            "--password",
            "secret-password",
        ],
    );
    assert!(!output.status.success());
    let msg = String::from_utf8_lossy(&output.stderr);
    assert!(msg.contains("Unable to inspect existing users"), "{msg}");
    assert!(!msg.contains("secret-password"));
}
#[tokio::test]
async fn persists_custom_data_without_overriding_identity() {
    let d = tempdir().unwrap();
    config(
        d.path(),
        json!({"database":"admin.db","plugins":["admin"],"user":{"additionalFields":{"team":{"type":"string","required":false}}}}),
    );
    success(d.path(), &["migrate", "--yes"]);
    success(
        d.path(),
        &[
            "create-admin",
            "--email",
            "person@example.org",
            "--password",
            "secret-password",
            "--name",
            "Owner",
            "--no-email-verified",
            "--data",
            r#"{"team":"engineering","role":"wrong","name":"other","email":"bad","id":"bad"}"#,
        ],
    );
    let db = better_auth_adapters::SqliteAdapter::open(d.path().join("admin.db")).unwrap();
    db.with_connection(|conn|{
 let count:i64=conn.query_row("SELECT COUNT(*) FROM user WHERE team='engineering' AND role='admin' AND name='Owner' AND email='person@example.org' AND id <> 'bad' AND emailVerified=0",[],|r|r.get(0)).unwrap();
 assert_eq!(count,1);
 Ok(())
 }).await.unwrap()
}

#[test]
fn rejects_invalid_email_and_blank_role() {
    admin_error(&["--email", "a@b@c.com"], "Invalid email");
    admin_error(
        &["--email", "admin@example.org", "--role", "  "],
        "Role cannot be empty",
    );
}
#[tokio::test]
async fn password_from_stdin() {
    use std::io::Write;
    use std::process::Stdio;
    let d = tempdir().unwrap();
    config(d.path(), json!({"database":"admin.db","plugins":["admin"]}));
    success(d.path(), &["migrate", "--yes"]);
    let mut child = Process::new(env!("CARGO_BIN_EXE_better-auth-cli"))
        .current_dir(d.path())
        .args([
            "create-admin",
            "--email",
            "admin@example.org",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"  stdin-password  \r\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let db = better_auth_adapters::SqliteAdapter::open(d.path().join("admin.db")).unwrap();
    db.with_connection(|c| {
        let hash: String = c
            .query_row("SELECT password FROM account", [], |r| r.get(0))
            .unwrap();
        assert!(better_auth_crypto::verify_password(&hash, "  stdin-password  ").unwrap());
        Ok(())
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn failed_account_rolls_back_user() {
    let d = tempdir().unwrap();
    config(d.path(), json!({"database":"admin.db","plugins":["admin"]}));
    success(d.path(), &["migrate", "--yes"]);
    let db = better_auth_adapters::SqliteAdapter::open(d.path().join("admin.db")).unwrap();
    db.with_connection(|c|{
        c.execute_batch("CREATE TRIGGER no_accounts BEFORE INSERT ON account BEGIN SELECT RAISE(ABORT,'refuse'); END;").unwrap();
        Ok(())
    }).await.unwrap();
    let o = cli(
        d.path(),
        &[
            "create-admin",
            "--email",
            "admin@example.org",
            "--password",
            "strong-password",
        ],
    );
    assert!(!o.status.success());
    db.with_connection(|c| {
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM user", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        Ok(())
    })
    .await
    .unwrap();
}
