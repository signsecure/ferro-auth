use better_auth_cli::scaffold::*;
#[test]
fn config_0() {
    let code = inner_auth_config(Some("sqlite-node"), None, None, false, &[]).unwrap();
    assert_eq!(code, "database: database,\n")
}
#[test]
fn config_1() {
    let code = inner_auth_config(Some("sqlite-node"), Some("app"), None, false, &[]).unwrap();
    assert_eq!(code, "database: database,\nappName: \"app\",\n")
}
#[test]
fn config_2() {
    let code = inner_auth_config(
        Some("sqlite-node"),
        Some("app"),
        Some("https://example.org"),
        false,
        &[],
    )
    .unwrap();
    assert_eq!(
        code,
        "database: database,\nappName: \"app\",\nbaseURL: \"https://example.org/\",\n"
    )
}
#[test]
fn config_3() {
    let code = inner_auth_config(
        Some("sqlite-node"),
        Some("app"),
        Some("https://example.org"),
        false,
        &[Some(PluginCall {
            function: "username".into(),
            ..Default::default()
        })],
    )
    .unwrap();
    assert_eq!(
        code,
        "database: database,\nappName: \"app\",\nbaseURL: \"https://example.org/\",\nplugins: [username()],\n"
    )
}

#[test]
fn rust_config_uses_environment_and_preserves_auth_options() {
    let c=better_auth_cli::parse_config(&serde_json::json!({"baseURL":"https://auth.example.org","basePath":"/auth","appName":"App \"One\"","secret":"never-embed-this","emailAndPassword":{"enabled":true,"minPasswordLength":11,"maxPasswordLength":42,"requireEmailVerification":true,"disableSignUp":false}})).unwrap();
    let code = better_auth_cli::generate_auth_config(&c.auth).unwrap();
    for part in [
        r#"app_name: Some("App \"One\"".into())"#,
        r#"base_url: Some("https://auth.example.org".into())"#,
        r#"base_path: Some("/auth".into())"#,
        "enabled: Some(true)",
        "min_password_length: Some(11)",
        "max_password_length: Some(42)",
        "require_email_verification: Some(true)",
        "disable_sign_up: Some(false)",
        "BETTER_AUTH_SECRET",
    ] {
        assert!(code.contains(part), "{part} missing from {code}");
    }
    assert!(!code.contains("never-embed-this"));
}
