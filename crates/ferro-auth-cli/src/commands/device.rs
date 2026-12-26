use super::*;
use std::time::Duration;
pub const DEMO: &str = "https://demo.ferro-auth.invalid";
pub fn token_path() -> Result<PathBuf> {
    Ok(std::env::home_dir()
        .context("No home directory")?
        .join(".ferro-auth/token.json"))
}
fn client(server: &str) -> Result<reqwest::Client> {
    let url = reqwest::Url::parse(server)?;
    ensure!(
        url.scheme() == "https"
            || url.scheme() == "http"
                && ferro_auth_utils::host::is_loopback_host(url.host_str().unwrap_or_default()),
        "HTTPS required"
    );
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?)
}
pub async fn login(server: &str, id: &str, path: &Path) -> Result<()> {
    let http = client(server)?;
    let base = format!("{}/api/auth/device", server.trim_end_matches('/'));
    let data: Value = http
        .post(format!("{base}/code"))
        .json(&json!({"client_id":id,"scope":"openid profile email"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    eprintln!(
        "Visit {} and enter {}",
        data["verification_uri"], data["user_code"]
    );
    let code = data["device_code"]
        .as_str()
        .context("Missing device code")?;
    let ttl = Duration::from_secs(data["expires_in"].as_u64().unwrap_or(0));
    let started = tokio::time::Instant::now();
    let mut interval = data["interval"].as_u64().unwrap_or(5);
    while started
        .elapsed()
        .saturating_add(Duration::from_secs(interval))
        < ttl
    {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        let resp=http.post(format!("{base}/token")).json(&json!({"device_code":code,"client_id":id,"grant_type":"urn:ietf:params:oauth:grant-type:device_code"})).send().await?;
        let ok = resp.status().is_success();
        let body: Value = resp.json().await?;
        match body["error"].as_str() {
            Some("authorization_pending") => continue,
            Some("slow_down") => {
                interval = interval.saturating_add(5);
                continue;
            }
            Some(_) => bail!("Authorization failed"),
            None => {}
        }
        ensure!(ok, "Authorization failed");
        let token = body["access_token"]
            .as_str()
            .context("Missing access token")?;
        let dir = path.parent().context("Missing token directory")?;
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        update_file(
            path,
            &json!({"serverUrl":server,"access_token":token}).to_string(),
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        return Ok(());
    }
    bail!("Device code expired")
}
pub async fn logout(path: &Path) -> Result<()> {
    let Some(data) = read_optional(path)? else {
        return Ok(());
    };
    fs::remove_file(path)?;
    let data: Value = serde_json::from_str(&data)?;
    let token = data["access_token"].as_str().context("Invalid session")?;
    let server = data["serverUrl"].as_str().unwrap_or(DEMO);
    let response = client(server)?
        .post(format!(
            "{}/api/auth/revoke-session",
            server.trim_end_matches('/')
        ))
        .bearer_auth(token)
        .json(&json!({"token":token}))
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "Removed local token but could not revoke session"
    );
    Ok(())
}
