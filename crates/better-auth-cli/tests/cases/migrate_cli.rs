use super::*;

#[tokio::test]
async fn refuse_unsafe_and_warn_on_generation() {
    let d = tempdir().unwrap();
    let p = d.path();
    config(p, json!({"database":"auth.db"}));
    success(p, &["migrate", "--yes"]);
    let db = better_auth_adapters::SqliteAdapter::open(p.join("auth.db")).unwrap();
    db.execute_batch("INSERT INTO user (id,name,email,emailVerified,createdAt,updatedAt) VALUES ('1','A','a@b.test',0,0,0)").await.unwrap();
    config(
        p,
        json!({"database":"auth.db","user":{"additionalFields":{"requiredField":{"type":"string","required":true}}}}),
    );
    assert!(!cli(p, &["migrate", "--yes"]).status.success());
    success(p, &["generate", "--yes", "--output", "plan.sql"]);
    let sql = fs::read_to_string(p.join("plan.sql")).unwrap();
    assert!(sql.contains("DO NOT RUN"));
    assert!(sql.contains("requiredField"));
}
