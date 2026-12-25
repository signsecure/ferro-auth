use better_auth_cli::scaffold::database_code;
#[test]
fn prisma_sqlite() {
    let (pre, expr) = database_code("prisma-sqlite").unwrap();
    assert!(pre.starts_with("const client"));
    assert_eq!(expr, "prismaAdapter(client, { provider: \"sqlite\" })")
}
#[test]
fn prisma_mysql() {
    let (pre, expr) = database_code("prisma-mysql").unwrap();
    assert!(pre.starts_with("const client"));
    assert_eq!(expr, "prismaAdapter(client, { provider: \"mysql\" })")
}
#[test]
fn prisma_postgresql() {
    let (pre, expr) = database_code("prisma-postgresql").unwrap();
    assert!(pre.starts_with("const client"));
    assert_eq!(expr, "prismaAdapter(client, { provider: \"postgresql\" })")
}
#[test]
fn drizzle_sqlite_better_sqlite3() {
    let (pre, expr) = database_code("drizzle-sqlite-better-sqlite3").unwrap();
    assert!(pre.starts_with("const db"));
    assert_eq!(expr, "drizzleAdapter(db, { provider: \"sqlite\", schema })")
}
#[test]
fn drizzle_sqlite_bun() {
    let (pre, expr) = database_code("drizzle-sqlite-bun").unwrap();
    assert!(pre.starts_with("const db"));
    assert_eq!(expr, "drizzleAdapter(db, { provider: \"sqlite\", schema })")
}
#[test]
fn drizzle_postgresql() {
    let (pre, expr) = database_code("drizzle-postgresql").unwrap();
    assert!(pre.starts_with("const db"));
    assert_eq!(expr, "drizzleAdapter(db, { provider: \"pg\", schema })")
}
#[test]
fn drizzle_mysql() {
    let (pre, expr) = database_code("drizzle-mysql").unwrap();
    assert!(pre.starts_with("const db"));
    assert_eq!(expr, "drizzleAdapter(db, { provider: \"mysql\", schema })")
}
#[test]
fn sqlite_better_sqlite3() {
    let (pre, expr) = database_code("sqlite-better-sqlite3").unwrap();
    assert!(pre.starts_with("const database"));
    assert_eq!(expr, "database")
}
#[test]
fn sqlite_bun() {
    let (pre, expr) = database_code("sqlite-bun").unwrap();
    assert!(pre.starts_with("const database"));
    assert_eq!(expr, "database")
}
#[test]
fn sqlite_node() {
    let (pre, expr) = database_code("sqlite-node").unwrap();
    assert!(pre.starts_with("const database"));
    assert_eq!(expr, "database")
}
#[test]
fn mysql() {
    let (pre, expr) = database_code("mysql").unwrap();
    assert!(pre.starts_with("const database"));
    assert_eq!(expr, "database")
}
#[test]
fn postgresql() {
    let (pre, expr) = database_code("postgresql").unwrap();
    assert!(pre.starts_with("const database"));
    assert_eq!(expr, "database")
}
#[test]
fn mssql() {
    let (pre, expr) = database_code("mssql").unwrap();
    assert!(pre.starts_with("const dialect"));
    assert_eq!(expr, "{ dialect, type: \"mssql\" }")
}
#[test]
fn mongodb() {
    let (pre, expr) = database_code("mongodb").unwrap();
    assert!(pre.starts_with("const client"));
    assert_eq!(expr, "mongodbAdapter(db)")
}
