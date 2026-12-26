use super::*;
fn verify(name: &str, dep: &str, paths: &[&str]) {
    let d = tempdir().unwrap();
    let dir = d.path();
    for p in paths {
        let f = dir.join(p);
        update_file(&f, "").unwrap();
        assert_eq!(detect_framework(dir), Some(name));
        fs::remove_file(f).unwrap()
    }
    fs::write(
        dir.join("package.json"),
        json!({"dependencies":{dep:"1"}}).to_string(),
    )
    .unwrap();
    assert_eq!(detect_framework(dir), Some(name));
}
#[test]
fn astro() {
    verify(
        "astro",
        "astro",
        &[
            "astro.config.mjs",
            "astro.config.ts",
            "astro.config.js",
            "astro.config.cjs",
        ],
    )
}
#[test]
fn remix() {
    verify("remix", "@remix-run/server-runtime", &["remix.config.js"])
}
#[test]
fn react_router_v7() {
    verify(
        "react-router-v7",
        "react-router",
        &["react-router.config.ts"],
    )
}
#[test]
fn next() {
    verify(
        "next",
        "next",
        &[
            "next.config.js",
            "next.config.ts",
            "next.config.mjs",
            ".next/server/next.config.js",
            ".next/server/next.config.ts",
            ".next/server/next.config.mjs",
        ],
    )
}
#[test]
fn nuxt() {
    verify(
        "nuxt",
        "nuxt",
        &[
            "nuxt.config.js",
            "nuxt.config.ts",
            "nuxt.config.mjs",
            "nuxt.config.cjs",
        ],
    )
}
#[test]
fn sveltekit() {
    verify(
        "sveltekit",
        "@sveltejs/kit",
        &[
            "svelte.config.js",
            "svelte.config.ts",
            "svelte.config.mjs",
            "svelte.config.cjs",
        ],
    )
}
#[test]
fn solid_start() {
    verify("solid-start", "solid-start", &["app.config.ts"])
}
#[test]
fn tanstack_start() {
    verify("tanstack-start", "tanstack-start", &[])
}
#[test]
fn hono() {
    verify("hono", "hono", &[])
}
#[test]
fn fastify() {
    verify("fastify", "fastify", &[])
}
#[test]
fn express() {
    verify("express", "express", &[])
}
#[test]
fn elysia() {
    verify("elysia", "elysia", &[])
}
#[test]
fn nitro() {
    verify("nitro", "nitro", &["nitro.config.ts"])
}
