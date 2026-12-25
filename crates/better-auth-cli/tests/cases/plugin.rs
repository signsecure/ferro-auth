use better_auth_cli::scaffold::*;
use serde_json::json;
fn call(args: Vec<Argument>) -> PluginCall {
    PluginCall {
        function: "testPlugin".into(),
        arguments: args,
    }
}
#[test]
fn empty() {
    assert_eq!(plugins_code(&[]).unwrap(), None)
}
#[test]
fn no_client() {
    assert_eq!(plugins_code(&[None, None]).unwrap(), None)
}
#[test]
fn filter_missing() {
    assert_eq!(
        plugins_code(&[None, Some(call(vec![])), None])
            .unwrap()
            .unwrap(),
        "[testPlugin()]"
    )
}
#[test]
fn multiple() {
    assert_eq!(
        plugins_code(&[
            Some(call(vec![])),
            Some(call(vec![Argument::Literal(json!(true))]))
        ])
        .unwrap()
        .unwrap(),
        "[testPlugin(), testPlugin(true)]"
    )
}
#[test]
fn invalid_argument() {
    let mut arg = Argument::Literal(json!(5));
    assert!(arg.set(&["nested"], Argument::Undefined).is_err())
}
#[test]
fn strip_tail() {
    assert_eq!(
        call(vec![
            Argument::Undefined,
            Argument::Literal(json!(5)),
            Argument::Undefined,
            Argument::Undefined
        ])
        .render()
        .unwrap(),
        "testPlugin(undefined, 5)"
    )
}
#[test]
fn merged_nested() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["config", "inner", "name"],
        Argument::Literal(json!("test")),
    )
    .unwrap();
    arg.set(&["config", "inner", "max"], Argument::Literal(json!(42)))
        .unwrap();
    arg.set(&["config", "inner", "empty"], Argument::Undefined)
        .unwrap();
    arg.set(&["other"], Argument::Literal(json!(true))).unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { inner: { name: \"test\", max: 42 } }, other: true })"
    )
}
#[test]
fn empty_nested() {
    let mut a = Argument::Undefined;
    a.set(&["a", "b", "c"], Argument::Undefined).unwrap();
    assert_eq!(call(vec![a]).render().unwrap(), "testPlugin()")
}
#[test]
fn string_depth_0() {
    let mut arg = Argument::Undefined;
    arg.set(&[], Argument::Literal(json!("abc"))).unwrap();
    assert_eq!(call(vec![arg]).render().unwrap(), "testPlugin(\"abc\")")
}
#[test]
fn string_depth_1() {
    let mut arg = Argument::Undefined;
    arg.set(&["prop"], Argument::Literal(json!("abc"))).unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ prop: \"abc\" })"
    )
}
#[test]
fn string_depth_2() {
    let mut arg = Argument::Undefined;
    arg.set(&["inner", "prop"], Argument::Literal(json!("abc")))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ inner: { prop: \"abc\" } })"
    )
}
#[test]
fn string_depth_3() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["config", "limits", "prop"],
        Argument::Literal(json!("abc")),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { limits: { prop: \"abc\" } } })"
    )
}
#[test]
fn number_depth_0() {
    let mut arg = Argument::Undefined;
    arg.set(&[], Argument::Literal(json!(123))).unwrap();
    assert_eq!(call(vec![arg]).render().unwrap(), "testPlugin(123)")
}
#[test]
fn number_depth_1() {
    let mut arg = Argument::Undefined;
    arg.set(&["prop"], Argument::Literal(json!(123))).unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ prop: 123 })"
    )
}
#[test]
fn number_depth_2() {
    let mut arg = Argument::Undefined;
    arg.set(&["inner", "prop"], Argument::Literal(json!(123)))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ inner: { prop: 123 } })"
    )
}
#[test]
fn number_depth_3() {
    let mut arg = Argument::Undefined;
    arg.set(&["config", "limits", "prop"], Argument::Literal(json!(123)))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { limits: { prop: 123 } } })"
    )
}
#[test]
fn bool_depth_0() {
    let mut arg = Argument::Undefined;
    arg.set(&[], Argument::Literal(json!(true))).unwrap();
    assert_eq!(call(vec![arg]).render().unwrap(), "testPlugin(true)")
}
#[test]
fn bool_depth_1() {
    let mut arg = Argument::Undefined;
    arg.set(&["prop"], Argument::Literal(json!(true))).unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ prop: true })"
    )
}
#[test]
fn bool_depth_2() {
    let mut arg = Argument::Undefined;
    arg.set(&["inner", "prop"], Argument::Literal(json!(true)))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ inner: { prop: true } })"
    )
}
#[test]
fn bool_depth_3() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["config", "limits", "prop"],
        Argument::Literal(json!(true)),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { limits: { prop: true } } })"
    )
}
#[test]
fn null_depth_0() {
    let mut arg = Argument::Undefined;
    arg.set(&[], Argument::Literal(json!(null))).unwrap();
    assert_eq!(call(vec![arg]).render().unwrap(), "testPlugin(null)")
}
#[test]
fn null_depth_1() {
    let mut arg = Argument::Undefined;
    arg.set(&["prop"], Argument::Literal(json!(null))).unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ prop: null })"
    )
}
#[test]
fn null_depth_2() {
    let mut arg = Argument::Undefined;
    arg.set(&["inner", "prop"], Argument::Literal(json!(null)))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ inner: { prop: null } })"
    )
}
#[test]
fn null_depth_3() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["config", "limits", "prop"],
        Argument::Literal(json!(null)),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { limits: { prop: null } } })"
    )
}
#[test]
fn large_depth_0() {
    let mut arg = Argument::Undefined;
    arg.set(&[], Argument::Literal(json!(9999999999_u64)))
        .unwrap();
    assert_eq!(call(vec![arg]).render().unwrap(), "testPlugin(9999999999)")
}
#[test]
fn large_depth_1() {
    let mut arg = Argument::Undefined;
    arg.set(&["prop"], Argument::Literal(json!(9999999999_u64)))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ prop: 9999999999 })"
    )
}
#[test]
fn large_depth_2() {
    let mut arg = Argument::Undefined;
    arg.set(&["inner", "prop"], Argument::Literal(json!(9999999999_u64)))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ inner: { prop: 9999999999 } })"
    )
}
#[test]
fn large_depth_3() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["config", "limits", "prop"],
        Argument::Literal(json!(9999999999_u64)),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { limits: { prop: 9999999999 } } })"
    )
}
#[test]
fn function_depth_0() {
    let mut arg = Argument::Undefined;
    arg.set(&[], Argument::Function("x => x".into())).unwrap();
    assert_eq!(call(vec![arg]).render().unwrap(), "testPlugin(x => x)")
}
#[test]
fn function_depth_1() {
    let mut arg = Argument::Undefined;
    arg.set(&["prop"], Argument::Function("x => x".into()))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ prop: x => x })"
    )
}
#[test]
fn function_depth_2() {
    let mut arg = Argument::Undefined;
    arg.set(&["inner", "prop"], Argument::Function("x => x".into()))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ inner: { prop: x => x } })"
    )
}
#[test]
fn function_depth_3() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["config", "limits", "prop"],
        Argument::Function("x => x".into()),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { limits: { prop: x => x } } })"
    )
}
#[test]
fn multiline_depth_0() {
    let mut arg = Argument::Undefined;
    arg.set(&[], Argument::Function("x => {\nreturn x;\n}".into()))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin(x => {\nreturn x;\n})"
    )
}
#[test]
fn multiline_depth_1() {
    let mut arg = Argument::Undefined;
    arg.set(&["prop"], Argument::Function("x => {\nreturn x;\n}".into()))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ prop: x => {\nreturn x;\n} })"
    )
}
#[test]
fn multiline_depth_2() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["inner", "prop"],
        Argument::Function("x => {\nreturn x;\n}".into()),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ inner: { prop: x => {\nreturn x;\n} } })"
    )
}
#[test]
fn multiline_depth_3() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["config", "limits", "prop"],
        Argument::Function("x => {\nreturn x;\n}".into()),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { limits: { prop: x => {\nreturn x;\n} } } })"
    )
}
#[test]
fn template_depth_0() {
    let mut arg = Argument::Undefined;
    arg.set(&[], Argument::Function("x => `hi ${x}`".into()))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin(x => `hi ${x}`)"
    )
}
#[test]
fn template_depth_1() {
    let mut arg = Argument::Undefined;
    arg.set(&["prop"], Argument::Function("x => `hi ${x}`".into()))
        .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ prop: x => `hi ${x}` })"
    )
}
#[test]
fn template_depth_2() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["inner", "prop"],
        Argument::Function("x => `hi ${x}`".into()),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ inner: { prop: x => `hi ${x}` } })"
    )
}
#[test]
fn template_depth_3() {
    let mut arg = Argument::Undefined;
    arg.set(
        &["config", "limits", "prop"],
        Argument::Function("x => `hi ${x}`".into()),
    )
    .unwrap();
    assert_eq!(
        call(vec![arg]).render().unwrap(),
        "testPlugin({ config: { limits: { prop: x => `hi ${x}` } } })"
    )
}
