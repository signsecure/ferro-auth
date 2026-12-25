use better_auth_cli::scaffold::{Import, imports};
#[test]
fn group_0() {
    assert_eq!(
        imports(&[Import {
            path: "a",
            name: "one",
            default: false,
            alias: None,
            as_type: false
        }]),
        "import { one } from \"a\";"
    )
}
#[test]
fn group_1() {
    assert_eq!(
        imports(&[
            Import {
                path: "a",
                name: "one",
                default: false,
                alias: None,
                as_type: false
            },
            Import {
                path: "a",
                name: "two",
                default: false,
                alias: None,
                as_type: false
            }
        ]),
        "import { one, two } from \"a\";"
    )
}
#[test]
fn group_2() {
    assert_eq!(
        imports(&[
            Import {
                path: "a",
                name: "one",
                default: true,
                alias: None,
                as_type: false
            },
            Import {
                path: "b",
                name: "two",
                default: false,
                alias: None,
                as_type: false
            }
        ]),
        "import { two } from \"b\";\nimport one from \"a\";"
    )
}
#[test]
fn group_3() {
    assert_eq!(
        imports(&[
            Import {
                path: "a",
                name: "one",
                default: true,
                alias: None,
                as_type: false
            },
            Import {
                path: "a",
                name: "two",
                default: false,
                alias: None,
                as_type: false
            }
        ]),
        "import { two } from \"a\";\nimport one from \"a\";"
    )
}
#[test]
fn group_4() {
    assert_eq!(
        imports(&[Import {
            path: "a",
            name: "one",
            default: true,
            alias: None,
            as_type: false
        }]),
        "import one from \"a\";"
    )
}
#[test]
fn group_5() {
    assert_eq!(
        imports(&[
            Import {
                path: "b",
                name: "one",
                default: false,
                alias: None,
                as_type: false
            },
            Import {
                path: "a",
                name: "two",
                default: false,
                alias: None,
                as_type: false
            }
        ]),
        "import { two } from \"a\";\nimport { one } from \"b\";"
    )
}
#[test]
fn group_6() {
    assert_eq!(
        imports(&[Import {
            path: "a",
            name: "one",
            default: false,
            alias: Some("alias"),
            as_type: false
        }]),
        "import { one as alias } from \"a\";"
    )
}
#[test]
fn group_7() {
    assert_eq!(
        imports(&[Import {
            path: "a",
            name: "one",
            default: false,
            alias: Some("alias"),
            as_type: true
        }]),
        "import { type one as alias } from \"a\";"
    )
}
#[test]
fn group_8() {
    assert_eq!(
        imports(&[Import {
            path: "a",
            name: "*",
            default: true,
            alias: Some("schema"),
            as_type: false
        }]),
        "import * as schema from \"a\";"
    )
}
#[test]
fn group_9() {
    assert_eq!(
        imports(&[
            Import {
                path: "a",
                name: "username",
                default: false,
                alias: Some("User"),
                as_type: true
            },
            Import {
                path: "a",
                name: "organization",
                default: false,
                alias: Some("Org"),
                as_type: false
            },
            Import {
                path: "a",
                name: "Test",
                default: false,
                alias: None,
                as_type: true
            }
        ]),
        "import { type username as User, organization as Org, type Test } from \"a\";"
    )
}
