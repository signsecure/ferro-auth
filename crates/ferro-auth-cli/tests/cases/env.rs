use super::*;

#[test]
fn names() {
    assert_eq!(
        env_names("#ignored=1\n BAD=v\n\nKEY=a=b\nANOTHER=1"),
        ["BAD", "KEY", "ANOTHER"]
    )
}
#[test]
fn empty() {
    assert!(env_names("").is_empty())
}
#[test]
fn files() {
    let d = tempdir().unwrap();
    for f in [".env", ".env.local", ".env.example", "data.txt"] {
        fs::write(d.path().join(f), "").unwrap()
    }
    assert_eq!(env_files(d.path()).unwrap().len(), 2)
}
#[test]
fn create() {
    let d = tempdir().unwrap();
    let file = d.path().join(".env");
    assert!(add_env(&file, "A=val").unwrap());
    assert_eq!(fs::read_to_string(file).unwrap(), "A=val\n")
}
#[test]
fn update() {
    let d = tempdir().unwrap();
    let file = d.path().join(".env");
    fs::write(&file, "A=old").unwrap();
    assert!(!add_env(&file, "A=new").unwrap());
    assert!(add_env(&file, "B=second").unwrap());
    assert_eq!(fs::read_to_string(file).unwrap(), "A=old\nB=second\n")
}
