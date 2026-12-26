//! Restricted XML reader and exclusive canonicalization for SAML.
//! Namespace contexts are captured at parse time. References may only point
//! to the immediate parent of the enveloped signature.
use super::*;
use base64::engine::general_purpose::STANDARD;
use der::Decode;
use quick_xml::{Reader, events::Event};
use rsa::{RsaPublicKey, pkcs1v15, signature::Verifier, traits::PublicKeyParts};
use sha2::{Sha384, Sha512};
use spki::DecodePublicKey;
use std::collections::{BTreeMap, HashSet};
use x509_cert::Certificate;

pub(crate) const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const EX: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub(crate) fn invalid() -> Error {
    bad("INVALID_SAML_XML")
}
type Strings = BTreeMap<String, String>;
enum Part {
    Text(String),
    Child(Node),
}
pub(crate) struct Node {
    pub name: String,
    // Most elements only inherit namespaces. Share the bindings instead of
    // copying potentially large namespace URIs for every XML element.
    ns: Arc<Strings>,
    attrs: Strings,
    parts: Vec<Part>,
}
fn split(q: &str) -> (&str, &str) {
    q.split_once(':').unwrap_or(("", q))
}
fn escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\r', "&#xD;")
}
fn attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
        .replace('\t', "&#x9;")
        .replace('\n', "&#xA;")
        .replace('\r', "&#xD;")
}

impl Node {
    pub fn is(&self, ns: &str, local: &str) -> bool {
        let (prefix, name) = split(&self.name);
        local == name && self.ns.get(prefix).is_some_and(|x| x == ns)
    }
    pub fn children(&self) -> impl Iterator<Item = &Node> {
        self.parts.iter().filter_map(|p| match p {
            Part::Child(n) => Some(n),
            _ => None,
        })
    }
    pub fn count(&self, name: &str) -> usize {
        usize::from(split(&self.name).1 == name)
            + self.children().map(|n| n.count(name)).sum::<usize>()
    }
    pub fn one(&self, ns: &str, name: &str) -> Result<&Node> {
        self.optional(ns, name)?.ok_or_else(invalid)
    }
    pub fn optional(&self, ns: &str, name: &str) -> Result<Option<&Node>> {
        let mut it = self.children().filter(|n| n.is(ns, name));
        let n = it.next();
        if it.next().is_some() {
            return Err(invalid());
        }
        Ok(n)
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.attrs.get(k).map(String::as_str)
    }
    pub fn req(&self, k: &str) -> Result<&str> {
        self.get(k).filter(|x| !x.is_empty()).ok_or_else(invalid)
    }
    pub fn text(&self) -> Result<String> {
        let mut s = String::new();
        for p in &self.parts {
            if let Part::Text(t) = p {
                s += t
            } else {
                return Err(invalid());
            }
        }
        Ok(s)
    }
    fn render(&self, out: &mut String, parent: &Strings, skip: Option<&Node>, inclusive: &[&str]) {
        let mut visible = parent.clone();
        out.push('<');
        out.push_str(&self.name);
        let mut prefixes = vec![split(&self.name).0];
        let mut attrs = self.attrs.iter().collect::<Vec<_>>();
        let sort = |name: &str| {
            let (p, l) = split(name);
            (
                if p.is_empty() {
                    String::new()
                } else {
                    self.ns[p].clone()
                },
                l.to_owned(),
            )
        };
        attrs.sort_by_key(|(k, _)| sort(k));
        prefixes.extend(
            attrs
                .iter()
                .map(|(k, _)| split(k).0)
                .filter(|p| !p.is_empty() && *p != "xml"),
        );
        prefixes.extend(
            inclusive
                .iter()
                .copied()
                .filter(|p| self.ns.contains_key(*p)),
        );
        prefixes.sort();
        prefixes.dedup();
        for prefix in prefixes {
            let uri = self.ns.get(prefix).map_or("", String::as_str);
            if parent.get(prefix).map_or("", String::as_str) != uri {
                out.push_str(" xmlns");
                if !prefix.is_empty() {
                    out.push(':');
                    out.push_str(prefix)
                }
                out.push_str("=\"");
                out.push_str(&attr(uri));
                out.push('"');
                visible.insert(prefix.into(), uri.into());
            }
        }
        for (k, v) in attrs {
            out.push(' ');
            out.push_str(k);
            out.push_str("=\"");
            out.push_str(&attr(v));
            out.push('"')
        }
        out.push('>');
        for part in &self.parts {
            match part {
                Part::Text(t) => out.push_str(&escape_text(t)),
                Part::Child(n) => {
                    if !skip.is_some_and(|s| std::ptr::eq(s, n)) {
                        n.render(out, &visible, skip, inclusive)
                    }
                }
            }
        }
        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
    }
    pub(crate) fn canonical(&self, skip: Option<&Node>) -> String {
        self.canonical_with(skip, &[])
    }
    fn canonical_with(&self, skip: Option<&Node>, inclusive: &[&str]) -> String {
        let mut s = String::new();
        self.render(&mut s, &Strings::new(), skip, inclusive);
        s
    }
}
fn xml_name(raw: &[u8]) -> Result<String> {
    let s = std::str::from_utf8(raw).map_err(|_| invalid())?;
    if s.matches(':').count() > 1
        || s.split(':').any(|p| {
            p.is_empty()
                || !p.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                || !p
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        })
    {
        return Err(invalid());
    }
    Ok(s.into())
}
pub(crate) fn parse(raw: &str) -> Result<Node> {
    read(raw, false)
}
pub(crate) fn metadata(raw: &str) -> Result<Node> {
    read(raw, true)
}
fn read(raw: &str, metadata: bool) -> Result<Node> {
    if raw.len() > 512 * 1024
        || raw
            .chars()
            .any(|c| c < ' ' && !matches!(c, '\r' | '\n' | '\t'))
    {
        return Err(invalid());
    }
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut r = Reader::from_str(&normalized);
    r.config_mut().check_comments = true;
    r.config_mut().expand_empty_elements = true;
    let mut stack: Vec<Node> = vec![];
    let mut root = None;
    let mut ids = HashSet::new();
    let mut nodes = 0;
    loop {
        match r.read_event().map_err(|_| invalid())? {
            Event::Start(start) => {
                nodes += 1;
                if stack.len() >= 48 || nodes > 8192 || root.is_some() {
                    return Err(invalid());
                }
                let name = xml_name(start.name().as_ref())?;
                let mut ns = stack.last().map(|n| n.ns.clone()).unwrap_or_else(|| {
                    Arc::new(Strings::from([(
                        "xml".into(),
                        "http://www.w3.org/XML/1998/namespace".into(),
                    )]))
                });
                let mut attrs = Strings::new();
                for a in start.attributes() {
                    let a = a.map_err(|_| invalid())?;
                    let k = xml_name(a.key.as_ref())?;
                    let raw = std::str::from_utf8(&a.value)
                        .map_err(|_| invalid())?
                        .replace(['\n', '\t'], " ");
                    let v = quick_xml::escape::unescape(&raw)
                        .map_err(|_| invalid())?
                        .into_owned();
                    if k == "xmlns" || k.starts_with("xmlns:") {
                        let prefix = k.strip_prefix("xmlns:").unwrap_or("");
                        if matches!(prefix, "xmlns" | "xml")
                            || (!v.is_empty() && !v.contains(':'))
                            || (!prefix.is_empty() && v.is_empty())
                            || ns.len() > 48
                            || v.len() > 1024
                        {
                            return Err(invalid());
                        }
                        Arc::make_mut(&mut ns).insert(prefix.into(), v);
                    } else {
                        if split(&k).1.eq_ignore_ascii_case("id")
                            && (k != "ID" || v.is_empty() || !ids.insert(v.clone()))
                        {
                            return Err(invalid());
                        }
                        attrs.insert(k, v);
                    }
                }
                let mut expanded = HashSet::new();
                let prefix = split(&name).0;
                if !prefix.is_empty() && !ns.contains_key(prefix) {
                    return Err(invalid());
                }
                for k in attrs.keys() {
                    let (p, l) = split(k);
                    if !p.is_empty() && (!ns.contains_key(p) || !expanded.insert((&ns[p], l))) {
                        return Err(invalid());
                    }
                }
                stack.push(Node {
                    name,
                    ns,
                    attrs,
                    parts: vec![],
                })
            }
            Event::End(_) => {
                let n = stack.pop().ok_or_else(invalid)?;
                if let Some(parent) = stack.last_mut() {
                    parent.parts.push(Part::Child(n))
                } else {
                    root = Some(n)
                }
            }
            Event::Text(t) => {
                let s = t.unescape().map_err(|_| invalid())?;
                if let Some(n) = stack.last_mut() {
                    n.parts.push(Part::Text(s.into_owned()))
                } else if !s.trim().is_empty() {
                    return Err(invalid());
                }
            }
            Event::Comment(_) if metadata => {}
            Event::Decl(_) if stack.is_empty() && root.is_none() => {}
            Event::Eof if stack.is_empty() => return root.ok_or_else(invalid),
            _ => return Err(invalid()),
        }
    }
}
pub(crate) fn decode(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s.split_ascii_whitespace().collect::<String>())
        .map_err(|_| invalid())
}
pub(crate) fn public_key(pem: &str) -> Result<Vec<u8>> {
    use der::Encode;
    let der = decode(
        &pem.replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", ""),
    )?;
    Certificate::from_der(&der)
        .map_err(|_| invalid())?
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| invalid())
}
fn verify_bytes(key: &[u8], alg: &str, msg: &[u8], sig: &[u8]) -> bool {
    let Some(method) = alg.strip_prefix("http://www.w3.org/2001/04/xmldsig-more#") else {
        return false;
    };
    if method.starts_with("rsa-") {
        let Ok(key) = RsaPublicKey::from_public_key_der(key) else {
            return false;
        };
        if key.n().bits() < 2048 {
            return false;
        }
        let Ok(signature) = pkcs1v15::Signature::try_from(sig) else {
            return false;
        };
        match method {
            "rsa-sha256" => pkcs1v15::VerifyingKey::<Sha256>::new(key)
                .verify(msg, &signature)
                .is_ok(),
            "rsa-sha384" => pkcs1v15::VerifyingKey::<Sha384>::new(key)
                .verify(msg, &signature)
                .is_ok(),
            "rsa-sha512" => pkcs1v15::VerifyingKey::<Sha512>::new(key)
                .verify(msg, &signature)
                .is_ok(),
            _ => false,
        }
    } else {
        macro_rules! ec {
            ($curve:ident) => {{
                use $curve::ecdsa::{Signature, VerifyingKey};
                VerifyingKey::from_public_key_der(key)
                    .ok()
                    .zip(Signature::from_slice(sig).ok())
                    .is_some_and(|(k, s)| k.verify(msg, &s).is_ok())
            }};
        }
        match method {
            "ecdsa-sha256" => ec!(p256),
            "ecdsa-sha384" => ec!(p384),
            _ => false,
        }
    }
}
fn algorithm(n: &Node) -> Result<&str> {
    if n.children().next().is_some() {
        return Err(invalid());
    }
    n.req("Algorithm")
}
fn inclusive(n: &Node) -> Result<Vec<&str>> {
    if n.req("Algorithm")? != EX {
        return Err(invalid());
    }
    let mut children = n.children();
    let Some(list) = children.next() else {
        return Ok(vec![]);
    };
    if !list.is(EX, "InclusiveNamespaces")
        || children.next().is_some()
        || list.attrs.len() != 1
        || !list.text()?.trim().is_empty()
    {
        return Err(invalid());
    }
    let mut prefixes = Vec::new();
    for prefix in list
        .get("PrefixList")
        .ok_or_else(invalid)?
        .split_ascii_whitespace()
    {
        if prefixes.len() >= 49 || prefix.len() > 256 {
            return Err(invalid());
        }
        match prefix {
            "#default" => prefixes.push(""),
            "xml" => {}
            "xmlns" => return Err(invalid()),
            p if !p.contains(':') => {
                xml_name(p.as_bytes())?;
                prefixes.push(p)
            }
            _ => return Err(invalid()),
        }
    }
    Ok(prefixes)
}
pub(crate) fn verify(n: &Node, keys: &[Vec<u8>]) -> Result<bool> {
    let Some(sig) = n.optional(DS, "Signature")? else {
        return Ok(false);
    };
    let info = sig.one(DS, "SignedInfo")?;
    let reference = info.one(DS, "Reference")?;
    let t = reference
        .one(DS, "Transforms")?
        .children()
        .collect::<Vec<_>>();
    if reference.req("URI")? != format!("#{}", n.req("ID")?)
        || t.len() != 2
        || !t.iter().all(|n| n.is(DS, "Transform"))
        || algorithm(t[0])? != "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
    {
        return Err(invalid());
    }
    let msg = n.canonical_with(Some(sig), &inclusive(t[1])?);
    let digest = match algorithm(reference.one(DS, "DigestMethod")?)? {
        "http://www.w3.org/2001/04/xmlenc#sha256" => Sha256::digest(msg).to_vec(),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Sha384::digest(msg).to_vec(),
        "http://www.w3.org/2001/04/xmlenc#sha512" => Sha512::digest(msg).to_vec(),
        _ => return Err(invalid()),
    };
    if digest != decode(&reference.one(DS, "DigestValue")?.text()?)? {
        return Err(bad("INVALID_DIGEST"));
    }
    let alg = algorithm(info.one(DS, "SignatureMethod")?)?;
    let signature = decode(&sig.one(DS, "SignatureValue")?.text()?)?;
    let msg = info.canonical_with(None, &inclusive(info.one(DS, "CanonicalizationMethod")?)?);
    if !keys
        .iter()
        .any(|k| verify_bytes(k, alg, msg.as_bytes(), &signature))
    {
        return Err(bad("INVALID_SIGNATURE"));
    }
    Ok(true)
}
