//! SAML HTTP bindings and signed assertion processing.
use super::*;
use base64::engine::general_purpose::STANDARD;
use chrono::DateTime;
use flate2::{Compression, write::DeflateEncoder};
use std::io::Write;
use url::Url;
use xml::{DS, Node, invalid};
const P: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const A: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
fn esc(s: &str) -> String {
    quick_xml::escape::escape(s).into_owned()
}
pub fn acs(base: &str, id: &str) -> String {
    format!("{base}/sso/saml2/sp/acs/{id}")
}
fn entity(cfg: &Value) -> Result<&str> {
    string(&cfg["spMetadata"], "entityID")
        .or_else(|| string(cfg, "issuer"))
        .ok_or_else(invalid)
}
pub fn metadata(cfg: &Value, location: &str) -> Result<String> {
    if let Some(xml) = string(&cfg["spMetadata"], "metadata") {
        return Ok(xml.to_owned());
    }
    let sp = esc(entity(cfg)?);
    let location = esc(location);
    let signed = cfg["wantAssertionsSigned"] != false;
    let sign_requests = cfg["authnRequestsSigned"] == true;
    let mut keys = String::new();
    if let Some(cert) = cfg["spMetadata"].get("cert").filter(|c| !c.is_null()) {
        for pem in cert
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(std::slice::from_ref(cert))
        {
            let pem = pem.as_str().ok_or_else(invalid)?;
            xml::public_key(pem)?;
            let data = pem
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .split_ascii_whitespace()
                .collect::<String>();
            keys += &format!(
                r#"<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="{DS}"><ds:X509Data><ds:X509Certificate>{data}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#
            );
        }
    }
    let format = string(cfg, "identifierFormat")
        .map(|v| format!("<md:NameIDFormat>{}</md:NameIDFormat>", esc(v)))
        .unwrap_or_default();
    Ok(format!(
        r#"<md:EntityDescriptor xmlns:md="{MD}" entityID="{sp}"><md:SPSSODescriptor protocolSupportEnumeration="{P}" AuthnRequestsSigned="{sign_requests}" WantAssertionsSigned="{signed}">{keys}{format}<md:AssertionConsumerService Binding="{POST}" Location="{location}" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>"#
    ))
}
fn certificates(cfg: &Value) -> Result<Vec<Vec<u8>>> {
    let v = if cfg["idpMetadata"]["cert"].is_null() {
        &cfg["cert"]
    } else {
        &cfg["idpMetadata"]["cert"]
    };
    let certs = v
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(std::slice::from_ref(v));
    if certs.is_empty() || certs.len() > 16 {
        return Err(invalid());
    }
    certs
        .iter()
        .map(|v| xml::public_key(v.as_str().ok_or_else(invalid)?))
        .collect()
}
// Include secondary metadata services in the account boundary even when
// the preferred binding stays the same during certificate rollover.
pub(super) fn identity(cfg: &Value) -> Result<Value> {
    if cfg.is_null() {
        return Ok(Value::Null);
    }
    let idp = &cfg["idpMetadata"];
    let sp = &cfg["spMetadata"];
    let mut services = Vec::new();
    if let Some(raw) = string(idp, "metadata") {
        let doc = xml::metadata(raw)?;
        for node in doc
            .one(MD, "IDPSSODescriptor")?
            .children()
            .filter(|n| n.is(MD, "SingleSignOnService"))
        {
            if matches!(node.get("Binding"), Some(REDIRECT | POST)) {
                services.push(json!([node.get("Binding"), node.get("Location")]));
            }
        }
    } else if let Some(list) = idp["singleSignOnService"].as_array() {
        for node in list
            .iter()
            .filter(|v| matches!(string(v, "Binding"), Some(REDIRECT | POST)))
        {
            services.push(json!([node["Binding"], node["Location"]]));
        }
    }
    let mut format = cfg["identifierFormat"].clone();
    let mut consumers = Vec::new();
    if let Some(raw) = string(sp, "metadata") {
        let doc = xml::metadata(raw)?;
        let descriptor = doc.one(MD, "SPSSODescriptor")?;
        if let Some(n) = descriptor.children().find(|n| n.is(MD, "NameIDFormat")) {
            format = n.text()?.into();
        }
        for n in descriptor
            .children()
            .filter(|n| n.is(MD, "AssertionConsumerService") && n.get("Binding") == Some(POST))
        {
            consumers.push(n.get("Location").map(String::from));
        }
    }
    Ok(json!([
        cfg["audience"],
        idp["entityID"],
        cfg["entryPoint"],
        cfg["binding"],
        services,
        entity(cfg)?,
        format,
        consumers,
        cfg["wantAssertionsSigned"] != false
    ]))
}
pub(crate) fn prepare(cfg: &mut Value, location: &str) -> Result<()> {
    if !cfg.is_object() {
        return Err(invalid());
    }
    if let Some(raw) = string(&cfg["idpMetadata"], "metadata") {
        if raw.len() > 102400 {
            return Err(invalid());
        }
        let doc = xml::metadata(raw)?;
        if !doc.is(MD, "EntityDescriptor") {
            return Err(invalid());
        }
        let idp = doc.one(MD, "IDPSSODescriptor")?;
        cfg["idpMetadata"]["entityID"] = doc.req("entityID")?.into();
        // Never fall back to a stale endpoint or key from manual configuration.
        cfg["entryPoint"] = Value::Null;
        cfg["binding"] = Value::Null;
        let mut certs = vec![];
        for node in idp.children() {
            if node.is(MD, "KeyDescriptor") && node.get("use").is_none_or(|u| u == "signing") {
                let data = node.one(DS, "KeyInfo")?.one(DS, "X509Data")?;
                for cert in data.children().filter(|c| c.is(DS, "X509Certificate")) {
                    certs.push(cert.text()?);
                }
            }
            if node.is(MD, "SingleSignOnService")
                && matches!(node.get("Binding"), Some(POST | REDIRECT))
                && (cfg["entryPoint"].is_null() || node.get("Binding") == Some(REDIRECT))
            {
                cfg["entryPoint"] = node.req("Location")?.into();
                cfg["binding"] = node.req("Binding")?.into()
            }
        }
        cfg["idpMetadata"]["cert"] = json!(certs);
    } else if let Some(services) = cfg["idpMetadata"]["singleSignOnService"].as_array() {
        let service = services
            .iter()
            .find(|v| v["Binding"] == REDIRECT)
            .or_else(|| services.iter().find(|v| v["Binding"] == POST))
            .ok_or_else(invalid)?;
        let location = required(service, "Location")?.to_owned();
        cfg["binding"] = service["Binding"].clone();
        cfg["entryPoint"] = location.into();
    }
    if let Some(raw) = string(&cfg["spMetadata"], "metadata") {
        if raw.len() > 102400 {
            return Err(invalid());
        }
        let doc = xml::metadata(raw)?;
        let sp = doc.one(MD, "SPSSODescriptor")?;
        if !doc.is(MD, "EntityDescriptor")
            || !sp.children().any(|s| {
                s.is(MD, "AssertionConsumerService")
                    && s.get("Binding") == Some(POST)
                    && s.get("Location") == Some(location)
            })
        {
            return Err(invalid());
        }
        cfg["spMetadata"]["entityID"] = doc.req("entityID")?.into();
        for (attribute, field) in [
            ("WantAssertionsSigned", "wantAssertionsSigned"),
            ("AuthnRequestsSigned", "authnRequestsSigned"),
        ] {
            if let Some(raw) = sp.get(attribute) {
                cfg[field] = match raw.trim() {
                    "1" | "true" => true,
                    "0" | "false" => false,
                    _ => return Err(invalid()),
                }
                .into();
            }
        }
    }
    required(&cfg["idpMetadata"], "entityID")?;
    entity(cfg)?;
    certificates(cfg)?;
    let u = Url::parse(required(cfg, "entryPoint")?).map_err(|_| invalid())?;
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return Err(bad("INVALID_SAML_CONFIGURATION"));
    }
    let alg = signature_algorithm(cfg)?;
    digest_algorithm(cfg)?;
    if cfg["authnRequestsSigned"] == true {
        sign(cfg, &alg, b"")?;
    }
    Ok(())
}
pub fn request(cfg: &Value, location: &str, id: &str, state: &str) -> Result<Value> {
    let dest = required(cfg, "entryPoint")?;
    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let name_policy = string(cfg, "identifierFormat")
        .map(|v| {
            format!(
                r#"<samlp:NameIDPolicy Format="{}" AllowCreate="true"/>"#,
                esc(v)
            )
        })
        .unwrap_or_default();
    let xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{P}" ID="{}" Version="2.0" IssueInstant="{now}" Destination="{}" AssertionConsumerServiceURL="{}" ProtocolBinding="{POST}"><saml:Issuer xmlns:saml="{A}">{}</saml:Issuer>{name_policy}</samlp:AuthnRequest>"#,
        esc(id),
        esc(dest),
        esc(location),
        esc(entity(cfg)?)
    );
    let mut url = Url::parse(dest).map_err(|_| invalid())?;
    if url.scheme() != "https" {
        return Err(invalid());
    }
    if cfg["binding"] == POST || cfg["spMetadata"]["binding"] == POST {
        let xml = if cfg["authnRequestsSigned"] == true {
            sign_request(cfg, &xml, id)?
        } else {
            xml
        };
        let value = STANDARD.encode(xml);
        let form = format!(
            r#"<!doctype html><form method="post" action="{}"><input type="hidden" name="SAMLRequest" value="{value}"><input type="hidden" name="RelayState" value="{}"><button>Continue</button></form><script>document.forms[0].submit()</script>"#,
            esc(dest),
            esc(state)
        );
        return Ok(json!({"redirect":false,"url":dest,"form":form}));
    }
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(xml.as_bytes()).map_err(|_| invalid())?;
    let mut pairs = url::form_urlencoded::Serializer::new(String::new());
    pairs
        .append_pair(
            "SAMLRequest",
            &STANDARD.encode(encoder.finish().map_err(|_| invalid())?),
        )
        .append_pair("RelayState", state);
    let mut query = pairs.finish();
    if cfg["authnRequestsSigned"] == true {
        let alg = signature_algorithm(cfg)?;
        query = url::form_urlencoded::Serializer::new(query)
            .append_pair("SigAlg", &alg)
            .finish();
        let signature = sign(cfg, &alg, query.as_bytes())?;
        query = url::form_urlencoded::Serializer::new(query)
            .append_pair("Signature", &signature)
            .finish();
    }
    if let Some(existing) = url.query() {
        query = format!("{existing}&{query}")
    }
    url.set_query(Some(&query));
    Ok(json!({"redirect":true,"url":url}))
}
fn time(v: &str) -> Result<i64> {
    DateTime::parse_from_rfc3339(v)
        .map(|v| v.timestamp_millis())
        .map_err(|_| invalid())
}
pub fn validate_time(start: Option<&str>, end: &str, now: i64, skew: i64) -> Result<i64> {
    let end = time(end)?;
    let start = start.map(time).transpose()?;
    if skew < 0
        || start.is_some_and(|t| t >= end || now.saturating_add(skew) < t)
        || now >= end.saturating_add(skew)
    {
        return Err(bad("INVALID_SAML_TIMESTAMP"));
    }
    Ok(end.saturating_add(skew))
}
fn binding(node: &Node, req: Option<&str>) -> Result<()> {
    if node.get("InResponseTo") != req {
        return Err(bad("SAML_REQUEST_MISMATCH"));
    }
    Ok(())
}
pub(crate) struct Assertion {
    pub claims: Value,
    pub id: String,
    pub expires: i64,
}
pub(crate) fn validate(
    encoded: &str,
    cfg: &Value,
    location: &str,
    req: Option<&str>,
    skew: i64,
) -> Result<Assertion> {
    if encoded.len() > 256 * 1024 {
        return Err(invalid());
    }
    let data = xml::decode(encoded)?;
    let root = xml::parse(std::str::from_utf8(&data).map_err(|_| invalid())?)?;
    if !root.is(P, "Response")
        || root.count("Response") != 1
        || root.count("Assertion") != 1
        || root.count("EncryptedAssertion") != 0
        || root.req("Version")? != "2.0"
        || root.req("Destination")? != location
        || root.one(P, "Status")?.one(P, "StatusCode")?.req("Value")?
            != "urn:oasis:names:tc:SAML:2.0:status:Success"
    {
        return Err(invalid());
    }
    let a = root.one(A, "Assertion")?;
    let keys = certificates(cfg)?;
    let response_signed = xml::verify(&root, &keys)?;
    let assertion_signed = xml::verify(a, &keys)?;
    if !assertion_signed && (!response_signed || cfg["wantAssertionsSigned"] != false)
        || root.count("Signature") != usize::from(response_signed) + usize::from(assertion_signed)
    {
        return Err(bad("SIGNATURE_REQUIRED"));
    }
    let issuer = required(&cfg["idpMetadata"], "entityID")?;
    if a.req("Version")? != "2.0"
        || a.one(A, "Issuer")?.text()? != issuer
        || root
            .optional(A, "Issuer")?
            .map(Node::text)
            .transpose()?
            .is_some_and(|i| i != issuer)
    {
        return Err(bad("INVALID_ISSUER"));
    }
    binding(&root, req)?;
    let now = Utc::now().timestamp_millis();
    let conditions = a.one(A, "Conditions")?;
    let expires = validate_time(
        conditions.get("NotBefore"),
        conditions.req("NotOnOrAfter")?,
        now,
        skew,
    )?;
    let expected = string(cfg, "audience").unwrap_or(entity(cfg)?);
    let mut found = false;
    for group in conditions
        .children()
        .filter(|c| c.is(A, "AudienceRestriction"))
    {
        if !group
            .children()
            .any(|n| n.is(A, "Audience") && n.text().is_ok_and(|s| s == expected))
        {
            return Err(bad("INVALID_AUDIENCE"));
        }
        found = true;
    }
    if !found {
        return Err(bad("MISSING_AUDIENCE"));
    }
    let subject = a.one(A, "Subject")?;
    let name = subject.one(A, "NameID")?.text()?;
    let confirmation = subject.one(A, "SubjectConfirmation")?;
    let d = confirmation.one(A, "SubjectConfirmationData")?;
    if confirmation.req("Method")? != "urn:oasis:names:tc:SAML:2.0:cm:bearer"
        || d.req("Recipient")? != location
        || name.trim().is_empty()
    {
        return Err(bad("INVALID_RECIPIENT"));
    }
    binding(d, req)?;
    validate_time(d.get("NotBefore"), d.req("NotOnOrAfter")?, now, skew)?;
    let mut claims = json!({});
    for stmt in a.children().filter(|c| c.is(A, "AttributeStatement")) {
        for attr in stmt.children().filter(|c| c.is(A, "Attribute")) {
            let key = attr.req("Name")?;
            if claims.get(key).is_some() {
                return Err(invalid());
            }
            let values = attr
                .children()
                .filter(|c| c.is(A, "AttributeValue"))
                .map(Node::text)
                .collect::<Result<Vec<_>>>()?;
            claims[key] = if values.len() == 1 {
                values[0].clone().into()
            } else {
                json!(values)
            };
        }
    }
    claims["sub"] = name.clone().into();
    claims["nameID"] = name.into();
    Ok(Assertion {
        claims,
        id: a.req("ID")?.into(),
        expires,
    })
}
fn signature_algorithm(cfg: &Value) -> Result<String> {
    let raw = string(cfg, "signatureAlgorithm").unwrap_or("sha256");
    let prefix = "http://www.w3.org/2001/04/xmldsig-more#";
    let alg = match raw.strip_prefix(prefix).unwrap_or(raw) {
        "sha256" | "rsa-sha256" => "rsa-sha256",
        "sha384" | "rsa-sha384" => "rsa-sha384",
        "sha512" | "rsa-sha512" => "rsa-sha512",
        "ecdsa-sha256" => "ecdsa-sha256",
        "ecdsa-sha384" => "ecdsa-sha384",
        _ => return Err(invalid()),
    };
    Ok(format!("{prefix}{alg}"))
}
fn digest_algorithm(cfg: &Value) -> Result<&'static str> {
    match string(cfg, "digestAlgorithm").unwrap_or("sha256") {
        "sha256" | "http://www.w3.org/2001/04/xmlenc#sha256" => {
            Ok("http://www.w3.org/2001/04/xmlenc#sha256")
        }
        "sha384" | "http://www.w3.org/2001/04/xmldsig-more#sha384" => {
            Ok("http://www.w3.org/2001/04/xmldsig-more#sha384")
        }
        "sha512" | "http://www.w3.org/2001/04/xmlenc#sha512" => {
            Ok("http://www.w3.org/2001/04/xmlenc#sha512")
        }
        _ => Err(invalid()),
    }
}
fn sign(cfg: &Value, algorithm: &str, input: &[u8]) -> Result<String> {
    use rsa::{
        RsaPrivateKey,
        pkcs1::DecodeRsaPrivateKey,
        pkcs1v15::SigningKey,
        pkcs8::DecodePrivateKey,
        signature::{RandomizedSigner, SignatureEncoding},
        traits::PublicKeyParts,
    };
    let pem = string(&cfg["spMetadata"], "privateKey")
        .or_else(|| string(cfg, "privateKey"))
        .ok_or_else(invalid)?;
    let key = RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|_| invalid())?;
    if key.n().bits() < 2048 {
        return Err(invalid());
    }
    let signature = match algorithm.rsplit('#').next() {
        Some("rsa-sha256") => SigningKey::<Sha256>::new(key).try_sign_with_rng(&mut OsRng, input),
        Some("rsa-sha384") => {
            SigningKey::<sha2::Sha384>::new(key).try_sign_with_rng(&mut OsRng, input)
        }
        Some("rsa-sha512") => {
            SigningKey::<sha2::Sha512>::new(key).try_sign_with_rng(&mut OsRng, input)
        }
        _ => return Err(invalid()),
    }
    .map_err(|_| invalid())?;
    Ok(STANDARD.encode(signature.to_bytes()))
}
fn sign_request(cfg: &Value, raw: &str, id: &str) -> Result<String> {
    let canonical = xml::parse(raw)?.canonical(None);
    let alg = signature_algorithm(cfg)?;
    let digest_alg = digest_algorithm(cfg)?;
    let digest = match digest_alg.rsplit('#').next() {
        Some("sha256") => STANDARD.encode(Sha256::digest(canonical)),
        Some("sha384") => STANDARD.encode(sha2::Sha384::digest(canonical)),
        Some("sha512") => STANDARD.encode(sha2::Sha512::digest(canonical)),
        _ => return Err(invalid()),
    };
    let info = format!(
        r##"<ds:SignedInfo xmlns:ds="{DS}"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{alg}"/><ds:Reference URI="#{}"><ds:Transforms><ds:Transform Algorithm="{DS}enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="{digest_alg}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##,
        esc(id)
    );
    let signature = sign(cfg, &alg, xml::parse(&info)?.canonical(None).as_bytes())?;
    Ok(raw.replacen("</saml:Issuer>",&format!(r#"</saml:Issuer><ds:Signature xmlns:ds="{DS}">{info}<ds:SignatureValue>{signature}</ds:SignatureValue></ds:Signature>"#),1))
}
