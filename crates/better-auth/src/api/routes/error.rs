//! `GET /error`

use std::sync::LazyLock;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AuthResponse, EndpointDef, ErrorPageOptions};
use better_auth_utils::url::append_query_params;
use bytes::Bytes;
use http::header::{CONTENT_TYPE, LOCATION};
use http::{HeaderName, StatusCode};
use regex::{Captures, Regex};
use url::{Url, form_urlencoded};

use super::builder::Route;
use super::email_verification::encode_uri_component;
use crate::context::helpers::{env_of, request_url};

static ENTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^&(?:amp|lt|gt|quot|#39|#x[0-9a-fA-F]+|#[0-9]+);").expect("the pattern is valid")
});

/// Escapes text for HTML. Entities in it stay as they are.
fn sanitize(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for (index, character) in input.char_indices() {
        match character {
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            '&' if !ENTITY.is_match(&input[index..]) => output.push_str("&amp;"),
            _ => output.push(character),
        }
    }
    output
}

fn is_safe_code(code: &str) -> bool {
    let is_safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '\'' | '_' | '-');
    !code.is_empty() && code.chars().all(is_safe)
}

/// Shows why signing in failed.
pub fn error() -> EndpointDef {
    Route::get("/error")
        .hidden()
        .describe("Displays an error page")
        .handle(|ctx| async move { respond(&ctx) })
}

fn respond(ctx: &AuthEndpointContext) -> Result<AuthResponse> {
    let request = ctx.request.as_deref();
    let url = request.map(request_url).unwrap_or_default();
    let url = Url::parse(&url).map_err(Error::other)?;
    let parameter = |name: &str| {
        let mut pairs = url.query_pairs();
        let value = pairs.find(|(key, _)| key == name)?.1.into_owned();
        (!value.is_empty()).then_some(value)
    };
    let code = parameter("error").filter(|code| is_safe_code(code));
    let code = code.unwrap_or_else(|| "UNKNOWN".into());
    let description = parameter("error_description");
    let mut params = vec![("error", code.as_str())];
    params.extend(
        description
            .as_deref()
            .map(|text| ("error_description", text)),
    );

    let options = &ctx.context.options.on_api_error;
    if let Some(error_url) = options.error_url.as_deref().filter(|url| !url.is_empty()) {
        let url = append_query_params(error_url, params).map_err(Error::other)?;
        return redirect(&url);
    }
    if env_of(&ctx.context).is_production() && options.customize_default_error_page.is_none() {
        let mut query = form_urlencoded::Serializer::new(String::new());
        return redirect(&format!("/?{}", query.extend_pairs(params).finish()));
    }
    let description = description.as_deref().map(sanitize);
    let page = options.customize_default_error_page.as_ref();
    let html = render(page, &code, description.as_deref());
    response(StatusCode::OK, (CONTENT_TYPE, "text/html"), html.into())
}

fn response(
    status: StatusCode,
    (name, value): (HeaderName, &str),
    body: Bytes,
) -> Result<AuthResponse> {
    let response = http::Response::builder().status(status).header(name, value);
    response.body(body).map_err(Error::other)
}

fn redirect(url: &str) -> Result<AuthResponse> {
    response(StatusCode::FOUND, (LOCATION, url), Bytes::new())
}

/// The page with `{{name}}` and `{{name|default}}` for what it shows, and
/// `{{#name}}` to `{{/name}}` around parts that can be left out.
const TEMPLATE: &str = include_str!("error_page.html");

static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{(\w+)(?:\|([^}]*))?\}\}").expect("the pattern is valid"));

/// Keeps or removes a part of the page.
fn section(template: &str, name: &str, is_shown: bool) -> String {
    let (start, end) = (format!("{{{{#{name}}}}}"), format!("{{{{/{name}}}}}"));
    let (before, rest) = template.split_once(&start).expect("the section exists");
    let (inner, after) = rest.split_once(&end).expect("the section ends");
    let inner = if is_shown { inner } else { "" };
    format!("{before}{inner}{after}")
}

/// The code and description must be safe to show.
fn render(page: Option<&ErrorPageOptions>, code: &str, description: Option<&str>) -> String {
    let default = ErrorPageOptions::default();
    let page = page.unwrap_or(&default);
    let template = section(TEMPLATE, "grid", page.disable_background_grid != Some(true));
    let has_corners = page.disable_corner_decorations != Some(true);
    let template = section(&template, "corners", has_corners);
    let template = section(&template, "fallback", description.is_none());

    let question = encode_uri_component(&format!("What does the error code {code} mean?"));
    let encoded_code = encode_uri_component(code);
    let (colors, size, font) = (&page.colors, &page.size, &page.font);
    let hidden_border = "transparent".to_owned();
    let title_border = match page.disable_title_border {
        Some(true) => &Some(hidden_border),
        _ => &colors.title_border,
    };
    // In one pass, so that placeholders in the description stay as they are.
    let html = PLACEHOLDER.replace_all(&template, |captures: &Captures<'_>| {
        let custom = match &captures[1] {
            "code" => return code.to_owned(),
            "encodedCode" => return encoded_code.clone(),
            "question" => return question.clone(),
            "description" => return description.unwrap_or_default().to_owned(),
            "background" => &colors.background,
            "foreground" => &colors.foreground,
            "primary" => &colors.primary,
            "primaryForeground" => &colors.primary_foreground,
            "mutedForeground" => &colors.muted_foreground,
            "border" => &colors.border,
            "destructive" => &colors.destructive,
            "titleBorder" => title_border,
            "titleColor" => &colors.title_color,
            "gridColor" => &colors.grid_color,
            "cardBackground" => &colors.card_background,
            "cornerBorder" => &colors.corner_border,
            "radiusSm" => &size.radius_sm,
            "textSm" => &size.text_sm,
            "text2xl" => &size.text_2xl,
            "text4xl" => &size.text_4xl,
            "text6xl" => &size.text_6xl,
            "defaultFamily" => &font.default_family,
            "monoFamily" => &font.mono_family,
            name => unreachable!("the page has no {name}"),
        };
        let custom = custom.as_deref().filter(|value| !value.is_empty());
        let default = captures.get(2).map_or("", |default| default.as_str());
        custom.unwrap_or(default).to_owned()
    });
    html.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_but_keeps_entities() {
        assert_eq!(
            sanitize(r#"<a href="x">'&' &lt; &#39; &#x2F; &unknown;"#),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39; &lt; &#39; &#x2F; &amp;unknown;"
        );
    }

    #[test]
    fn fills_in_every_placeholder() {
        let html = render(None, "CODE", None);
        assert!(!html.contains("{{") && !html.contains("}}"));
        assert!(html.contains("--primary: black;"));
        assert!(html.contains("We encountered an unexpected error."));
        assert!(html.contains("Corner decorations"));

        let page = ErrorPageOptions {
            disable_title_border: Some(true),
            disable_corner_decorations: Some(true),
            ..Default::default()
        };
        let html = render(Some(&page), "CODE", Some("{{code}} broke"));
        assert!(html.contains("{{code}} broke"));
        assert!(html.contains("border: 2px solid transparent;"));
        assert!(!html.contains("Corner decorations"));
        assert!(!html.contains("We encountered an unexpected error."));
    }
}
