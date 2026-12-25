//! Exchange a signed session cookie for a bearer credential and back.
use crate::common::*;
use better_auth_crypto::cookies::{
    parse_set_cookie_header, set_request_cookie, sign_cookie_value, verify_signed_cookie_value,
};
use http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use percent_encoding::percent_decode_str;

#[derive(Clone, Copy, Default, Debug)]
pub struct BearerPlugin {
    /// Accept only bearer credentials that include a valid cookie signature.
    pub require_signature: bool,
}

impl BearerPlugin {
    async fn authenticate(self, c: Hook) -> Result<Outcome> {
        let request = c
            .request
            .as_ref()
            .map(|r| r.headers())
            .unwrap_or(&c.headers);
        let Some((scheme, token)) = request
            .get(AUTHORIZATION)
            .or_else(|| c.headers.get(AUTHORIZATION))
            .and_then(|h| h.to_str().ok())
            .and_then(|v| v.split_once(' '))
        else {
            return Ok(Outcome::Continue);
        };
        let token = token.trim();
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Ok(Outcome::Continue);
        }
        let secret = c.context.secret.0.as_str().into();
        let mut headers = request.clone();
        let signed = if token.contains('.') {
            let Ok(signed) = percent_decode_str(token).decode_utf8() else {
                return Ok(Outcome::Continue);
            };
            if verify_signed_cookie_value(&signed, &secret).is_none() {
                return Ok(Outcome::Continue);
            }
            signed.into_owned()
        } else if self.require_signature {
            // Keep the original cookie when another transport has also
            // proposed a header patch for this request.
            if !headers.contains_key(COOKIE) {
                headers.insert(COOKIE, http::HeaderValue::from_static(""));
            }
            return Ok(Outcome::Patch(Box::new(EndpointContextPatch {
                headers: Some(headers),
                ..Default::default()
            })));
        } else {
            sign_cookie_value(token, &secret).map_err(Error::other)?
        };
        set_request_cookie(
            &mut headers,
            &c.context.auth_cookies.session_token.name,
            &signed,
        );
        Ok(Outcome::Patch(Box::new(EndpointContextPatch {
            headers: Some(headers),
            ..Default::default()
        })))
    }
}
impl Plugin for BearerPlugin {
    fn id(&self) -> &str {
        "bearer"
    }
    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            before: vec![hook(self, &[], Self::authenticate)],
            after: vec![hook(self, &[], |_, c| async move {
                let name = &c.context.auth_cookies.session_token.name;
                let headers = c.response_headers();
                let token = headers
                    .get_all(SET_COOKIE)
                    .iter()
                    .rev()
                    .filter_map(|h| h.to_str().ok())
                    .find_map(|s| parse_set_cookie_header(s).shift_remove(name));
                if let Some(cookie) = token
                    && cookie.max_age != Some(0)
                    && !cookie.value.is_empty()
                {
                    expose(&c, "set-auth-token", &cookie.value)?
                }
                Ok(Outcome::Continue)
            })],
        }
    }
}
