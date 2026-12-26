//! RFC 6238 time-based one-time passwords.
use crate::common::*;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
#[derive(Clone, Copy, Debug, Default)]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}
#[derive(Clone, Copy, Debug)]
pub struct Totp {
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub window: u32,
}
impl Default for Totp {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            window: 1,
        }
    }
}
impl Totp {
    fn check(&self) -> Result<()> {
        if !(6..=8).contains(&self.digits) || self.period == 0 || self.window > 100 {
            return Err(Error::msg("Invalid TOTP options"));
        }
        Ok(())
    }
    pub fn decode(secret: &str) -> Result<Vec<u8>> {
        BASE32_NOPAD
            .decode(secret.trim_end_matches('=').to_ascii_uppercase().as_bytes())
            .map_err(Error::other)
    }
    pub fn generate(&self, secret: &[u8], seconds: u64) -> Result<String> {
        self.check()?;
        self.at(secret, seconds / self.period)
    }
    fn at(&self, secret: &[u8], counter: u64) -> Result<String> {
        macro_rules! mac {
            ($t:ty) => {{
                let mut mac = Hmac::<$t>::new_from_slice(secret).map_err(Error::other)?;
                mac.update(&counter.to_be_bytes());
                mac.finalize().into_bytes().to_vec()
            }};
        }
        let bytes = match self.algorithm {
            Algorithm::Sha1 => mac!(Sha1),
            Algorithm::Sha256 => mac!(Sha256),
            Algorithm::Sha512 => mac!(Sha512),
        };
        let offset = (bytes[bytes.len() - 1] & 15) as usize;
        let value = u32::from_be_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .expect("HMAC has at least 20 bytes"),
        ) & 0x7fff_ffff;
        Ok(format!(
            "{:0width$}",
            value % 10_u32.pow(self.digits),
            width = self.digits as usize
        ))
    }
    pub fn verify(&self, secret: &[u8], code: &str, seconds: u64) -> Result<Option<u64>> {
        self.check()?;
        let step = seconds / self.period;
        let mut matched = None;
        for i in step.saturating_sub(self.window.into())..=step.saturating_add(self.window.into()) {
            if equal(&self.at(secret, i)?, code) {
                matched = Some(i)
            }
        }
        Ok(matched)
    }
    pub fn uri(&self, secret: &[u8], issuer: &str, email: &str) -> Result<String> {
        self.check()?;
        let enc = |s: &str| {
            percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
                .replace("%2E", ".")
                .replace("%2D", "-")
                .replace("%5F", "_")
        };
        let issuer = enc(issuer);
        let label = enc(email);
        let algorithm = match self.algorithm {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        };
        Ok(format!(
            "otpauth://totp/{issuer}:{label}?secret={}&issuer={issuer}&algorithm={algorithm}&digits={}&period={}",
            BASE32_NOPAD.encode(secret),
            self.digits,
            self.period
        ))
    }
}
