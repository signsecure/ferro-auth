//! How ids are generated, stored, and returned.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use uuid::Uuid;

use super::config::CustomIdGenerator;
use super::types::DbAdapter;
use super::utils::needs_default;
use crate::db::schema::{DBFieldAttribute, DBFieldType, FieldDefault};
use crate::db::value::DbValue;
use crate::env::logger;
use crate::types::{AsyncCallback, BetterAuthOptions, Callback, GenerateId, GenerateIdParams};
use crate::utils::generate_id;

/// What decides how ids are generated.
#[derive(Debug, Clone, Default)]
pub struct IdFieldConfig {
    /// The strategy the user configured.
    pub generate_id: Option<GenerateId>,
    /// Leaves ids to the database.
    pub disable_id_generation: bool,
    /// The generator of the adapter, used when the user configured none.
    pub custom_id_generator: Option<CustomIdGenerator>,
    /// Whether the database generates UUIDs.
    pub supports_uuids: bool,
}

/// The id field of a model.
#[derive(Debug, Clone)]
pub struct IdField {
    config: IdFieldConfig,
    /// The schema key of the model.
    model: String,
    /// Whether the caller provides the id.
    force_allow_id: bool,
}

impl IdField {
    /// The id field of the model with this schema key. Set `force_allow_id`
    /// when the caller provides an id that must be kept.
    pub fn new(config: IdFieldConfig, model: impl Into<String>, force_allow_id: bool) -> Self {
        Self {
            config,
            model: model.into(),
            force_allow_id,
        }
    }

    fn is_serial(&self) -> bool {
        matches!(self.config.generate_id, Some(GenerateId::Serial))
    }

    fn is_uuid(&self) -> bool {
        matches!(self.config.generate_id, Some(GenerateId::Uuid))
    }

    /// The type of the column.
    pub fn field_type(&self) -> DBFieldType {
        if self.is_serial() {
            DBFieldType::Number
        } else {
            DBFieldType::String
        }
    }

    /// Whether ids are generated here rather than by the database.
    pub fn generates_id(&self) -> bool {
        if self.config.disable_id_generation {
            false
        } else if self.is_serial() {
            // A provided id is stored instead of a generated one.
            self.force_allow_id
        } else if self.is_uuid() {
            !self.config.supports_uuids
        } else {
            true
        }
    }

    /// Generates an id, or returns `None` when the database does.
    pub fn default_value(&self) -> Option<String> {
        if !self.generates_id() {
            return None;
        }
        match &self.config.generate_id {
            Some(GenerateId::Disabled | GenerateId::Serial) => None,
            Some(GenerateId::Custom(generate)) => generate(GenerateIdParams {
                model: &self.model,
                size: None,
            }),
            Some(GenerateId::Uuid) => Some(Uuid::new_v4().to_string()),
            None => Some(match &self.config.custom_id_generator {
                Some(generate) => generate(&self.model),
                None => generate_id(None),
            }),
        }
    }

    /// Converts an id to store. `None` leaves it to the database.
    pub fn transform_input(&self, value: Option<DbValue>) -> Option<DbValue> {
        let value = value.filter(|value| !value.is_falsy())?;
        if self.is_serial() {
            let number = value.to_number();
            return (!number.is_nan()).then(|| DbValue::number(number));
        }
        if !self.is_uuid() {
            return Some(value);
        }
        if self.generates_id() && !self.force_allow_id {
            return Some(value);
        }
        if self.config.disable_id_generation {
            return None;
        }
        if self.force_allow_id
            && let Some(id) = value.as_str()
        {
            if is_uuid(id) {
                return Some(value);
            }
            logger().warn(
                "[Adapter Factory] - Invalid UUID value for field `id` provided when `forceAllowId` is true. Generating a new UUID.",
                &[],
            );
        }
        let database_generates = self.config.supports_uuids;
        (!database_generates && value.as_str().is_none()).then(|| Uuid::new_v4().to_string().into())
    }

    /// The id for a new row, generated when the caller provides none.
    pub(super) fn create_input(&self, value: Option<DbValue>) -> Option<DbValue> {
        let value = if needs_default(value.as_ref(), Some(self.generates_id())) {
            self.default_value().map(DbValue::from).or(value)
        } else {
            value
        };
        self.transform_input(value)
    }

    /// Converts a stored id to the string callers receive.
    pub fn transform_output(&self, value: Option<DbValue>) -> Option<DbValue> {
        value
            .filter(|value| !value.is_falsy())
            .map(|value| value.to_id_string().into())
    }

    /// The field in the form of a declared one.
    pub fn attributes(&self) -> DBFieldAttribute {
        let generated = self.clone();
        let input = self.clone();
        let output = self.clone();
        DBFieldAttribute {
            default_value: self.generates_id().then(|| {
                FieldDefault::Function(Callback(Arc::new(move || generated.default_value().into())))
            }),
            ..DBFieldAttribute::new(self.field_type())
                .required(self.generates_id())
                .transform_input(AsyncCallback::from_async(move |value| {
                    std::future::ready(Ok(input.transform_input(value)))
                }))
                .transform_output(AsyncCallback::from_async(move |value| {
                    std::future::ready(Ok(output.transform_output(value)))
                }))
        }
    }
}

/// Whether a text is a UUID of version 1 to 5 in the RFC 9562 variant.
fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && Uuid::try_parse(text).is_ok()
        && matches!(text.as_bytes()[14], b'1'..=b'5')
        && matches!(text.as_bytes()[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B')
}

/// Encodes a digest as an id that the configured strategy keeps when the row is
/// created with [`force_allow_id`](super::CreateArgs::force_allow_id).
///
/// Single-use records derive their id from the value they guard, so that a
/// second insert fails. An id that does not fit the strategy would be replaced
/// by a fresh one, and every insert would succeed. The digest becomes:
///
/// - with UUIDs, a UUID of version 5 made of the first 16 bytes;
/// - where the column of `target` only accepts ObjectIds, the hex form of the
///   first 12 bytes;
/// - otherwise, base64url.
///
/// With serial ids the database still assigns a number, so the record is not
/// single-use. This logs a warning once per process.
///
/// `digest` should be at least 16 bytes long. `target` is the adapter the row
/// is written with and its model.
pub fn encode_deterministic_id(
    digest: &[u8],
    options: &BetterAuthOptions,
    target: Option<(&dyn DbAdapter, &str)>,
) -> String {
    static WARNED: AtomicBool = AtomicBool::new(false);

    let strategy = &options.advanced.database.generate_id;
    if matches!(strategy, Some(GenerateId::Serial)) && !WARNED.swap(true, Ordering::Relaxed) {
        logger().warn(
            "Single-use checks (such as SAML assertion IDs, DPoP proofs, and private_key_jwt assertions) need string ids and are not enforced with `advanced.database.generateId: \"serial\"`.",
            &[],
        );
    }
    if target.is_some_and(|(adapter, model)| adapter.uses_object_id_key(model)) {
        return hex::encode(&digest[..digest.len().min(12)]);
    }
    if !matches!(strategy, Some(GenerateId::Uuid)) {
        return URL_SAFE_NO_PAD.encode(digest);
    }
    let mut bytes = [0; 16];
    let length = digest.len().min(16);
    bytes[..length].copy_from_slice(&digest[..length]);
    uuid::Builder::from_bytes(bytes)
        .with_variant(uuid::Variant::RFC4122)
        .with_version(uuid::Version::Sha1)
        .into_uuid()
        .to_string()
}
