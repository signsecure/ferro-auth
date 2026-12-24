//! Ported from `packages/core/src/db/adapter/get-id-field.test.ts`.

use std::sync::Arc;

use super::*;
use crate::db::schema::DBFieldType;
use crate::db::value::DbValue;
use crate::env::console::capture::Capture;
use crate::test_utils::NullAdapter;
use crate::types::{BetterAuthOptions, Callback, GenerateId};

fn custom(id: &'static str) -> GenerateId {
    GenerateId::Custom(Callback(Arc::new(move |_| Some(id.to_owned()))))
}

fn config(generate_id: Option<GenerateId>) -> IdFieldConfig {
    IdFieldConfig {
        generate_id,
        ..Default::default()
    }
}

fn with_adapter_generator(generate_id: Option<GenerateId>) -> IdFieldConfig {
    IdFieldConfig {
        custom_id_generator: Some(Callback(Arc::new(|_| "adapter-id".to_owned()))),
        ..config(generate_id)
    }
}

fn field(config: IdFieldConfig) -> IdField {
    IdField::new(config, "user", false)
}

fn looks_like_uuid(value: &str) -> bool {
    value.len() == 36 && uuid::Uuid::try_parse(value).is_ok()
}

mod default_value_priority {
    use super::*;

    #[test]
    fn is_unset_when_id_generation_is_disabled() {
        let field = field(IdFieldConfig {
            disable_id_generation: true,
            ..config(None)
        });
        assert!(field.attributes().default_value.is_none());
    }

    #[test]
    fn returns_nothing_when_generate_id_is_disabled() {
        assert_eq!(
            field(config(Some(GenerateId::Disabled))).default_value(),
            None
        );
    }

    #[test]
    fn returns_nothing_for_serial_ids() {
        assert_eq!(
            field(config(Some(GenerateId::Serial))).default_value(),
            None
        );
    }

    #[test]
    fn prefers_the_users_function_over_the_adapters_generator() {
        let field = field(with_adapter_generator(Some(custom("fn-id"))));
        assert_eq!(field.default_value().as_deref(), Some("fn-id"));
    }

    #[test]
    fn prefers_uuids_over_the_adapters_generator() {
        let field = field(with_adapter_generator(Some(GenerateId::Uuid)));
        assert!(looks_like_uuid(&field.default_value().unwrap()));
    }

    #[test]
    fn uses_the_adapters_generator_when_the_user_configured_nothing() {
        let field = field(with_adapter_generator(None));
        assert_eq!(field.default_value().as_deref(), Some("adapter-id"));
    }

    #[test]
    fn falls_back_to_default_id_generation() {
        let id = field(config(None)).default_value().unwrap();
        assert!(!id.is_empty());
        assert!(!looks_like_uuid(&id));
    }
}

mod type_and_required {
    use super::*;

    #[test]
    fn is_a_number_for_serial_ids() {
        let attributes = field(config(Some(GenerateId::Serial))).attributes();
        assert_eq!(attributes.field_type, DBFieldType::Number);
        assert_eq!(attributes.required, Some(false));
    }

    #[test]
    fn is_a_string_by_default() {
        let attributes = field(config(None)).attributes();
        assert_eq!(attributes.field_type, DBFieldType::String);
        assert_eq!(attributes.required, Some(true));
    }

    #[test]
    fn does_not_generate_uuids_the_database_generates() {
        let attributes = field(IdFieldConfig {
            supports_uuids: true,
            ..config(Some(GenerateId::Uuid))
        })
        .attributes();
        assert_eq!(attributes.required, Some(false));
        assert!(attributes.default_value.is_none());
    }
}

mod transform_input {
    use super::*;

    #[test]
    fn returns_nothing_for_falsy_values() {
        let field = field(config(None));
        assert_eq!(field.transform_input(None), None);
        assert_eq!(field.transform_input(Some(DbValue::Null)), None);
        assert_eq!(field.transform_input(Some("".into())), None);
    }

    #[test]
    fn returns_the_value_as_is_by_default() {
        let value = Some(DbValue::from("some-id"));
        assert_eq!(field(config(None)).transform_input(value.clone()), value);
    }

    #[test]
    fn converts_strings_to_numbers_for_serial_ids() {
        let field = field(config(Some(GenerateId::Serial)));
        assert_eq!(field.transform_input(Some("42".into())), Some(42.into()));
    }

    #[test]
    fn returns_nothing_for_non_numeric_serial_ids() {
        let field = field(config(Some(GenerateId::Serial)));
        assert_eq!(field.transform_input(Some("not-a-number".into())), None);
    }

    fn uuid_config(supports_uuids: bool) -> IdFieldConfig {
        IdFieldConfig {
            supports_uuids,
            ..config(Some(GenerateId::Uuid))
        }
    }

    #[test]
    fn returns_a_generated_uuid_as_is() {
        let uuid = Some(DbValue::from(uuid::Uuid::new_v4().to_string()));
        let field = field(uuid_config(false));
        assert_eq!(field.transform_input(uuid.clone()), uuid);
    }

    #[test]
    fn returns_nothing_when_the_database_generates_uuids() {
        let field = field(uuid_config(true));
        assert_eq!(field.transform_input(Some("some-value".into())), None);
    }

    #[test]
    fn accepts_a_valid_uuid_when_ids_are_allowed() {
        let uuid = Some(DbValue::from(uuid::Uuid::new_v4().to_string()));
        let field = IdField::new(uuid_config(false), "user", true);
        assert_eq!(field.transform_input(uuid.clone()), uuid);
    }

    #[test]
    fn generates_a_uuid_for_a_non_string_value() {
        let field = IdField::new(uuid_config(false), "user", true);
        let id = field.transform_input(Some(123.into())).unwrap();
        assert!(looks_like_uuid(id.as_str().unwrap()));
    }
}

/// See <https://github.com/better-auth/better-auth/issues/10624>.
mod deterministic_ids {
    use super::*;

    fn digest(seed: u32) -> Vec<u8> {
        (0..32)
            .map(|i| ((seed * 31 + i * 7) & 0xff) as u8)
            .collect()
    }

    fn options(generate_id: Option<GenerateId>) -> BetterAuthOptions {
        let mut options = BetterAuthOptions::default();
        options.advanced.database.generate_id = generate_id;
        options
    }

    #[test]
    fn keeps_the_id_under_every_string_strategy() {
        for (name, generate_id, supports_uuids) in [
            ("default", None, false),
            ("function", Some(custom("custom")), false),
            ("disabled", Some(GenerateId::Disabled), false),
            ("uuid", Some(GenerateId::Uuid), false),
            ("database-generated uuid", Some(GenerateId::Uuid), true),
        ] {
            let options = options(generate_id.clone());
            let id = encode_deterministic_id(&digest(1), &options, None);
            let config = IdFieldConfig {
                supports_uuids,
                ..config(generate_id)
            };
            let field = IdField::new(config, "user", true);
            let stored = field.transform_input(Some(id.as_str().into()));
            assert_eq!(stored, Some(id.as_str().into()), "{name}");
            assert_eq!(encode_deterministic_id(&digest(1), &options, None), id);
            assert_ne!(encode_deterministic_id(&digest(2), &options, None), id);
        }
    }

    /// An adapter whose verification table is keyed by ObjectId.
    ///
    /// See <https://github.com/better-auth/better-auth/issues/12071>.
    fn object_id_factory() -> Arc<AdapterFactory> {
        struct ObjectIds;
        crate::test_utils::custom_adapter_stub!(ObjectIds {
            fn uses_object_id_key(&self, model: &str) -> bool {
                model == "verification"
            }
        });
        AdapterFactory::new(
            Arc::default(),
            AdapterFactoryConfig::new("object-id"),
            |_| Arc::new(ObjectIds),
        )
        .unwrap()
    }

    fn encode_for(adapter: &dyn DbAdapter, model: &str) -> String {
        let options = options(Some(GenerateId::Disabled));
        encode_deterministic_id(&digest(1), &options, Some((adapter, model)))
    }

    #[test]
    fn encodes_object_id_hex_when_the_adapter_reports_an_object_id_column() {
        assert_eq!(
            encode_for(object_id_factory().as_ref(), "verification"),
            "1f262d343b424950575e656c"
        );
    }

    #[test]
    fn keeps_the_base64url_id_for_other_columns() {
        let expected = encode_deterministic_id(&digest(1), &options(None), None);
        assert_eq!(encode_for(object_id_factory().as_ref(), "user"), expected);
        assert_eq!(encode_for(&NullAdapter, "verification"), expected);
    }

    #[test]
    fn formats_a_uuid_when_ids_are_uuids() {
        let options = options(Some(GenerateId::Uuid));
        let id = encode_deterministic_id(&digest(1), &options, None);
        assert!(looks_like_uuid(&id));
        // The first 16 bytes with version 5 and the RFC 9562 variant.
        assert_eq!(id, "1f262d34-3b42-5950-975e-656c737a8188");
    }

    #[test]
    fn warns_once_and_keeps_the_base64url_id_for_serial_ids() {
        let console = Capture::start();
        let serial = options(Some(GenerateId::Serial));
        let id = encode_deterministic_id(&digest(1), &serial, None);
        encode_deterministic_id(&digest(2), &serial, None);
        assert_eq!(
            id,
            encode_deterministic_id(&digest(1), &options(None), None)
        );
        let lines = console.lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].1.contains("serial"));
    }
}

mod transform_output {
    use super::*;

    #[test]
    fn returns_nothing_for_falsy_values() {
        let field = field(config(None));
        assert_eq!(field.transform_output(None), None);
        assert_eq!(field.transform_output(Some(DbValue::Null)), None);
        assert_eq!(field.transform_output(Some("".into())), None);
    }

    #[test]
    fn converts_values_to_strings() {
        let field = field(config(None));
        assert_eq!(field.transform_output(Some(123.into())), Some("123".into()));
        assert_eq!(
            field.transform_output(Some("abc".into())),
            Some("abc".into())
        );
    }
}
