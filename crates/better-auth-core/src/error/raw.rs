use std::fmt;

/// An error code together with its default message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RawError {
    /// The machine-readable code, in `UPPER_SNAKE_CASE`.
    pub code: &'static str,
    /// The human-readable message.
    pub message: &'static str,
}

impl RawError {
    /// Creates a raw error.
    ///
    /// # Panics
    ///
    /// Panics when `code` holds anything but uppercase letters and
    /// underscores. Called in a `const`, as
    /// [`define_error_codes!`](crate::define_error_codes) does, that is a
    /// compile error.
    pub const fn new(code: &'static str, message: &'static str) -> Self {
        assert!(
            is_valid_error_code(code),
            "Invalid error code key: must only contain uppercase letters (A-Z) and underscores (_)"
        );
        Self { code, message }
    }
}

/// Displays the code, so a raw error can stand in for it.
impl fmt::Display for RawError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code)
    }
}

/// Whether a key only holds uppercase letters and underscores.
pub const fn is_valid_error_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if !(bytes[index].is_ascii_uppercase() || bytes[index] == b'_') {
            return false;
        }
        index += 1;
    }
    true
}

/// Declares a set of error codes whose names double as their codes.
///
/// The macro generates a struct with one [`RawError`] field per code and a
/// constant holding every value, so a code is addressed as
/// `MY_ERROR_CODES.SOME_CODE`. Codes that are not `UPPER_SNAKE_CASE` fail to
/// compile.
///
/// ```
/// use better_auth_core::define_error_codes;
///
/// define_error_codes! {
///     pub struct PasskeyErrorCodes;
///     pub const PASSKEY_ERROR_CODES;
///     {
///         CHALLENGE_NOT_FOUND: "Challenge not found",
///     }
/// }
///
/// assert_eq!(PASSKEY_ERROR_CODES.CHALLENGE_NOT_FOUND.code, "CHALLENGE_NOT_FOUND");
/// assert_eq!(PasskeyErrorCodes::ALL.len(), 1);
/// ```
#[macro_export]
macro_rules! define_error_codes {
    (
        $(#[$struct_meta:meta])*
        $struct_vis:vis struct $name:ident;
        $(#[$const_meta:meta])*
        $const_vis:vis const $constant:ident;
        { $($code:ident: $message:literal),* $(,)? }
    ) => {
        $(#[$struct_meta])*
        #[allow(non_snake_case)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $struct_vis struct $name {
            $(
                #[doc = $message]
                pub $code: $crate::error::RawError,
            )*
        }

        impl $name {
            /// Every error code, in declaration order.
            pub const ALL: &'static [$crate::error::RawError] = &[
                $($crate::error::RawError::new(stringify!($code), $message)),*
            ];

            /// Looks an error up by its code.
            pub fn get(code: &str) -> ::std::option::Option<$crate::error::RawError> {
                Self::ALL.iter().copied().find(|error| error.code == code)
            }
        }

        $(#[$const_meta])*
        $const_vis const $constant: $name = $name {
            $($code: $crate::error::RawError::new(stringify!($code), $message)),*
        };
    };
}
