//! Identify the model that a proxied request asked for.

/// Maximum length of a [`ModelId`] in bytes.
pub const MAX_MODEL_ID_BYTES: usize = 128;

crate::validated_string! {
    /// A model name as it appears in API requests, such as `claude-opus-5-6` or
    /// `gpt-6-astra`.
    ///
    /// The guest chooses this name, and we put it in the audit log and in
    /// commit messages. Only allow the characters `[A-Za-z0-9._:/@-]`, so that
    /// it can't contain anything unexpected such as a line break. That's enough
    /// for the names that vendors use. The maximum length is
    /// [`MAX_MODEL_ID_BYTES`].
    pub struct ModelId;
    error = ModelIdError;
    constructor = try_new;
    validate = validate_model_id;
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ModelIdError {
    #[error("model id must be 1..={MAX_MODEL_ID_BYTES} bytes; got {got}")]
    InvalidLength { got: usize },
    #[error("model id byte at offset {at} is {byte:?}; expected [A-Za-z0-9._:/@-]")]
    InvalidByte { at: usize, byte: u8 },
}

fn validate_model_id(raw: &str) -> Result<(), ModelIdError> {
    if !(1..=MAX_MODEL_ID_BYTES).contains(&raw.len()) {
        return Err(ModelIdError::InvalidLength { got: raw.len() });
    }
    match raw
        .bytes()
        .enumerate()
        .find(|(_, byte)| !(byte.is_ascii_alphanumeric() || b"._:/@-".contains(byte)))
    {
        None => Ok(()),
        Some((at, byte)) => Err(ModelIdError::InvalidByte { at, byte }),
    }
}

/// The company whose API was used.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ModelVendor {
    Anthropic,
    OpenAi,
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::validated_string_laws!(
        ModelId,
        try_new,
        validate_model_id,
        proptest::prop_oneof!["[A-Za-z0-9._:/@-]{0,130}", "[ -~]{0,12}", ".{0,6}"]
    );

    #[test]
    fn model_id_accepts_the_shapes_vendors_use() {
        for raw in [
            "claude-opus-5-6",
            "claude-haiku-4-5-20251001",
            "gpt-6-astra",
            "o3",
        ] {
            ModelId::try_new(raw).expect(raw);
        }
    }
}
