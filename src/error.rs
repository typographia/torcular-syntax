//! One error type for the engine boundary (ARCH-TODO A1).
//!
//! Each layer used to expose its own enum (`WriteError`, `PageError`,
//! `AnnotError`, `SignError`, `RedactionError`, `ImageError`, …) plus a few
//! `Result<_, String>` holes, so a host had to match on every crate and
//! stringify the rest.  [`EngineError`] is the single boundary type: it keeps
//! the *kind* of failure, an optional static context naming the operation, and
//! the underlying error, and every layer converts into it with `From`.
//!
//! The per-layer enums stay as implementation detail while the conversions
//! exist; they are not part of the host-facing contract.

use std::fmt;

/// What kind of failure this is.  Hosts switch on this, not on message text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// The input is not a well-formed PDF.
    Parse,
    /// The document is encrypted and the operation needs plaintext.
    Encryption,
    /// The feature exists but this input/document does not support it.
    Unsupported,
    /// A caller-supplied value was rejected (bad rect, unknown field, …).
    InvalidInput,
    /// Reading or writing the file failed.
    Io,
    /// Rasterisation or display-list construction failed.
    Render,
    /// An edit could not be applied to the object graph.
    Edit,
    /// A resource limit (decode budget, cache, page count) was hit.
    Limit,
    /// A named object, page or field does not exist.
    NotFound,
}

impl ErrorKind {
    /// Stable identifier for logs and tests.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::Encryption => "encryption",
            Self::Unsupported => "unsupported",
            Self::InvalidInput => "invalid-input",
            Self::Io => "io",
            Self::Render => "render",
            Self::Edit => "edit",
            Self::Limit => "limit",
            Self::NotFound => "not-found",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The engine's boundary error.
#[derive(Debug)]
pub struct EngineError {
    kind: ErrorKind,
    context: Option<&'static str>,
    detail: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl EngineError {
    /// A bare error of `kind`.
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            context: None,
            detail: None,
            source: None,
        }
    }

    /// Name the operation that failed, e.g. `"write annotations"`.
    pub fn with_context(mut self, context: &'static str) -> Self {
        self.context = Some(context);
        self
    }

    /// Attach a dynamic detail (a page number, a field name, …).
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Wrap an underlying error.
    pub fn with_source(
        mut self,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    /// The failure class.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The operation name, when one was attached.
    pub fn context(&self) -> Option<&'static str> {
        self.context
    }

    /// The dynamic detail, when one was attached.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(context) = self.context {
            write!(f, "{context}: ")?;
        }
        f.write_str(self.kind.as_str())?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        if let Some(source) = &self.source {
            write!(f, " ({source})")?;
        }
        Ok(())
    }
}

impl std::error::Error for EngineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source.as_ref() as &(dyn std::error::Error + 'static))
    }
}

impl From<std::io::Error> for EngineError {
    fn from(error: std::io::Error) -> Self {
        Self::new(ErrorKind::Io).with_source(error)
    }
}

impl From<ErrorKind> for EngineError {
    fn from(kind: ErrorKind) -> Self {
        Self::new(kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_carries_context_detail_and_source() {
        let error = EngineError::new(ErrorKind::Edit)
            .with_context("write annotations")
            .with_detail("page 7");
        assert_eq!(error.to_string(), "write annotations: edit: page 7");
        assert_eq!(error.kind(), ErrorKind::Edit);
        assert_eq!(error.context(), Some("write annotations"));
        assert_eq!(error.detail(), Some("page 7"));
    }

    #[test]
    fn io_errors_map_to_the_io_kind() {
        use std::error::Error as _;
        let error: EngineError = std::io::Error::new(std::io::ErrorKind::NotFound, "missing").into();
        assert_eq!(error.kind(), ErrorKind::Io);
        assert!(error.source().is_some());
    }

    #[test]
    fn kinds_have_stable_names() {
        assert_eq!(ErrorKind::InvalidInput.as_str(), "invalid-input");
        assert_eq!(ErrorKind::NotFound.to_string(), "not-found");
    }
}
