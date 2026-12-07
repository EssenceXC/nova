//! Failure classes that map to Nova's exit codes (docs/nova-cli.md §2).

/// Wrap into `anyhow::Error`; the CLI downcasts to pick the exit code.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("{0}")]
    Lock(String),
    #[error("verification failed: {0}")]
    Verify(String),
    #[error("build failed: {0}")]
    Build(String),
    #[error("dependency resolution failed: {0}")]
    Resolve(String),
    #[error("file conflict: {0}")]
    Conflict(String),
    #[error("{0}")]
    Hook(String),
    #[error("interrupted transaction {0} found; run `nova recover`")]
    Interrupted(u64),
}

impl Failure {
    pub fn exit_code(&self) -> u8 {
        match self {
            Failure::Lock(_) => 3,
            Failure::Verify(_) => 4,
            Failure::Build(_) => 5,
            Failure::Resolve(_) => 6,
            Failure::Conflict(_) => 7,
            Failure::Hook(_) => 8,
            Failure::Interrupted(_) => 10,
        }
    }
}

/// Exit code for any error (1 unless it carries a [`Failure`]).
pub fn exit_code(e: &anyhow::Error) -> u8 {
    e.chain().find_map(|c| c.downcast_ref::<Failure>()).map_or(1, Failure::exit_code)
}

macro_rules! fail {
    ($kind:ident, $($arg:tt)*) => {
        anyhow::Error::from($crate::error::Failure::$kind(format!($($arg)*)))
    };
}
pub(crate) use fail;
