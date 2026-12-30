use thiserror::Error;

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("policy error: {0}")]
    Policy(String),
    #[error("authorization denied: {0}")]
    Unauthorized(String),
    #[error("approval required: ticket={ticket_id} expires_at={expires_at}")]
    ApprovalRequired { ticket_id: String, expires_at: i64 },
    #[error("approval rejected: {0}")]
    ApprovalRejected(String),
    #[error("module error ({module}): {message}")]
    Module { module: String, message: String },
    #[error("downstream tool failure: {0}")]
    ToolFailure(rmcp::model::ErrorData),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
