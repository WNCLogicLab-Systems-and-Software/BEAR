/// Structured AI response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AIResponse {
    pub request_id: String,
    pub content: String,
    pub model: String,
    pub tokens_used: u64,
    pub duration_ms: u64,
}

impl AIResponse {
    pub fn new(
        request_id: impl Into<String>,
        content: impl Into<String>,
        model: impl Into<String>,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            content: content.into(),
            model: model.into(),
            tokens_used: 0,
            duration_ms: 0,
        }
    }
}
