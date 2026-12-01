use std::collections::HashMap;

/// Structured AI request payload.
#[derive(Debug, Clone, Default)]
pub struct AIRequest {
    pub id: String,
    pub prompt: String,
    pub context: Option<String>,
    pub priority: u32,
    pub tools: Vec<String>,
    pub memory: Vec<String>,
    pub files: Vec<String>,
    pub code_execution: bool,
    pub vision: bool,
    pub multimodal_inputs: HashMap<String, String>,
}

impl AIRequest {
    pub fn new(id: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            prompt: prompt.into(),
            context: None,
            priority: 0,
            tools: Vec::new(),
            memory: Vec::new(),
            files: Vec::new(),
            code_execution: false,
            vision: false,
            multimodal_inputs: HashMap::new(),
        }
    }
}
