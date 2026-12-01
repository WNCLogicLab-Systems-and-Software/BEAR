#[cfg(test)]
mod tests {
    use crate::ai::chat::ChatMessage;
    use crate::ai::provider::{AIProvider, MockAIProvider};
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;

    #[test]
    fn mock_provider_streams_chunks_in_order() {
        let provider =
            MockAIProvider::scripted(None, vec!["hello ".to_string(), "from Qwen".to_string()]);
        let mut chunks = Vec::new();

        let response = provider
            .stream_chat(&[ChatMessage::user("test")], &mut |chunk| {
                chunks.push(chunk.to_string())
            })
            .unwrap();

        assert_eq!(chunks, vec!["hello ", "from Qwen"]);
        assert_eq!(response, "hello from Qwen");
    }

    #[test]
    fn mock_provider_returns_only_the_scripted_read_only_query() {
        let provider = MockAIProvider::scripted(
            Some(ReadOnlyRuntimeQuery::SystemStatus),
            vec!["ok".to_string()],
        );

        assert_eq!(
            provider
                .select_runtime_query("what system am I running?")
                .unwrap(),
            Some(ReadOnlyRuntimeQuery::SystemStatus)
        );
    }

    #[test]
    fn existing_mock_constructor_remains_compatible() {
        let provider = MockAIProvider::new("mock-response");
        let mut chunks = Vec::new();

        let response = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |chunk| {
                chunks.push(chunk.to_string())
            })
            .unwrap();

        assert_eq!(chunks, vec!["mock-response"]);
        assert_eq!(response, "mock-response");
        assert_eq!(provider.select_runtime_query("hello").unwrap(), None);
    }
}
