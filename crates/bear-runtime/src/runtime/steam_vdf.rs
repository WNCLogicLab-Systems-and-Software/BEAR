use std::collections::BTreeMap;

use super::RuntimeError;

pub const MAX_VDF_BYTES: usize = 1024 * 1024;
pub const MAX_VDF_DEPTH: usize = 16;
pub const MAX_VDF_TOKENS: usize = 100_000;
pub const MAX_VDF_TEXT_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VdfValue {
    String(String),
    Object(BTreeMap<String, VdfValue>),
}

impl VdfValue {
    pub fn get(&self, key: &str) -> Option<&VdfValue> {
        self.as_object()?.get(key)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            Self::Object(_) => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, VdfValue>> {
        match self {
            Self::Object(value) => Some(value),
            Self::String(_) => None,
        }
    }
}

pub fn parse_vdf(bytes: &[u8]) -> Result<VdfValue, RuntimeError> {
    if bytes.len() > MAX_VDF_BYTES {
        return Err(invalid("vdf_too_large"));
    }
    let input = std::str::from_utf8(bytes).map_err(|_| invalid("vdf_invalid_utf8"))?;
    let mut parser = Parser {
        input,
        position: 0,
        tokens: 0,
    };
    let root = parser.parse_object(0, false)?;
    parser.skip_ignored();
    if parser.peek_char().is_some() {
        return Err(invalid("vdf_trailing_content"));
    }
    Ok(VdfValue::Object(root))
}

struct Parser<'a> {
    input: &'a str,
    position: usize,
    tokens: usize,
}

impl Parser<'_> {
    fn parse_object(
        &mut self,
        depth: usize,
        stop_on_closing_brace: bool,
    ) -> Result<BTreeMap<String, VdfValue>, RuntimeError> {
        if depth > MAX_VDF_DEPTH {
            return Err(invalid("vdf_nesting_too_deep"));
        }
        let mut object = BTreeMap::new();

        loop {
            self.skip_ignored();
            match self.peek_char() {
                None if stop_on_closing_brace => return Err(invalid("vdf_unclosed_object")),
                None => return Ok(object),
                Some('}') if stop_on_closing_brace => {
                    self.bump_char();
                    return Ok(object);
                }
                Some('}') => return Err(invalid("vdf_unexpected_closing_brace")),
                Some('"') => {}
                Some(_) => return Err(invalid("vdf_expected_quoted_key")),
            }

            let key = self.parse_quoted()?;
            self.bump_token()?;
            self.skip_ignored();
            let value = match self.peek_char() {
                Some('{') => {
                    self.bump_char();
                    self.bump_token()?;
                    VdfValue::Object(self.parse_object(depth + 1, true)?)
                }
                Some('"') => {
                    let value = self.parse_quoted()?;
                    self.bump_token()?;
                    VdfValue::String(value)
                }
                Some('}') => return Err(invalid("vdf_missing_value")),
                Some(_) => return Err(invalid("vdf_expected_quoted_value_or_object")),
                None => return Err(invalid("vdf_missing_value")),
            };

            if object.insert(key, value).is_some() {
                return Err(invalid("vdf_duplicate_key"));
            }
        }
    }

    fn parse_quoted(&mut self) -> Result<String, RuntimeError> {
        if self.bump_char() != Some('"') {
            return Err(invalid("vdf_expected_quote"));
        }
        let mut output = String::new();
        loop {
            let Some(ch) = self.bump_char() else {
                return Err(invalid("vdf_unclosed_string"));
            };
            match ch {
                '"' => return Ok(output),
                '\\' => {
                    let Some(escaped) = self.bump_char() else {
                        return Err(invalid("vdf_unclosed_string"));
                    };
                    match escaped {
                        '"' => output.push('"'),
                        '\\' => output.push('\\'),
                        'n' => output.push('\n'),
                        't' => output.push('\t'),
                        other => {
                            output.push('\\');
                            output.push(other);
                        }
                    }
                }
                other => output.push(other),
            }
            if output.len() > MAX_VDF_TEXT_BYTES {
                return Err(invalid("vdf_text_too_long"));
            }
        }
    }

    fn skip_ignored(&mut self) {
        loop {
            while self.peek_char().is_some_and(char::is_whitespace) {
                self.bump_char();
            }
            if self.remaining().starts_with("//") {
                while let Some(ch) = self.bump_char() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn bump_token(&mut self) -> Result<(), RuntimeError> {
        self.tokens = self.tokens.saturating_add(1);
        if self.tokens > MAX_VDF_TOKENS {
            return Err(invalid("vdf_too_many_tokens"));
        }
        Ok(())
    }

    fn remaining(&self) -> &str {
        &self.input[self.position..]
    }

    fn peek_char(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.position += ch.len_utf8();
        Some(ch)
    }
}

fn invalid(code: &str) -> RuntimeError {
    RuntimeError::InvalidConfiguration(format!("steam_vdf:{code}"))
}
