#[cfg(test)]
mod tests {
    use crate::runtime::steam_vdf::{MAX_VDF_BYTES, MAX_VDF_DEPTH, parse_vdf};

    const LIBRARY_SINGLE: &[u8] = include_bytes!("../../testdata/steam/libraryfolders-single.vdf");
    const LIBRARY_MALFORMED: &[u8] =
        include_bytes!("../../testdata/steam/libraryfolders-malformed.vdf");

    #[test]
    fn parses_nested_valve_keyvalues_objects() {
        let root = parse_vdf(LIBRARY_SINGLE).expect("valid VDF must parse");
        let library = root
            .get("libraryfolders")
            .and_then(|value| value.get("0"))
            .expect("library 0");
        assert_eq!(
            library.get("path").and_then(|value| value.as_str()),
            Some("/home/test/.local/share/Steam")
        );
        assert_eq!(
            library
                .get("apps")
                .and_then(|value| value.get("489830"))
                .and_then(|value| value.as_str()),
            Some("1")
        );
    }

    #[test]
    fn handles_comments_whitespace_and_escaped_strings() {
        let input = br#"
            // comment
            "root"
            {
                "quote" "a \"quoted\" value"
                "slash" "C:\\Games\\Steam"
            }
        "#;
        let root = parse_vdf(input).unwrap();
        let object = root.get("root").unwrap();
        assert_eq!(
            object.get("quote").unwrap().as_str(),
            Some("a \"quoted\" value")
        );
        assert_eq!(
            object.get("slash").unwrap().as_str(),
            Some("C:\\Games\\Steam")
        );
    }

    #[test]
    fn malformed_unclosed_fixture_fails_closed() {
        let error = parse_vdf(LIBRARY_MALFORMED).expect_err("malformed VDF must fail");
        assert!(error.to_string().contains("vdf_unclosed_object"));
    }

    #[test]
    fn duplicate_keys_fail_closed() {
        let input = br#""root" { "key" "one" "key" "two" }"#;
        let error = parse_vdf(input).expect_err("duplicate key must fail");
        assert!(error.to_string().contains("vdf_duplicate_key"));
    }

    #[test]
    fn oversized_input_is_rejected_before_decode() {
        let input = vec![b' '; MAX_VDF_BYTES + 1];
        let error = parse_vdf(&input).expect_err("oversized VDF must fail");
        assert!(error.to_string().contains("vdf_too_large"));
    }

    #[test]
    fn invalid_utf8_is_rejected() {
        let error = parse_vdf(&[0xff, 0xfe]).expect_err("invalid UTF-8 must fail");
        assert!(error.to_string().contains("vdf_invalid_utf8"));
    }

    #[test]
    fn excessive_nesting_is_rejected() {
        let mut input = String::new();
        for index in 0..=MAX_VDF_DEPTH {
            input.push_str(&format!("\"{index}\" {{ "));
        }
        input.push_str("\"leaf\" \"value\" ");
        for _ in 0..=MAX_VDF_DEPTH {
            input.push_str("} ");
        }
        let error = parse_vdf(input.as_bytes()).expect_err("deep VDF must fail");
        assert!(error.to_string().contains("vdf_nesting_too_deep"));
    }

    #[test]
    fn overlong_string_is_rejected() {
        let input = format!("\"key\" \"{}\"", "x".repeat(4097));
        let error = parse_vdf(input.as_bytes()).expect_err("overlong text must fail");
        assert!(error.to_string().contains("vdf_text_too_long"));
    }
}
