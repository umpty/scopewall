use std::fmt::Write as _;

/// Writes control, invisible and direction changing characters out, so that
/// a name from a file or from a program cannot rewrite a line on a terminal.
#[must_use]
pub fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if is_hidden(character) {
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(character));
        } else {
            out.push(character);
        }
    }
    out
}

#[must_use]
pub fn is_hidden(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[must_use]
pub fn has_hidden(text: &str) -> bool {
    text.chars().any(is_hidden)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_what_rewrites_a_terminal() {
        assert_eq!(clean("a\u{1b}[2Jb"), "a\\u{001b}[2Jb");
        assert_eq!(clean("a\nb"), "a\\u{000a}b");
        assert_eq!(clean("x\u{202e}y"), "x\\u{202e}y");
        assert_eq!(clean("x\u{200b}y"), "x\\u{200b}y");
        assert_eq!(clean("plain, with ünïcode"), "plain, with ünïcode");
    }

    #[test]
    fn detects_hidden_characters() {
        assert!(has_hidden("a\u{0}b"));
        assert!(has_hidden("\u{2066}"));
        assert!(!has_hidden("Acme 2026"));
    }
}
