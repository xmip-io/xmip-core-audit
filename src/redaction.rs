//! What a record never carries: the user and password an address may hold.
//!
//! An operator may type a web host as `https://ops:secret@edge-01:5087`, and
//! a program records what it was told. The rule that the secret stays out is
//! written here, once, and applied to every program's record
//! ([`crate::program_audit::ProgramAudit`]), so no surface has to remember
//! it (ADR-0062).

use std::borrow::Cow;

/// `text` with the user information of every `scheme://user:password@host`
/// address in it left out: `https://edge-01:5087`. Text with none is
/// answered as it is, not copied.
#[must_use]
pub fn without_credentials(text: &str) -> Cow<'_, str> {
    let mut out = String::new();
    // Where the text not yet copied into `out` starts, and where the search
    // for the next address goes on from.
    let mut copied = 0;
    let mut from = 0;

    while let Some(found) = text[from..].find("://") {
        let start = from + found + "://".len();
        let after = &text[start..];

        // The authority runs to the path, the query, the fragment or the end
        // of the word; a user part is everything to its last `@`.
        let end = after
            .find(|character: char| "/?#".contains(character) || character.is_whitespace())
            .unwrap_or(after.len());
        if let Some(user) = after[..end].rfind('@') {
            if copied == 0 {
                out.reserve(text.len());
            }
            out.push_str(&text[copied..start]);
            copied = start + user + 1;
        }
        from = start + end;
    }

    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_user_and_password_leave_and_the_host_stays() {
        assert_eq!(
            without_credentials("https://ops:s3cr@t@edge-01:5087/hub?x=1"),
            "https://edge-01:5087/hub?x=1"
        );
        assert_eq!(
            without_credentials("remote http://ops@lab and ftp://a:b@c/d"),
            "remote http://lab and ftp://c/d"
        );
    }

    #[test]
    fn text_without_an_address_is_left_as_it_is() {
        for text in [
            "",
            "no address here",
            "mail ops@edge-01",
            "http://edge-01:5087",
        ] {
            assert_matches!(without_credentials(text), Cow::Borrowed(same) if same == text);
        }
    }
}
