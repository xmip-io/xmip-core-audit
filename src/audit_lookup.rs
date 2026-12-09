//! One audit record found by its identifier through the file's index
//! ([`crate::audit_index`]): the query's `record` (ADR-0062, amendment
//! 2026-09-29), read from the blocks it can be in first. A version 7
//! identifier carries the moment it was minted, a moment before its record
//! was stamped, so the blocks written about then are read before the rest.

use std::fs::File;

use crate::audit_block::Block;
use crate::audit_entry::AuditEntry;
use crate::audit_index::Index;

/// How far from its identifier's moment a record's time is looked for
/// first.
const NEAR: i128 = 60 * 1_000_000_000;

impl Index {
    /// The first record with the identifier `record`: looked for first in
    /// the blocks written about when a version 7 identifier was minted, then
    /// in the rest, each in the order of the file.
    ///
    /// # Errors
    /// A block could not be read, with the reason.
    pub(crate) fn find(&self, opened: &mut File, record: &str) -> std::io::Result<Vec<AuditEntry>> {
        let minted = minted(record);
        let near = |block: &Block| {
            minted.is_some_and(|at| block.earliest - NEAR <= at && at <= block.latest + NEAR)
        };
        let nearer = self.blocks.iter().filter(|block| near(block));
        let rest = self.blocks.iter().filter(|block| !near(block));
        let mut found = Vec::new();
        for block in nearer.chain(rest) {
            self.each(opened, block, |entry| {
                let seen = self.kind_of(entry).is_some();
                if found.is_empty() && seen && entry.audit_id == record {
                    found.push(entry.clone());
                }
            })?;
            if !found.is_empty() {
                break;
            }
        }
        Ok(found)
    }
}

/// The moment a version 7 identifier was minted, in nanoseconds since the
/// epoch: its first 48 bits, twelve hexadecimal digits, are its
/// milliseconds, and the thirteenth digit is its version. Read digit by
/// digit, so an identifier that is no such thing is none, whatever it holds.
fn minted(record: &str) -> Option<i128> {
    let mut digits = record.bytes().filter(|byte| *byte != b'-');
    let mut milliseconds: i128 = 0;
    for byte in digits.by_ref().take(12) {
        milliseconds = milliseconds * 16 + i128::from(char::from(byte).to_digit(16)?);
    }
    (digits.next() == Some(b'7')).then_some(milliseconds * 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_7_identifier_says_when_it_was_minted_and_nothing_else_does() {
        assert_eq!(
            minted("0192d6c1-0000-7000-8000-000000000000"),
            Some(0x0192_d6c1_0000 * 1_000_000)
        );
        for not_minted in [
            "",
            "0192d6c1-0000",
            "0192d6c1-0000-4000-8000-000000000000",
            "aaaaaaaaaaaé7",
            "6",
        ] {
            assert_eq!(minted(not_minted), None, "{not_minted}");
        }
    }
}
