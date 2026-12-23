//! `sawabona key` — the stored form of a management API key.
//!
//! The engine accepts a configured API key as an Argon2id hash
//! (`$argon2id$v=19$…`) instead of the key itself, so the platform's variables
//! hold nothing that authenticates. `sawabona key hash` prints that hash for a
//! key read from standard input.
//!
//! The key is never echoed: piped input is read silently, and at a terminal the
//! prompt hides what is typed. Nothing but the hash is written to standard
//! output, and no message quotes the key.

use clap::Subcommand;
use std::io::{IsTerminal, Read};

#[derive(Subcommand)]
pub enum KeyCommand {
    /// Print the Argon2id hash of an API key read from standard input.
    ///
    /// `printf '%s' "$KEY" | sawabona key hash`, or run it at a terminal and
    /// type the key at the hidden prompt. Put the printed hash where the key
    /// was (e.g. SAWABONA_API_KEYS__ADMIN_KEYS). The same key hashes
    /// differently each time (random salt); every hash of it verifies.
    Hash,
}

pub fn handle(cmd: KeyCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        KeyCommand::Hash => {
            let key = if std::io::stdin().is_terminal() {
                inquire::Password::new("API key (not shown):")
                    .without_confirmation()
                    .with_display_mode(inquire::PasswordDisplayMode::Hidden)
                    .prompt()?
            } else {
                read_key(std::io::stdin().lock())?
            };
            let hash = hash_key(&key)?;
            println!("{hash}");
            Ok(())
        }
    }
}

/// Why a key read from input was refused. Carries nothing of the input.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyInputError {
    #[error("no key on standard input")]
    Empty,
    #[error("more than one line on standard input; hash one key at a time")]
    SeveralLines,
    #[error(
        "the key starts or ends with whitespace, which the Authorization header would not \
         carry; remove it"
    )]
    Whitespace,
    #[error("the input is not UTF-8")]
    NotUtf8,
    #[error("the input already is an Argon2id hash; hash the key, not its hash")]
    AlreadyHashed,
}

/// Read one key: the whole input, less one trailing newline (`\n` or `\r\n`).
pub fn read_key(mut input: impl Read) -> Result<String, KeyInputError> {
    let mut bytes = Vec::new();
    input
        .read_to_end(&mut bytes)
        .map_err(|_| KeyInputError::NotUtf8)?;
    let text = String::from_utf8(bytes).map_err(|_| KeyInputError::NotUtf8)?;
    let key = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    if key.is_empty() {
        return Err(KeyInputError::Empty);
    }
    if key.contains('\n') || key.contains('\r') {
        return Err(KeyInputError::SeveralLines);
    }
    if key.trim() != key {
        return Err(KeyInputError::Whitespace);
    }
    if key.starts_with("$argon2") {
        return Err(KeyInputError::AlreadyHashed);
    }
    Ok(key.to_string())
}

/// The Argon2id PHC string for `key`, checked to verify before it is printed.
pub fn hash_key(key: &str) -> Result<String, Box<dyn std::error::Error>> {
    use sawabona_core::security::ApiKeyManager;
    let hash = ApiKeyManager::hash_key(key).map_err(|e| e.to_string())?;
    if !ApiKeyManager::verify_key(key, &hash).unwrap_or(false) {
        return Err("the hash just produced does not verify; nothing printed".into());
    }
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_one_key_and_drops_one_newline() {
        assert_eq!(read_key(&b"abc\n"[..]).unwrap(), "abc");
        assert_eq!(read_key(&b"abc\r\n"[..]).unwrap(), "abc");
        assert_eq!(read_key(&b"abc"[..]).unwrap(), "abc");
    }

    #[test]
    fn refuses_what_is_not_one_key_without_quoting_it() {
        let cases: [(&[u8], KeyInputError); 6] = [
            (b"", KeyInputError::Empty),
            (b"\n", KeyInputError::Empty),
            (b"secret-one\nsecret-two\n", KeyInputError::SeveralLines),
            (b" secret-pad\n", KeyInputError::Whitespace),
            (b"\xff\xfe", KeyInputError::NotUtf8),
            (
                b"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA\n",
                KeyInputError::AlreadyHashed,
            ),
        ];
        for (input, expected) in cases {
            let err = read_key(input).unwrap_err();
            assert_eq!(err, expected);
            assert!(!err.to_string().contains("secret"));
        }
    }

    #[test]
    fn the_hash_verifies_and_does_not_contain_the_key() {
        let key = "sk_live_hash_command_test_key_0123456789";
        let hash = hash_key(key).unwrap();
        assert!(hash.starts_with("$argon2id$v=19$"));
        assert!(!hash.contains(key));
        assert!(sawabona_core::security::ApiKeyManager::verify_key(key, &hash).unwrap());
        assert!(!sawabona_core::security::ApiKeyManager::verify_key("other", &hash).unwrap());
        // A fresh salt every time.
        assert_ne!(hash, hash_key(key).unwrap());
    }
}
