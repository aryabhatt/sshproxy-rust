pub mod local_file;
pub mod system;

use anyhow::{Context, Result};

use crate::config::{Config, CredentialSource};

/// Generate TOTP code from a base32-encoded secret. Used by the System and LocalFile
/// sources, which both store the raw secret.
pub(crate) fn generate_totp(secret: &str) -> Result<String> {
    use std::time::{SystemTime, UNIX_EPOCH};
    use totp_lite::{totp_custom, Sha1};

    // Normalize: secrets are often displayed grouped ("ABCD-EFGH" / "abcd efgh")
    // and sometimes include '=' padding. Strip those before decoding.
    let normalized: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .collect::<String>()
        .to_uppercase();

    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(normalized.as_bytes())
        .context("Failed to decode base32 OTP secret (expected characters A-Z and 2-7)")?;

    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    let totp = totp_custom::<Sha1>(30, 6, &secret_bytes, timestamp);

    Ok(format!("{:06}", totp))
}

/// Whether `--update-password` / `--update-secret` are meaningful for this source.
pub fn supports_direct_update(source: CredentialSource) -> bool {
    matches!(
        source,
        CredentialSource::System | CredentialSource::LocalFile
    )
}

pub fn get_password_otp(username: &str, config: &Config) -> Result<String> {
    match config.credential_source {
        CredentialSource::System => system::get_password_otp(username, &config.system),
        CredentialSource::LocalFile => local_file::get_password_otp(username, &config.local_file),
    }
}

pub fn update_password(username: &str, password: &str, config: &Config) -> Result<()> {
    match config.credential_source {
        CredentialSource::System => system::update_password(username, password, &config.system),
        CredentialSource::LocalFile => {
            local_file::update_password(username, password, &config.local_file)
        }
    }
}

pub fn update_secret(username: &str, otp_secret: &str, config: &Config) -> Result<()> {
    match config.credential_source {
        CredentialSource::System => system::update_secret(username, otp_secret, &config.system),
        CredentialSource::LocalFile => {
            local_file::update_secret(username, otp_secret, &config.local_file)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // "12345678901234567890" in base32 (RFC 6238 SHA1 test key)
    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn totp_accepts_plain_secret() {
        assert_eq!(generate_totp(SECRET).unwrap().len(), 6);
    }

    #[test]
    fn totp_ignores_dashes_spaces_case_and_padding() {
        let plain = generate_totp(SECRET).unwrap();
        for v in [
            "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
            "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====",
        ] {
            assert_eq!(generate_totp(v).unwrap(), plain, "variant {v}");
        }
    }

    #[test]
    fn totp_rejects_invalid_characters() {
        assert!(generate_totp("NOT-BASE32-!!!1").is_err());
    }

    #[test]
    fn rfc6238_vector() {
        use totp_lite::{totp_custom, Sha1};
        // RFC 6238: T=59 -> 94287082 (8 digits); last 6 digits = 287082
        assert_eq!(
            totp_custom::<Sha1>(30, 6, b"12345678901234567890", 59),
            "287082"
        );
    }
}
