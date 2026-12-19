use anyhow::{Context, Result};
use reqwest::Client;
use std::path::PathBuf;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const URL: &str = "https://sshproxy.nersc.gov";
const SCOPE: &str = "default";

/// Request SSH key and certificate from sshproxy API
pub async fn request_ssh_key(username: &str, password_otp: &str) -> Result<String> {
    let endpoint = format!("{}/create_pair/{}/", URL, SCOPE);

    let client = Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let request = client
        .post(&endpoint)
        .basic_auth(username, Some(password_otp));

    let response = request
        .send()
        .await
        .context("Failed to send request to sshproxy server")?;

    let status = response.status();
    let body = response.text().await?;

    if !status.is_success() {
        anyhow::bail!("Server returned error: {} - {}", status, body);
    }

    // Check for authentication failure
    if body.contains("Authentication failed") {
        anyhow::bail!("Authentication failed. Check your password and OTP");
    }

    // Check for valid RSA private key
    if !body.contains("-----BEGIN RSA PRIVATE KEY-----")
        && !body.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
    {
        anyhow::bail!(
            "Response does not contain a valid SSH private key:\n{}",
            body
        );
    }

    Ok(body)
}

/// Extract certificate from combined key file
pub fn extract_certificate(key_content: &str) -> Result<String> {
    for line in key_content.lines() {
        if line.contains("ssh-rsa") || line.contains("ssh-ed25519") {
            return Ok(line.to_string());
        }
    }
    anyhow::bail!("No certificate found in key file")
}

/// Save key files to disk with proper permissions
pub fn save_key_files(key_path: &PathBuf, key_content: &str, cert_content: &str) -> Result<()> {
    // Save private key
    fs::write(key_path, key_content).context("Failed to write private key")?;

    // Set permissions to 600 (Unix only)
    #[cfg(unix)]
    {
        let metadata = fs::metadata(key_path)?;
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(key_path, permissions)?;
    }

    // Save certificate
    let cert_path = key_path
        .with_extension("")
        .with_extension("pub")
        .with_extension("");
    let cert_path = format!("{}-cert.pub", cert_path.display());
    fs::write(&cert_path, cert_content).context("Failed to write certificate")?;

    // Generate and save public key using ssh-keygen
    let output = std::process::Command::new("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(key_path)
        .output()
        .context("Failed to generate public key with ssh-keygen")?;

    if !output.status.success() {
        anyhow::bail!(
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let pub_path = key_path.with_extension("pub");
    fs::write(&pub_path, output.stdout).context("Failed to write public key")?;

    Ok(())
}

/// Get certificate validity information
pub fn get_cert_validity(cert_path: &str) -> Result<String> {
    let output = std::process::Command::new("ssh-keygen")
        .arg("-L")
        .arg("-f")
        .arg(cert_path)
        .output()
        .context("Failed to read certificate with ssh-keygen")?;

    if !output.status.success() {
        anyhow::bail!("ssh-keygen -L failed");
    }

    let output_str = String::from_utf8_lossy(&output.stdout);
    for line in output_str.lines() {
        if line.trim().starts_with("Valid:") {
            return Ok(line.trim().to_string());
        }
    }

    Ok("Valid: unknown".to_string())
}

/// Check if certificate is still valid (not expired)
pub fn is_cert_valid(cert_path: &str) -> bool {
    let output = match std::process::Command::new("ssh-keygen")
        .arg("-L")
        .arg("-f")
        .arg(cert_path)
        .output()
    {
        Ok(output) => output,
        Err(_) => return false,
    };

    if !output.status.success() {
        return false;
    }

    let output_str = String::from_utf8_lossy(&output.stdout);

    // Extract the validity dates
    for line in output_str.lines() {
        if line.trim().starts_with("Valid:") {
            // Check if certificate contains "forever" or check actual dates
            if line.contains("forever") {
                return true;
            }

            // Look for "to" in the line to find the expiration date
            // Format: "Valid: from 2026-04-02T10:56:00 to 2026-04-03T10:57:10"
            if let Some(to_idx) = line.find(" to ") {
                let after_to = &line[to_idx + 4..].trim();

                // Parse the expiration date (without timezone, assume UTC)
                let exp_date_str = after_to.split_whitespace().next().unwrap_or("");

                // Try to parse as naive datetime and assume UTC
                if let Ok(exp_time) =
                    chrono::NaiveDateTime::parse_from_str(exp_date_str, "%Y-%m-%dT%H:%M:%S")
                {
                    let exp_time_utc = chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(
                        exp_time,
                        chrono::Utc,
                    );
                    let now = chrono::Utc::now();
                    return exp_time_utc > now;
                }
            }
            break;
        }
    }

    false
}

/// Remove stale certificate files
pub fn remove_cert_files(key_path: &PathBuf) -> Result<()> {
    let cert_path = key_path
        .with_extension("")
        .with_extension("pub")
        .with_extension("");
    let cert_path_str = format!("{}-cert.pub", cert_path.display());
    let pub_path = key_path.with_extension("pub");

    // Remove private key
    if key_path.exists() {
        fs::remove_file(key_path).context("Failed to remove stale private key")?;
        println!("Removed stale private key: {}", key_path.display());
    }

    // Remove certificate
    if PathBuf::from(&cert_path_str).exists() {
        fs::remove_file(&cert_path_str).context("Failed to remove stale certificate")?;
        println!("Removed stale certificate: {}", cert_path_str);
    }

    // Remove public key
    if pub_path.exists() {
        fs::remove_file(&pub_path).context("Failed to remove stale public key")?;
        println!("Removed stale public key: {}", pub_path.display());
    }

    Ok(())
}
