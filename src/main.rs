use anyhow::{Context, Result};
use clap::Parser;
use reqwest::Client;

// Platform-specific imports
#[cfg(target_os = "macos")]
use security_framework::passwords::{get_generic_password, set_generic_password};

#[cfg(any(target_os = "linux", target_os = "windows"))]
use keyring::Entry;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::{env, fs};

const SERVICE_NAME: &str = "NERSC";
const URL: &str = "https://sshproxy.nersc.gov";
const SCOPE: &str = "default";

#[derive(Parser)]
#[command(
    author = "Dinesh Kumar",
    about = "Retrieve NERSC SSH keys using system credential storage",
    long_about = None,
    version = "2.2.0"
    )]
struct Args {
    /// Username, if not provided, taken from USER env variable
    // #[clap(long, env = "USER")]
    username: Option<String>,

    /// Update NERSC password in macOS Keychain
    #[clap(short = 'p', long)]
    update_password: bool,

    /// Update NERSC TOTP secret in macOS Keychain
    #[clap(long)]
    update_secret: bool,
}

/// NERSC passwords expire every year.
#[cfg(target_os = "macos")]
fn update_password(username: &str, password: &str) -> Result<()> {
    // save password
    set_generic_password(SERVICE_NAME, username, password.as_bytes())
        .context("Failed to save password to keychain")?;
    Ok(())
}
/// usually totp secrets do not expire
#[cfg(target_os = "macos")]
fn update_secret(username: &str, otp_secret: &str) -> Result<()> {
    // save otp secret
    let service = format!("{}_SECRET", SERVICE_NAME);
    set_generic_password(&service, username, otp_secret.as_bytes())
        .context("Failed to save OTP secret to keychain")?;
    Ok(())
}

/// Retrieve password from macOS Keychain
#[cfg(target_os = "macos")]
fn get_password(username: &str) -> Result<String> {
    let password = get_generic_password(SERVICE_NAME, username)
        .context("Failed to retrieve password from keychain")?;
    Ok(String::from_utf8(password.to_vec())?)
}

/// Retrieve OTP secret from macOS Keychain
#[cfg(target_os = "macos")]
fn get_otp_secret(username: &str) -> Result<String> {
    let service = format!("{}_SECRET", SERVICE_NAME);
    let secret = get_generic_password(&service, username)
        .context("Failed to retrieve OTP secret from keychain")?;
    Ok(String::from_utf8(secret.to_vec())?)
}

/// NERSC passwords expire every year.
#[cfg(target_os = "linux")]
fn update_password(username: &str, password: &str) -> Result<()> {
    let entry = Entry::new(SERVICE_NAME, username).context("Failed to create keyring entry")?;
    entry
        .set_password(password)
        .context("Failed to save password to credential storage")?;
    Ok(())
}

/// usually totp secrets do not expire
#[cfg(target_os = "linux")]
fn update_secret(username: &str, otp_secret: &str) -> Result<()> {
    let service = format!("{}_SECRET", SERVICE_NAME);
    let entry = Entry::new(&service, username).context("Failed to create keyring entry")?;
    entry
        .set_password(otp_secret)
        .context("Failed to save OTP secret to credential storage")?;
    Ok(())
}

/// Retrieve password from credential storage
#[cfg(target_os = "linux")]
fn get_password(username: &str) -> Result<String> {
    let entry = Entry::new(SERVICE_NAME, username).context("Failed to create keyring entry")?;
    entry
        .get_password()
        .context("Failed to retrieve password from credential storage")
}

/// Retrieve OTP secret from credential storage
#[cfg(target_os = "linux")]
fn get_otp_secret(username: &str) -> Result<String> {
    let service = format!("{}_SECRET", SERVICE_NAME);
    let entry = Entry::new(&service, username).context("Failed to create keyring entry")?;
    entry
        .get_password()
        .context("Failed to retrieve OTP secret from credential storage")
}

/// NERSC passwords expire every year.
#[cfg(target_os = "windows")]
fn update_password(username: &str, password: &str) -> Result<()> {
    let entry = Entry::new(SERVICE_NAME, username).context("Failed to create keyring entry")?;
    entry
        .set_password(password)
        .context("Failed to save password to credential storage")?;
    Ok(())
}

/// usually totp secrets do not expire
#[cfg(target_os = "windows")]
fn update_secret(username: &str, otp_secret: &str) -> Result<()> {
    let service = format!("{}_SECRET", SERVICE_NAME);
    let entry = Entry::new(&service, username).context("Failed to create keyring entry")?;
    entry
        .set_password(otp_secret)
        .context("Failed to save OTP secret to credential storage")?;
    Ok(())
}

/// Retrieve password from credential storage
#[cfg(target_os = "windows")]
fn get_password(username: &str) -> Result<String> {
    let entry = Entry::new(SERVICE_NAME, username).context("Failed to create keyring entry")?;
    entry
        .get_password()
        .context("Failed to retrieve password from credential storage")
}

/// Retrieve OTP secret from credential storage
#[cfg(target_os = "windows")]
fn get_otp_secret(username: &str) -> Result<String> {
    let service = format!("{}_SECRET", SERVICE_NAME);
    let entry = Entry::new(&service, username).context("Failed to create keyring entry")?;
    entry
        .get_password()
        .context("Failed to retrieve OTP secret from credential storage")
}

/// Generate TOTP code from secret
fn generate_totp(secret: &str) -> Result<String> {
    use std::time::{SystemTime, UNIX_EPOCH};
    use totp_lite::{totp_custom, Sha1};

    // Decode base32 secret
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret.to_uppercase().as_bytes())
        .context("Failed to decode base32 OTP secret")?;

    // Get current Unix timestamp
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    // Generate TOTP (30 second interval, 6 digits)
    let totp = totp_custom::<Sha1>(30, 6, &secret_bytes, timestamp);

    Ok(format!("{:06}", totp))
}

/// Request SSH key and certificate from sshproxy API
async fn request_ssh_key(username: &str, password_otp: &str) -> Result<String> {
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
fn extract_certificate(key_content: &str) -> Result<String> {
    for line in key_content.lines() {
        if line.contains("ssh-rsa") || line.contains("ssh-ed25519") {
            return Ok(line.to_string());
        }
    }
    anyhow::bail!("No certificate found in key file")
}

/// Save key files to disk with proper permissions
fn save_key_files(key_path: &PathBuf, key_content: &str, cert_content: &str) -> Result<()> {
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
fn get_cert_validity(cert_path: &str) -> Result<String> {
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
fn is_cert_valid(cert_path: &str) -> bool {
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
                if let Ok(exp_time) = chrono::NaiveDateTime::parse_from_str(exp_date_str, "%Y-%m-%dT%H:%M:%S") {
                    let exp_time_utc = chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(exp_time, chrono::Utc);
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
fn remove_cert_files(key_path: &PathBuf) -> Result<()> {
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

#[tokio::main]
async fn main() -> Result<()> {
    // Parse command line arguments
    let args = Args::parse();

    // get username
    let username = args.username.unwrap_or_else(|| {
        env::var("USER")
            .or_else(|_| env::var("USERNAME"))
            .unwrap_or_else(|_| whoami::username())
    });

    // check if we need to update password
    if args.update_password {
        println!("Enter new password for user {}: ", username);
        let password = rpassword::read_password().context("Failed to read password")?;
        update_password(&username, &password)?;
        println!("Password updated successfully.");
        return Ok(());
    }

    // check if we need to update otp secret
    if args.update_secret {
        println!("Enter TOTP secret for user {}: ", username);
        let otp_secret = rpassword::read_password().context("Failed to read OTP secret")?;
        update_secret(&username, &otp_secret)?;
        println!("OTP secret updated successfully.");
        return Ok(());
    }

    // Determine output path
    let home = dirs::home_dir().context("Could not determine home directory")?;
    let key_path = home.join(".ssh").join("nersc");

    // Check if certificate already exists and is valid
    let cert_path_str = format!("{}-cert.pub", key_path.display());
    if key_path.exists() && PathBuf::from(&cert_path_str).exists() {
        if is_cert_valid(&cert_path_str) {
            println!("Valid certificate already exists: {}", cert_path_str);
            if let Ok(validity) = get_cert_validity(&cert_path_str) {
                println!("Key is {}", validity.to_lowercase());
            }
            println!("No need to generate a new certificate.");
            return Ok(());
        } else {
            println!("Certificate has expired or is invalid.");
            remove_cert_files(&key_path)?;
        }
    }

    // Retrieve credentials from keychain
    let password = get_password(&username)
        .context("Failed to get password. Run with --update-password first")?;

    let otp_secret = get_otp_secret(&username)
        .context("Failed to get OTP secret. Run with --update-secret first")?;

    // Generate TOTP code
    let totp_code = generate_totp(&otp_secret)?;

    // Combine password and OTP
    let password_otp = format!("{}{}", password, totp_code);

    println!("Requesting SSH key for user: {}", username);

    // Request key from API
    let key_content = request_ssh_key(&username, &password_otp).await?;

    // Extract certificate
    let cert_content = extract_certificate(&key_content)?;

    // Save files
    save_key_files(&key_path, &key_content, &cert_content)?;

    println!("Successfully obtained ssh key: {}", key_path.display());

    // Show validity
    let cert_path = format!("{}-cert.pub", key_path.display());
    if let Ok(validity) = get_cert_validity(&cert_path) {
        println!("Key is {}", validity.to_lowercase());
    }

    Ok(())
}
