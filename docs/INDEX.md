# sshproxy-rust - Complete Documentation

[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-blue)](https://aryabhatt.github.io/sshproxy-rust/sshproxy_rust/)
[![Build Status](https://github.com/aryabhatt/sshproxy-rust/actions/workflows/docs.yml/badge.svg)](https://github.com/aryabhatt/sshproxy-rust/actions)

A stripped-down Rust implementation of NERSC's SSH Proxy client that securely stores credentials in system credential storage and automatically generates TOTP codes.

---

## Table of Contents

1. [Features](#features)
2. [Installation](#installation)
3. [Quick Start](#quick-start)
4. [Configuration](#configuration)
5. [Usage](#usage)
6. [How It Works](#how-it-works)
7. [Security](#security)
8. [Troubleshooting](#troubleshooting)
9. [Development](#development)
10. [Comparison with Original](#comparison-with-original)
11. [Contributing](#contributing)
12. [License](#license)

---

## Features

- **Secure credential storage** using macOS Keychain, Linux kernel keyring, Windows Credential Manager, or an age-encrypted local file
- **Automatic TOTP generation** from stored secret
- **Async REST API** calls using reqwest
- **Minimal dependencies** and clean code
- **Proper file permissions** (600 for private keys on macOS and Linux)
- **Cross-platform** support for macOS, Linux, and Windows
- **Certificate validation** and automatic expiry display

---

## Installation

### Prerequisites

- **Operating System**: macOS, Linux, or Windows
- **Rust**: Latest stable version recommended (minimum 1.70+)
- **SSH Tools**: `ssh-keygen` must be available in your PATH (on Windows, the built-in OpenSSH Client provides it)

### From Source

```bash
# Clone the repository
git clone https://github.com/aryabhatt/sshproxy-rust.git
cd sshproxy-rust

# Build and install
cargo build --release
cargo install --path .
```

The binary will be installed to `$HOME/.cargo/bin/sshproxy-rust` (`%USERPROFILE%\.cargoin\sshproxy-rust.exe` on Windows)

### From GitHub Release

Install a specific version directly from GitHub:

```bash
# Install latest release
cargo install --git https://github.com/aryabhatt/sshproxy-rust

# Install specific version
cargo install --git https://github.com/aryabhatt/sshproxy-rust --tag v2.1.1
```

---

## Quick Start

### First-Time Setup

**Step 1: Store your NERSC password**

```bash
sshproxy-rust --update-password
```

You will be prompted to enter your NERSC password securely.

**Step 2: Store your NERSC TOTP secret**

```bash
sshproxy-rust --update-secret
```

You will be prompted to enter your TOTP secret. This is not the 6-digit code from your authenticator app; it is the base32 MFA secret key (letters A-Z and digits 2-7). Visit [NERSC](https://docs.nersc.gov/connect/mfa/) to generate an MFA secret.

You can paste the secret as shown: dashes, spaces, lowercase letters and trailing `=` padding are ignored.

**Note:** Both credentials must be set before you can generate SSH keys.

**Step 3: Generate SSH certificate**

```bash
sshproxy-rust
```

This will generate your SSH key pair and certificate.

### Example Output

```bash
$ sshproxy-rust
Generating TOTP code...
Requesting certificate from NERSC...
✓ Certificate saved to ~/.ssh/nersc-cert.pub
✓ Private key saved to ~/.ssh/nersc
✓ Public key saved to ~/.ssh/nersc.pub
```

---

## Configuration

### Default File Locations

The tool saves SSH keys and certificates to the following locations:

- **Private key**: `~/.ssh/nersc`
- **Certificate**: `~/.ssh/nersc-cert.pub`
- **Public key**: `~/.ssh/nersc.pub`

On macOS and Linux, the private key is set to `600` permissions (owner read/write only). On Windows, files go under `%USERPROFILE%\.ssh\` and keep the folder's default permissions, which Windows OpenSSH accepts.

### Credential Storage

Credentials are stored securely in system-native credential storage by default:

- **macOS**: Keychain
  - Service: `NERSC` (password)
  - Service: `NERSC_SECRET` (TOTP secret)
  - Security level: Same as Safari passwords
  
- **Linux**: Kernel keyring
  - Session keyring: Persists until logout
  - For persistent storage across logins/reboots without a desktop/D-Bus session (e.g.
    headless SSH to a login node), use `credential_source = "local"` (see below) — a
    password manager or a Secret-Service-backed keyring both require infrastructure (a
    CLI login, or a running desktop keyring daemon) that isn't guaranteed to be present
    in that environment
  - Service names: `NERSC` and `NERSC_SECRET`

- **Windows**: Credential Manager (Windows Credentials)
  - Persists across reboots
  - Service names: `NERSC` and `NERSC_SECRET`

The service name defaults to `NERSC` and can be overridden in
`~/.config/sshproxy-rust/config.toml`:

```toml
[system]
service_name = "MYSITE"
```

**Local Encrypted File**

```toml
credential_source = "local"

[local_file]
# path = "/custom/path/credentials.age"
```

Stores your NERSC password and TOTP secret in an age-encrypted file (default:
`~/.config/sshproxy-rust/credentials.age`), protected by a passphrase you enter
interactively. Run `sshproxy-rust --update-password` and `sshproxy-rust --update-secret`
to create/update the file — you'll be prompted for the passphrase (and asked to confirm
it the first time the file is created). The passphrase is never stored anywhere and must
be re-entered every time credentials are read or updated. Uses
[age](https://age-encryption.org)'s scrypt-based passphrase encryption; losing the
passphrase means losing access to the stored credentials with no recovery path.

This is the recommended way to get credential persistence across logins/reboots on
headless Linux systems: unlike a Secret-Service-backed keyring (e.g. GNOME Keyring/
KWallet, as used by crates like `oo7` or `keyring`'s `secret-service` backends), it has
no D-Bus/desktop-session dependency, so it works the same whether you're on a desktop or
SSH'ed into a login node with no desktop environment running.

Use `sshproxy-rust --config /path/to/config.toml` to load a non-default config file.

### Using with SSH

Add the following to your `~/.ssh/config` file:

```ssh-config
Host perlmutter
    User <your_nersc_username>
    HostName perlmutter-p1.nersc.gov
    IdentityFile ~/.ssh/nersc
```

Then connect with simple commands:

```bash
ssh perlmutter
```

---

## Usage

### Command-Line Options

```
sshproxy-rust [OPTIONS] [USERNAME]

Arguments:
  [USERNAME]                  NERSC username [default: $USER, or %USERNAME% on Windows]

Options:
  -p, --update-password       Update NERSC password in credential storage
      --update-secret         Update NERSC TOTP secret in credential storage
      --config <CONFIG>       Path to config file
  -h, --help                  Print help
  -V, --version              Print version
```

### Common Use Cases

#### Generate SSH certificate (default user)

```bash
sshproxy-rust
```

Uses the `$USER` environment variable (or `%USERNAME%` on Windows) as the NERSC username. Pass your NERSC username explicitly if it differs from your local one.

#### Generate SSH certificate (specific user)

```bash
sshproxy-rust yourusername
```

#### Update stored password

```bash
sshproxy-rust --update-password
```

#### Update stored TOTP secret

```bash
sshproxy-rust --update-secret
```

`--update-password` and `--update-secret` also work when `credential_source` is `local`
(you'll be prompted for the passphrase each time).

#### Check version

```bash
sshproxy-rust --version
```

---

## How It Works

The tool follows a six-step process to generate SSH credentials:

1. **Credential Retrieval**: Loads password and OTP from system credential storage or an age-encrypted local file

2. **TOTP Generation**: Generates the current TOTP code from the stored secret for both the system storage and local file sources

3. **API Request**: POSTs to `https://sshproxy.nersc.gov/create_pair/default/` with HTTP Basic Auth (username:password+OTP)

4. **Key Processing**: Extracts private key and certificate from the combined response

5. **File Management**: 
   - Saves private key to `~/.ssh/nersc` (with 600 permissions on macOS and Linux)
   - Extracts and saves certificate to `~/.ssh/nersc-cert.pub`
   - Generates and saves public key to `~/.ssh/nersc.pub` using `ssh-keygen`

6. **Validation**: Displays certificate validity period (typically 24 hours) using `ssh-keygen -L`

### Certificate Lifecycle

- **Validity Period**: NERSC certificates are typically valid for **24 hours**
- **Renewal**: Simply re-run `sshproxy-rust` to generate a new certificate when the old one expires
- **Automatic Check**: The tool displays the validity period after generation

---

## Security

### Security Features

- ✅ **No plaintext storage**: Credentials stored in OS-native secure storage or an age-encrypted file
- ✅ **TOTP on-the-fly**: TOTP codes generated dynamically, never stored
- ✅ **Secure file permissions**: Private keys and the local credentials file automatically set to 600 on macOS and Linux
- ✅ **HTTPS-only**: All API communication encrypted via TLS
- ✅ **No credential logging**: Passwords and secrets never logged

### Security Considerations

- **macOS Keychain**: Credentials protected by Keychain encryption, same security as Safari passwords
- **Linux Kernel Keyring**: Session-based storage, cleared on logout
- **Windows Credential Manager**: Credentials encrypted with your Windows account (DPAPI) and persist across reboots
- **Local Encrypted File**: Protected by a passphrase-derived key (scrypt, via the `age`
  format); strength depends entirely on passphrase quality. File permissions are set to
  600 on unix as defense-in-depth — the encryption itself is the primary protection on
  all platforms, including Windows, where no filesystem ACL lockdown is applied.
- **HTTPS Basic Auth**: Password and OTP combined and sent via HTTPS Basic Authentication
- **Private Key Protection**: On macOS and Linux, private keys are restricted to the owner (600). On Windows, they inherit the permissions of your `%USERPROFILE%\.ssh` folder

### Best Practices

1. **Keep your TOTP secret secure**: Treat it like a password
2. **Rotate certificates regularly**: Generate new certificates every 24 hours
3. **Use SSH config**: Avoid typing credentials manually
4. **Monitor access**: Check NERSC logs for unauthorized access

---

## Troubleshooting

### "Failed to retrieve password from keyring"

**Cause**: Password not stored in system credential storage.

**Solution**: 
```bash
sshproxy-rust --update-password
```

### "Failed to retrieve TOTP secret from keyring"

**Cause**: TOTP secret not stored in system credential storage.

**Solution**: 
```bash
sshproxy-rust --update-secret
```

### "ssh-keygen not found"

**Cause**: OpenSSH tools not installed or not in PATH.

**Solution**: 
- **macOS**: OpenSSH is pre-installed. Check your PATH.
- **Linux**: Install OpenSSH client:
  ```bash
  # Debian/Ubuntu
  sudo apt-get install openssh-client
  
  # RHEL/CentOS/Fedora
  sudo dnf install openssh-clients
  ```
- **Windows**: Install the OpenSSH Client (Settings > System > Optional features), or in an admin PowerShell:
  ```powershell
  Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
  ```

### "Failed to decode base32 OTP secret"

**Cause**: The stored secret contains characters that are not valid base32. Dashes, spaces, lowercase letters and `=` padding are accepted, but other characters (for example `0`, `1`, `8` or punctuation) are not. This usually means a typo, or the 6-digit code was entered instead of the secret.

**Solution**: Re-enter the secret key from NERSC MFA setup:
```bash
sshproxy-rust --update-secret
```

### "Permission denied" errors

**Cause**: Incorrect file permissions or missing `~/.ssh/` directory.

**Solution**: 
```bash
# Create .ssh directory if it doesn't exist
mkdir -p ~/.ssh
chmod 700 ~/.ssh

# Re-run sshproxy-rust (it will set correct permissions)
sshproxy-rust
```

On Windows (PowerShell):
```powershell
New-Item -ItemType Directory -Force $env:USERPROFILE\.ssh
sshproxy-rust
```

### Certificate expired

**Cause**: NERSC certificates expire after 24 hours.

**Solution**: 
```bash
# Generate a new certificate
sshproxy-rust
```

### "Authentication failed"

**Cause**: Incorrect password or TOTP secret.

**Solution**: 
```bash
# Update password
sshproxy-rust --update-password

# Update TOTP secret
sshproxy-rust --update-secret
```

### macOS Keychain access denied

**Cause**: Application doesn't have Keychain access permission.

**Solution**: 
- Open **System Preferences** → **Security & Privacy** → **Privacy** → **Keychain**
- Ensure Terminal or your terminal emulator has access

---

## Development

### Building from Source

```bash
# Clone repository
git clone https://github.com/aryabhatt/sshproxy-rust.git
cd sshproxy-rust

# Build in debug mode
cargo build

# Build in release mode (optimized)
cargo build --release

# Run directly
cargo run -- --help
```


### Code Documentation

```bash
# Build and open documentation
cargo doc --open

# Build documentation for all dependencies
cargo doc --open --document-private-items
```

---

## Comparison with Original

### Original sshproxy.sh

**Features:**
- Interactive password+OTP prompt
- Multiple output formats (PuTTY support)
- ssh-agent integration
- SOCKS proxy support
- No credential storage
- Manual OTP entry each time

**Pros:**
- More features
- Shell script (easy to read/modify)

**Cons:**
- No credential storage
- Manual OTP entry every time
- Less secure (credentials in memory/history)

### This Rust Implementation

**Features:**
- Secure credential storage
- Automatic TOTP generation
- Core functionality (key retrieval)
- Cross-platform binary
- Modern async architecture

**Pros:**
- Automated TOTP
- Secure credential storage
- Fast and lightweight
- Type-safe Rust implementation

**Cons:**
- No PuTTY format support (yet)
- No ssh-agent integration (yet)
- No SOCKS proxy support (yet)

**Future Enhancements:**
- [ ] ssh-agent integration
- [ ] PuTTY format export
- [ ] SOCKS proxy support
- [ ] Multiple scope support
- [ ] Custom output paths

---

## Dependencies

Core dependencies:

- **clap** - Command-line argument parsing
- **tokio** - Async runtime
- **reqwest** - HTTP client for API requests
- **security-framework** - macOS Keychain access (macOS only)
- **keyring** - Linux kernel keyring and Windows Credential Manager access (Linux and Windows)
- **totp-lite** - TOTP code generation
- **data-encoding** - Base32 decoding for TOTP secrets
- **rpassword** - Secure password input (no echo)
- **dirs** - Cross-platform home directory detection
- **toml** - Configuration file parsing
- **age** - Passphrase-based (scrypt) encryption for the local encrypted credentials file

---

## Contributing

Contributions are welcome! Here's how you can help:

### Reporting Bugs

1. Check existing issues to avoid duplicates
2. Open a new issue with:
   - Description of the problem
   - Steps to reproduce
   - Expected vs actual behavior
   - System information (OS, Rust version)

### Proposing Features

1. Open an issue to discuss the feature
2. Explain the use case and benefits
3. Consider implementation complexity

### Submitting Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Run tests and linters:
   ```bash
   cargo test
   cargo clippy
   cargo fmt
   ```
5. Commit your changes (`git commit -m 'Add amazing feature'`)
6. Push to the branch (`git push origin feature/amazing-feature`)
7. Open a Pull Request

### Code Style

- Follow Rust standard conventions
- Run `cargo fmt` before committing
- Address all `cargo clippy` warnings
- Add tests for new functionality
- Update documentation as needed

---

## License

**BSD-3-Clause License** (matching original sshproxy)

This project maintains the same license as the original NERSC sshproxy to ensure compatibility and proper attribution.

---

## Additional Resources

- **NERSC Documentation**: [https://docs.nersc.gov/connect/mfa/](https://docs.nersc.gov/connect/mfa/)
- **API Documentation**: [https://aryabhatt.github.io/sshproxy-rust/sshproxy_rust/](https://aryabhatt.github.io/sshproxy-rust/sshproxy_rust/)
- **Original sshproxy**: [https://github.com/NERSC/sshproxy](https://github.com/NERSC/sshproxy)

---

## FAQ

### Q: How often do I need to regenerate certificates?

**A:** NERSC certificates expire after 24 hours. You'll need to regenerate daily.

### Q: Can I use this on Windows?

**A:** Yes. Since v2.1.0, Windows is supported. Credentials are stored in Windows Credential Manager, keys are saved to `%USERPROFILE%\.ssh\`, and the built-in Windows OpenSSH Client provides `ssh-keygen`.

### Q: Where can I find my TOTP secret?

**A:** Your TOTP secret is provided when you first set up MFA at NERSC. Check your authenticator app settings or contact NERSC support. It is a base32 string (letters A-Z and digits 2-7); you can paste it with or without dashes or spaces.

### Q: Can I customize the output file location?

**A:** Not currently. The tool uses the standard `~/.ssh/nersc` location. Custom paths may be added in a future release.

### Q: Is this tool officially supported by NERSC?

**A:** No, this is an independent implementation. For official tools, see [NERSC's documentation](https://docs.nersc.gov/).

---

**Version**: 2.2.0  
**Last Updated**: 2026-11-18  
**Maintainer**: [@aryabhatt](https://github.com/aryabhatt)
