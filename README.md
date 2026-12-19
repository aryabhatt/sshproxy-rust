# sshproxy-rust

[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-blue)](https://aryabhatt.github.io/sshproxy-rust/)

A stripped-down Rust implementation of NERSC's SSH Proxy client that securely stores credentials in system credential storage or an age-encrypted local file, and automatically generates SSH certificates.

## Quick Start

### Installation

```bash
# From source
cargo build --release
cargo install --path .

# Or from GitHub
cargo install --git https://github.com/aryabhatt/sshproxy-rust --tag v2.2.0
```

### First-Time Setup

```bash
# Store your NERSC password
sshproxy-rust --update-password

# Store your NERSC TOTP secret
sshproxy-rust --update-secret
```

The TOTP secret is the base32 key shown when you set up NERSC MFA, not the 6-digit code from your authenticator app. You can paste it as shown: dashes, spaces, lowercase letters and trailing `=` are all accepted.

Credentials are stored securely in system credential storage:
- **macOS**: Keychain under services `NERSC` (for password) and `NERSC_SECRET` (for TOTP secret)
- **Linux**: Kernel keyring under the same service names
- **Windows**: Credential Manager under the same service names

The service name defaults to `NERSC` and can be overridden in `~/.config/sshproxy-rust/config.toml`:

```toml
[system]
service_name = "MYSITE"
```

Or store credentials in an age-encrypted local file, protected by a passphrase you enter interactively (never stored):

```toml
credential_source = "local"

[local_file]
# path = "/custom/path/credentials.age"   # optional, defaults to
                                            # ~/.config/sshproxy-rust/credentials.age
```

`--update-password` and `--update-secret` work for both `system` and `local` sources (for `local`, you'll be prompted for a passphrase, and asked to confirm it the first time the file is created).

### Generate SSH Certificate

```bash
# Use default username ($USER, or %USERNAME% on Windows)
sshproxy-rust

# Or specify username
sshproxy-rust yourusername
```

Certificates are saved to:
- Private key: `~/.ssh/nersc`
- Certificate: `~/.ssh/nersc-cert.pub`
- Public key: `~/.ssh/nersc.pub`

If a valid certificate already exists, it is reused and no credentials are requested. Expired certificates are removed and replaced automatically.

On Windows, `~` is your user profile folder (`%USERPROFILE%`), and `ssh-keygen` comes from the built-in Windows OpenSSH Client.

## Documentation

📚 **[Complete Documentation](docs/INDEX.md)** - Installation, configuration, troubleshooting, and more

🔧 **[API Documentation](https://aryabhatt.github.io/sshproxy-rust/sshproxy_rust/)** - Full API docs

## Acknowledgments

Documentation created with the help of Claude Sonnet 4.5 via https://chat.cborg.lbl.gov

## License

BSD-3-Clause (matching original sshproxy)
