# Contributing to DiskProbe

Thank you for your interest in contributing to DiskProbe! This document provides guidelines and information for contributors.

## Code of Conduct

By participating in this project, you agree to abide by our Code of Conduct. Please be respectful and constructive in all interactions.

## How to Contribute

### Reporting Bugs

Before creating a bug report:

1. Check the [existing issues](https://github.com/gl1tch0x1/DiskProbe/issues) to avoid duplicates
2. Try to reproduce the issue with the latest version
3. Gather relevant information (OS, Rust version, device type, error messages)

When creating a bug report, include:

- **Description**: Clear description of the bug
- **Steps to Reproduce**: Minimal steps to reproduce the issue
- **Expected Behavior**: What you expected to happen
- **Actual Behavior**: What actually happened
- **Environment**: OS, Rust version, device information
- **Logs**: Relevant error messages or logs

### Suggesting Enhancements

Enhancement suggestions are welcome! Please:

1. Check existing issues and discussions first
2. Clearly describe the enhancement and its benefits
3. Explain how it fits with DiskProbe's goals
4. Consider backward compatibility

### Pull Requests

We welcome pull requests! Please follow these guidelines:

#### Before Submitting

1. **Fork the repository** and create a feature branch
2. **Write tests** for new functionality
3. **Update documentation** (README, inline docs, examples)
4. **Run tests** locally: `cargo test --workspace`
5. **Run lints**: `cargo clippy --workspace --all-targets`
6. **Format code**: `cargo fmt --all`

#### Commit Messages

Use clear, descriptive commit messages:

```
feat: add partition recovery for GPT
fix: handle malformed SMART data gracefully
refactor: extract device discovery logic
docs: update installation instructions
```

#### Pull Request Template

When creating a pull request, please include:

- **Description**: What changes were made and why
- **Related Issues**: Link to related issues (closes #123)
- **Testing**: How the changes were tested
- **Breaking Changes**: Any breaking changes (if applicable)
- **Documentation**: Documentation updates (if applicable)

#### Code Review Process

1. Maintainers will review your PR
2. Address any feedback or requested changes
3. Once approved, your PR will be merged
4. Thank you for your contribution!

## Development Setup

### Prerequisites

- **Rust** 1.70+ (see rust-toolchain.toml)
- **C Compiler** (gcc/clang for Linux, MSVC for Windows)
- **Git**

### Building

```bash
# Clone the repository
git clone https://github.com/gl1tch0x1/DiskProbe.git
cd DiskProbe

# Build the project
cargo build --release --workspace

# Run tests
cargo test --workspace

# Run lints
cargo clippy --workspace --all-targets

# Format code
cargo fmt --all
```

### Project Structure

```
DiskProbe/
├── src/              # Core library
│   ├── transport/    # ATA/NVMe device communication
│   ├── identify/     # Device identification parsing
│   ├── logs/         # SMART/FARM/NVMe log parsing
│   ├── media/        # Media scanning and analysis
│   ├── partitions/   # Partition table parsing
│   ├── entropy/      # Entropy analysis
│   ├── carve/        # File carving
│   └── ...
├── gui/              # Desktop GUI application
├── native/           # C/C++ native code
├── tests/            # Integration tests
└── docs/             # Documentation
```

## Coding Standards

### Rust Style

- Follow [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/)
- Use `cargo fmt` for consistent formatting
- Use `cargo clippy` for linting
- Write idiomatic Rust code
- Prefer safe code over unsafe code
- Document public APIs with rustdoc comments

### Error Handling

- Use the custom `Error` enum for consistent error handling
- Propagate errors with `?` operator
- Provide meaningful error messages
- Handle errors gracefully at appropriate boundaries

### Testing

- Write unit tests for new functions
- Write integration tests for new features
- Test edge cases and error conditions
- Aim for >80% code coverage

### Documentation

- Update README.md for user-facing changes
- Add rustdoc comments for public APIs
- Update inline documentation for complex logic
- Add examples for new features

## Platform-Specific Considerations

### Linux

- Requires root/sudo for device access
- Uses SG_IO ioctl for ATA commands
- Supports NVMe admin commands

### Windows

- Requires Administrator privileges
- Uses IOCTL_ATA_PASS_THROUGH for ATA commands
- Uses IOCTL_STORAGE_QUERY_PROPERTY for NVMe

### macOS

- Requires root access
- Limited support (IOKit integration planned)
- Focus on file-based analysis

## Security Considerations

- **Never commit secrets** (API keys, passwords, etc.)
- **Review dependencies** regularly with `cargo audit`
- **Follow security best practices** for unsafe code
- **Report security vulnerabilities** privately (see SECURITY.md)

## Release Process

Releases are managed by maintainers. The process includes:

1. Version bump in Cargo.toml
2. Changelog update
3. Tag creation
4. Build and test verification
5. GitHub release creation

## Getting Help

- **Issues**: https://github.com/gl1tch0x1/DiskProbe/issues
- **Discussions**: https://github.com/gl1tch0x1/DiskProbe/discussions
- **Documentation**: See README.md and inline docs

## License

By contributing to DiskProbe, you agree that your contributions will be licensed under the same dual license (MIT OR Apache-2.0) as the project.

## Recognition

Contributors will be recognized in:
- Git commit history
- Release notes
- CONTRIBUTORS.md (if applicable)

Thank you for contributing to DiskProbe! Your efforts help make storage forensics accessible to everyone.
