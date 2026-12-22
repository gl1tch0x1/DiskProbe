# Security Policy

## Supported Versions

We provide security updates for the following versions:

| Version | Supported          |
| ------- | ------------------ |
| 0.4.x   | :white_check_mark: |
| 0.3.x   | :white_check_mark: |
| < 0.3   | :x:                |

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security vulnerability in DiskProbe, please report it responsibly.

### How to Report

**DO NOT** create a public GitHub issue for security vulnerabilities.

Instead, please report security vulnerabilities by:

1. **Email**: Send a detailed report to the maintainers at the security email address listed in the repository
2. **Private Disclosure**: Use GitHub's private vulnerability reporting feature if available
3. **Encrypted Communication**: For sensitive reports, use PGP encryption if a key is provided

### What to Include

When reporting a vulnerability, please include:

- **Description**: Clear description of the vulnerability
- **Impact**: Potential impact and severity assessment
- **Reproduction Steps**: Detailed steps to reproduce the issue
- **Proof of Concept**: Code or commands that demonstrate the vulnerability
- **Affected Versions**: Which versions are affected
- **Suggested Fix**: If you have suggestions for fixing the issue
- **Your Contact Information**: How we can reach you for follow-up

### Response Timeline

- **Initial Response**: Within 48 hours
- **Status Update**: Within 7 days
- **Fix Timeline**: Depends on severity (critical: 7 days, high: 30 days, medium: 90 days)

### Disclosure Policy

We follow responsible disclosure:

1. We will acknowledge receipt of your report
2. We will investigate and confirm the vulnerability
3. We will develop and test a fix
4. We will coordinate disclosure with you
5. We will release the fix and credit you (if desired)
6. We will publish a security advisory

### Scope

Security vulnerabilities in the following areas are in scope:

- **Memory Safety**: Buffer overflows, use-after-free, etc.
- **Input Validation**: Malformed device data, file parsing issues
- **Privilege Escalation**: Unauthorized access to system resources
- **Data Exposure**: Leakage of sensitive information
- **Denial of Service**: Crashes or hangs from malicious input
- **Cryptographic Issues**: Weak hashing, improper randomness

### Out of Scope

The following are generally out of scope:

- **Physical Access**: Attacks requiring physical device access
- **Social Engineering**: Phishing, social engineering attacks
- **Third-Party Dependencies**: Vulnerabilities in dependencies (report to upstream)
- **Theoretical Issues**: Issues without practical exploitation

## Security Best Practices

### For Users

- **Run with minimal privileges**: Only use elevated privileges when necessary
- **Verify device integrity**: Ensure devices are trustworthy before scanning
- **Protect reports**: Reports may contain sensitive device information
- **Keep updated**: Regularly update to the latest version
- **Review audit logs**: Check custody logs for tampering

### For Developers

- **Code Review**: All code changes require review
- **Dependency Auditing**: Run `cargo audit` regularly
- **Unsafe Code**: Minimize and carefully review unsafe blocks
- **Input Validation**: Validate all external inputs
- **Error Handling**: Handle errors gracefully
- **Testing**: Comprehensive testing including edge cases

## Known Security Considerations

### Low-Level Device Access

DiskProbe requires elevated privileges to access raw devices. This is necessary for:

- Reading SMART data and device logs
- Performing raw media scans
- Accessing partition tables

**Mitigation**: Always run DiskProbe in a secure environment and verify device authenticity.

### File Parsing

DiskProbe parses various file formats (partition tables, filesystem structures, etc.). Malformed files could potentially cause issues.

**Mitigation**: Comprehensive input validation and bounds checking are implemented. Report any parsing issues immediately.

### Audit Log Integrity

The custody audit log uses hash chaining to detect tampering. However, it is not tamper-proof against determined attackers.

**Mitigation**: Store audit logs securely and consider external anchoring for critical investigations.

## Security Updates

Security updates are released as part of regular releases. Critical vulnerabilities may receive emergency patches.

Subscribe to release notifications to stay informed about security updates.

## Acknowledgments

We thank the security research community for helping keep DiskProbe secure. Security researchers who report valid vulnerabilities will be acknowledged in release notes (unless they prefer to remain anonymous).

## Contact

For security-related questions or concerns:

- **Security Email**: [security@diskprobe.dev](mailto:security@diskprobe.dev)
- **GitHub**: https://github.com/gl1tch0x1/DiskProbe/security

Thank you for helping keep DiskProbe secure!
