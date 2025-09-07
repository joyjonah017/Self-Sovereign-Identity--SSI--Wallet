# 🔐 Self-Sovereign Identity (SSI) Wallet

A Clarity smart contract for managing verifiable credentials on the Stacks blockchain. This contract enables users to store, manage, and selectively share digital credentials while maintaining privacy and control over their personal data.

## 🌟 Features

- **🆔 User Registration**: Register with DID (Decentralized Identifier) and public key
- **📜 Credential Management**: Issue, store, and revoke verifiable credentials
- **🏛️ Trusted Issuers**: Whitelist of verified credential issuers
- **🔍 Proof Requests**: Request and respond to credential verification requests
- **🛡️ Privacy Protection**: Share proofs without exposing raw data
- **⏰ Expiration Handling**: Time-based credential validity
- **🚫 Revocation Support**: Ability to revoke compromised credentials

## 🚀 Getting Started

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) installed
- Basic understanding of Clarity smart contracts

### Installation

1. Clone the repository
2. Navigate to the project directory
3. Run Clarinet commands to interact with the contract

## 📋 Contract Functions

### Public Functions

#### User Management
- `register-user(did, public-key)` - Register a new user with DID
- `update-user-profile(did, public-key)` - Update user profile information
- `deactivate-user()` - Deactivate user account

#### Issuer Management
- `add-trusted-issuer(issuer, name)` - Add a trusted credential issuer (owner only)

#### Credential Operations
- `issue-credential(holder, credential-id, type, data-hash, expires-at, metadata)` - Issue new credential
- `revoke-credential(holder, credential-id)` - Revoke existing credential

#### Proof System
- `create-proof-request(request-id, holder, credential-types, purpose, expires-in-blocks)` - Request credential proof
- `respond-to-proof-request(requester, request-id, shared-credentials, response-hash, approved)` - Respond to proof request

### Read-Only Functions

- `get-credential(holder, credential-id)` - Retrieve credential details
- `get-user-profile(user)` - Get user profile information
- `get-trusted-issuer(issuer)` - Check if issuer is trusted
- `get-proof-request(requester, request-id)` - Get proof request details
- `get-proof-response(holder, request-id)` - Get proof response details
- `is-credential-valid(holder, credential-id)` - Check credential validity
- `verify-credential-ownership(holder, credential-id, expected-hash)` - Verify credential ownership
- `get-contract-info()` - Get contract metadata

## 💡 Usage Examples

### 1. Register as a User
```clarity
(contract-call? .Self-Sovereign-Identity register-user "did:stacks:user123" 0x03a1b2c3d4e5f6...)
```

### 2. Issue a Credential (as trusted issuer)
```clarity
(contract-call? .Self-Sovereign-Identity issue-credential 
  'SP1234... 
  "edu-degree-001" 
  "education" 
  0xabcd1234... 
  (some u1000000) 
  "Bachelor of Computer Science")
```

### 3. Create Proof Request
```clarity
(contract-call? .Self-Sovereign-Identity create-proof-request 
  "req-001" 
  'SP1234... 
  (list "education" "age") 
  "Job application verification" 
  u1440)
```

### 4. Respond to Proof Request
```clarity
(contract-call? .Self-Sovereign-Identity respond-to-proof-request 
  'SP5678... 
  "req-001" 
  (list "edu-degree-001") 
  0x1234abcd... 
  true)
```

## 🔒 Security Features

- **Access Control**: Only authorized issuers can issue credentials
- **Expiration Management**: Credentials can have expiration dates
- **Revocation System**: Credentials can be revoked by issuers
- **Privacy Preservation**: Only hashes and proofs are shared, not raw data

## 🏗️ Architecture

The contract uses several data maps to store:
- User profiles with DIDs and public keys
- Credentials with metadata and validity information
- Trusted issuer registry
- Proof requests and responses
- Access control and security measures

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## 📄 License

This project is open source and available under the MIT License.

## 🆘 Support

For questions and support, please open an issue in the GitHub repository.

---

Built with ❤️ for the Stacks ecosystem
```

