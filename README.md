# Legal Compliance Checker Contract 📋⚖️

A comprehensive smart contract for managing legal compliance requirements, verification, and auditing on the Stacks blockchain.

## Features ✨

- 🏢 **Entity Registration**: Register organizations and track their compliance status
- 📝 **Compliance Requirements**: Create and manage legal compliance requirements
- ✅ **Compliance Verification**: Submit evidence and get compliance status verified
- 🔍 **Audit Management**: Conduct compliance audits with detailed findings
- 📊 **Reporting**: Generate comprehensive compliance reports
- ⏰ **Deadline Tracking**: Monitor compliance deadlines and extensions
- 🚨 **Emergency Overrides**: Administrative emergency compliance overrides
- 📈 **History Tracking**: Complete audit trail of all compliance changes

## Quick Start 🚀

### Deploy the Contract

```bash
clarinet deploy --testnet
```

### Basic Usage

1. **Register an Entity**
```clarity
(contract-call? .Legal-Compliance-Checker-Contract register-entity "Acme Corp" "Corporation")
```

2. **Create a Compliance Requirement**
```clarity
(contract-call? .Legal-Compliance-Checker-Contract create-compliance-requirement 
  "Data Protection Compliance" 
  "GDPR compliance for data handling" 
  "Privacy" 
  u10000)
```

3. **Submit Compliance Evidence**
```clarity
(contract-call? .Legal-Compliance-Checker-Contract submit-compliance-evidence 
  u1 
  "abc123hash" 
  "GDPR compliance documentation submitted")
```

4. **Approve Compliance** (Admin/Auditor only)
```clarity
(contract-call? .Legal-Compliance-Checker-Contract approve-compliance 
  'SP1ABCD... 
  u1 
  u5000)
```

## Contract Functions 🛠️

### Entity Management
- `register-entity` - Register a new entity
- `deactivate-entity` - Deactivate an entity (admin only)
- `update-entity-profile` - Update entity information
- `get-entity-profile` - Get entity details

### Compliance Requirements
- `create-compliance-requirement` - Create new compliance requirement (admin only)
- `deactivate-requirement` - Deactivate a requirement (admin only)
- `get-compliance-requirement` - Get requirement details
- `get-all-requirements` - List all requirements

### Compliance Management
- `submit-compliance-evidence` - Submit evidence for compliance
- `approve-compliance` - Approve compliance status (admin/auditor)
- `reject-compliance` - Reject compliance status (admin/auditor)
- `revoke-compliance` - Revoke compliance status (admin/auditor)
- `extend-compliance-deadline` - Extend compliance deadline
- `request-compliance-extension` - Request deadline extension

### Audit Functions
- `conduct-audit` - Conduct compliance audit (auditor only)
- `get-compliance-audit` - Get audit details
- `get-audit-trail` - Get compliance history

### Admin Functions
- `set-contract-admin` - Change contract administrator
- `add-authorized-auditor` - Add authorized auditor
- `remove-authorized-auditor` - Remove auditor authorization
- `emergency-compliance-override` - Emergency compliance override
- `bulk-approve-compliance` - Bulk approve multiple entities

### Query Functions
- `is-compliance-current` - Check if compliance is current
- `check-compliance-status` - Get detailed compliance status
- `get-compliance-summary` - Get entity compliance summary
- `generate-compliance-report` - Generate compliance report
- `get-expiring-compliance` - Get expiring compliance items

## Status Types 📋

- `pending-review` - Evidence submitted, awaiting review
- `compliant` - Compliance verified and approved
- `non-compliant` - Compliance rejected or failed
- `extension-requested` - Extension requested by entity
- `revoked` - Compliance status revoked
- `emergency-override` - Emergency admin override

## Error Codes ❌

- `u100` - Unauthorized access
- `u101` - Entity/requirement not found
- `u102` - Entity/requirement already exists
- `u103` - Invalid status or parameters
- `u104` - Compliance expired
- `u105` - Invalid entity

## Testing 🧪

Run the test suite:
```bash
npm install
npm test
```

Check contract syntax:
```bash
clarinet check
```

## Development 💻

This contract uses Clarity 3.0 and requires Clarinet for development and testing.

### Project Structure
```
contracts/
  └── Legal-Compliance-Checker-Contract.clar
tests/
  └── (test files)
settings/
  └── (deployment settings)
```

## License 📄

MIT License - see LICENSE file for details.
