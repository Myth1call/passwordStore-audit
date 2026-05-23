---
title: Protocol Audit Report
author: Myth1call
date: May 23, 2026
header-includes:
  - \usepackage{titling}
  - \usepackage{graphicx}
---

\begin{titlepage}
    \centering
    \begin{figure}[h]
        \centering
        \includegraphics[width=0.5\textwidth]{logo.png} 
    \end{figure}
    \vspace*{2cm}
    {\Huge\bfseries Protocol Audit Report\par}
    \vspace{1cm}
    {\Large Version 1.0\par}
    \vspace{2cm}
    {\Large\itshape Myth1call\par}
    \vfill
    {\large \today\par}
\end{titlepage}

\maketitle

<!-- Your report starts here! -->

Prepared by: [Myth1call](https://github.com/Myth1call)

# Table of Contents
- [Table of Contents](#table-of-contents)
- [Protocol Summary](#protocol-summary)
- [Disclaimer](#disclaimer)
- [Risk Classification](#risk-classification)
- [Audit Details](#audit-details)
  - [Scope](#scope)
  - [Roles](#roles)
- [Executive Summary](#executive-summary)
  - [Issues found](#issues-found)
- [Findings](#findings)
- [High](#high)
- [Informational](#informational)

# Protocol Summary

PasswordStore is a single-contract Solidity application that lets a designated owner store and later retrieve a password string on Ethereum. The deployer becomes the owner in the constructor (`s_owner = msg.sender`). The owner is expected to call `setPassword` to update the stored secret and `getPassword` to read it back; `getPassword` reverts for non-owners via `PasswordStore__NotOwner`.

The protocol is intended for users who want a password kept away from casual callers of the contract. In scope for this audit is one contract, `PasswordStore.sol` (Solidity 0.8.18), with no external protocol integrations, tokens, or governance.

# Disclaimer

I make all effort to find as many vulnerabilities in the code in the given time period, but holds no responsibilities for the findings provided in this document. A security audit by the team is not an endorsement of the underlying business or product. The audit was time-boxed and the review of the code was solely on the security aspects of the Solidity implementation of the contracts.

# Risk Classification

|            |        | Impact |        |     |
| ---------- | ------ | ------ | ------ | --- |
|            |        | High   | Medium | Low |
|            | High   | H      | H/M    | M   |
| Likelihood | Medium | H/M    | M      | M/L |
|            | Low    | M      | M/L    | L   |

We use the [CodeHawks](https://docs.codehawks.com/hawks-auditors/how-to-evaluate-a-finding-severity) severity matrix to determine severity. See the documentation for more details.

# Audit Details 

**The findings described in this document correspond the following commit hash:**

Commit hash:
```
7d55682ddc4301a7b13ae9413095feffd9924566
```

## Scope 

```
./src/
 #-- PasswordStore.sol
```

## Roles

- Owner: The user who can set the password and read it
- Outsiders: No one else should be able to set or read the password


# Executive Summary

The audit identified **critical flaws in the core security model**. The contract does not meet its stated goal of a private password: stored data is publicly readable from chain state, and `setPassword` can be called by any address, allowing non-owners to overwrite the password. Together, these issues break both confidentiality and owner-only control over the secret.

Additional findings include incorrect NatSpec on `getPassword` (informational). No medium, low, or gas findings were reported in this review.

**Conclusion:** PasswordStore should **not be deployed to production** in its current form. High-severity issues must be resolved before any mainnet use—at minimum: enforce owner-only access on `setPassword`, and redesign storage so plaintext secrets are never kept on a public blockchain (or document and accept that on-chain storage is always public).


## Issues found

| Severity      | Count |
|---------------|-------|
| High          | 2     |
| Medium        | 0     |
| Low           | 0     |
| Informational | 1     |
| Total         | 3     |

# Findings
## High

### [H-1] Password stored in on-chain is visible to anyone and not private (Root Cause + Impact)

**Description:** All data stored on-chain is visible to anyone and can be read from the blockchain. The `PasswordStore::s_password` variable is intended to be a private variable and one accessed through the onlyOwner `PasswordStore::getPassword` function

I show one such method of reading data off chain.

**Impact:** Anyone can read the private password

**Proof of Concept:** (Proof of code)

1. Create a loccale chain
```bash
anvil
```
2. Deploy contract
```bash
make deploy
```
3.Run the storage tool

```bash
cast storage <ContractAddress> 1 --rpc-url http://127.0.0.1:8545
```
1 - slot for the `s_password`

After bash command you get this:

`0x6d7950617373776f726400000000000000000000000000000000000000000014`

4. Parse to string

```bash
cast parse-bytes32-string 0x6d7950617373776f726400000000000000000000000000000000000000000014
```

After bash command you get the password:

`myPassword`

**Recommended Mitigation:** Do not store plaintext secrets on a public blockchain. If a secret must be associated with this contract, store only encrypted data on-chain and keep the decryption key off-chain (e.g. only in the owner’s wallet/client).



## Likelihood & Impact:
-Impact: HIGH
-Likehood: HIGH
-Severity: HIGH

### [H-2] `PasswordStore::setPassword` has no access controls, so anyone can set the password (Root Cause + Impact)

**Description:** The `PasswordStore::setPassword` as `external` function can set the `PasswordStore:s_password`, but has no access contols. Non-owner of `PasswordStore` contract can change this password to another.

```javascript
    function setPassword(string memory newPassword) external {
@>        s_password = newPassword;
        emit SetNetPassword();
    }

```

**Impact:** Anyone can change `PasswordStore:s_password`

**Proof of Concept:** Add the following to the `PasswordStore.t.sol` test file.
<details>
<Summary>Code in the test file</Summary>

```javascript
    function test_non_owner_setting_password() public {
        vm.startPrank(address(1));
        string memory expectedPassword ="myNewPassword";
        passwordStore.setPassword(expectedPassword);
        vm.stopPrank();

        vm.prank(owner);
        string memory actualPassword = passwordStore.getPassword();

        assertEq(expectedPassword, actualPassword);
    }

```

</details>

**Recommended Mitigation:** Add access control to the external `PasswordStore::setPassword` function.


## Likelihood & Impact:
-Impact: HIGH
-Likehood: HIGH
-Severity: HIGH


## Informational

### [I-1] The `PasswordStore::getPassword` natspec has a parametr that doesn't exist. Natspec is incorrect.


**Description:** 
```javascript
    /*
     * @notice This allows only the owner to retrieve the password.
@>     * @param newPassword The new password to set.
     */
    function getPassword() external view returns (string memory) {
        if (msg.sender != s_owner) {
            revert PasswordStore__NotOwner();
        }
        return s_password;
    }
```

The `PasswordStore::getPassword` signature is `getPassword()` but natspec says `getPassword(string)` 

**Impact:** Natspec is incorrect


**Recommended Mitigation:**  Remove @parametr line in natspec of the `PasswordStore::getPassword` function

```diff
    /*
     * @notice This allows only the owner to retrieve the password.
-     * @param newPassword The new password to set.
     */
    function getPassword() external view returns (string memory) {
        if (msg.sender != s_owner) {
            revert PasswordStore__NotOwner();
        }
        return s_password;
    }
```


## Likelihood & Impact:
-Impact: NONE
-Likehood: NONE
-Severity: Informational/Gas/Non-crits
