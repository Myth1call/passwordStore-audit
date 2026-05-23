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