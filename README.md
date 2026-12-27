# MediGuardian

A student simulation of a secure electronic prescription system, made for SKJ4143.

A doctor signs and encrypts a prescription, the patient carries a QR code, and the pharmacy checks everything before giving the medicine.

## Cryptography used

| Job | Method | Function in `crypto.js` |
|---|---|---|
| Key generation | RSA-3072, AES-256 | `generateSigningKeys`, `generateLockingKeys`, `generateAesKey` |
| Hashing | SHA-256 | `hashPrescription` |
| Digital signature | RSA-PSS | `signPrescription`, `verifySignature` |
| Encryption | AES-256-GCM | `encryptPrescription`, `decryptPrescription` |
| Protecting the AES key | RSA-OAEP | `lockAesKey`, `unlockAesKey` |
| Digital certificate | RSA-PSS | `issueCertificate`, `verifyCertificate` |

All of it uses the browser's built-in [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API).

## Files

- `index.html`: the page
- `style.css`: the design
- `crypto.js`: all the cryptography
- `app.js`: screens, attacks and the simulated server
- `qrcode.js`: QR code library by Kazuhiko Arase (MIT licence)

## Limitations

This is a simulation, not a medical system. All private keys are in one browser, the server and certificate authority are simulated, the certificates are simplified and not X.509, and refreshing the page clears everything. All people and places are made up.
