/*
  MediGuardian: all cryptography is in this file.
  It uses the browser's built-in Web Crypto API.

  SHA-256      makes a fingerprint of the prescription
  RSA-PSS      signs and verifies
  AES-256-GCM  encrypts and decrypts the prescription
  RSA-OAEP     locks and unlocks the AES key
*/

// ---------- 1. Key generation ----------

// RSA key pair for signing (certificate authority and doctor)
async function generateSigningKeys() {
  return crypto.subtle.generateKey(
    {
      name: "RSA-PSS",
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]), // 65537
      hash: "SHA-256"
    },
    false, // the private key cannot be exported
    ["sign", "verify"]
  );
}

// RSA key pair for locking the AES key (pharmacy)
async function generateLockingKeys() {
  return crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]), // 65537
      hash: "SHA-256"
    },
    false, // the private key cannot be exported
    ["encrypt", "decrypt"]
  );
}

// A new AES key for every prescription
async function generateAesKey() {
  return crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true, // must be exportable so RSA can lock it
    ["encrypt", "decrypt"]
  );
}

// ---------- 2. Hashing and digital signature ----------

async function hashPrescription(prescription) {
  return crypto.subtle.digest("SHA-256", textToBytes(prescription));
}

// The PRIVATE key signs. RSA-PSS applies SHA-256 by itself.
async function signPrescription(prescription, doctorPrivateKey) {
  return crypto.subtle.sign(
    { name: "RSA-PSS", saltLength: 32 },
    doctorPrivateKey,
    textToBytes(prescription)
  );
}

// The PUBLIC key verifies. Returns true or false.
async function verifySignature(prescription, signature, doctorPublicKey) {
  return crypto.subtle.verify(
    { name: "RSA-PSS", saltLength: 32 },
    doctorPublicKey,
    signature,
    textToBytes(prescription)
  );
}

// ---------- 3. Encrypting the prescription with AES ----------

async function encryptPrescription(data, aesKey, prescriptionId) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: textToBytes(prescriptionId) },
    aesKey,
    textToBytes(data)
  );
  return { iv, encrypted };
}

// Throws an error if the encrypted data was changed
async function decryptPrescription(encrypted, iv, aesKey, prescriptionId) {
  const data = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: textToBytes(prescriptionId) },
    aesKey,
    encrypted
  );
  return new TextDecoder().decode(data);
}

// ---------- 4. Locking the AES key with RSA ----------

// The pharmacy's PUBLIC key locks
async function lockAesKey(aesKey, pharmacyPublicKey) {
  const rawKey = await crypto.subtle.exportKey("raw", aesKey);
  return crypto.subtle.encrypt({ name: "RSA-OAEP" }, pharmacyPublicKey, rawKey);
}

// The pharmacy's PRIVATE key unlocks
async function unlockAesKey(lockedKey, pharmacyPrivateKey) {
  const rawKey = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    pharmacyPrivateKey,
    lockedKey
  );
  return crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
}

// ---------- 5. Digital certificates (simplified, not X.509) ----------

async function issueCertificate(name, role, publicKey, authorityPrivateKey) {
  const keyBytes = await crypto.subtle.exportKey("spki", publicKey);
  const details = JSON.stringify({ name, role, publicKey: toBase64(keyBytes) });
  const signature = await crypto.subtle.sign(
    { name: "RSA-PSS", saltLength: 32 },
    authorityPrivateKey,
    textToBytes(details)
  );
  return { details, signature: toBase64(signature) };
}

async function verifyCertificate(certificate, authorityPublicKey) {
  return crypto.subtle.verify(
    { name: "RSA-PSS", saltLength: 32 },
    authorityPublicKey,
    fromBase64(certificate.signature),
    textToBytes(certificate.details)
  );
}

// Take the owner's public key out of a certificate
async function publicKeyFrom(certificate, algorithm, use) {
  const keyBytes = fromBase64(JSON.parse(certificate.details).publicKey);
  return crypto.subtle.importKey(
    "spki", keyBytes, { name: algorithm, hash: "SHA-256" }, false, [use]
  );
}

// ---------- Helpers ----------

// Random 128-bit ID. This is the only thing inside the QR code.
function createPrescriptionId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return "RX-" + [...bytes].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

function textToBytes(text) {
  return new TextEncoder().encode(text);
}

function toBase64(buffer) {
  return btoa(Array.from(new Uint8Array(buffer), b => String.fromCharCode(b)).join(""));
}

function fromBase64(text) {
  return Uint8Array.from(atob(text), c => c.charCodeAt(0));
}
