# FaRhash Identity Engine

## Overview
The **FaRhash Identity Engine** is a standalone browser-based identity system that leverages **Hardware-Bound Fingerprinting** and **Homomorphic Encryption (Paillier)**. It allows for high-entropy device identification without storing raw identifiable data on the server.

This system is designed to be integrated into Zero-Trust architectures, such as the FaRhash Firewall.

---

## Author
**Shashank Tripathi**

---

## Core Components
- **`server.js`**: Node.js backend managing the Paillier crypto engine and identity store.
- **`creep_extractor.js`**: Advanced attribute harvester used to collect hardware metrics.
- **`stateless_paillier*.js`**: Core cryptographic library for homomorphic operations.
- **`index.html`**: Interactive Demo UI for registration and verification.

---

## Prerequisites
- **Node.js 16+**
- **npm** (included with Node.js)

### Installation
```bash
cd FaRhash_Identity_System
npm install
```

### Execution
```bash
node server.js
```
*The engine will run on [http://localhost:3000](http://localhost:3000).*

---

## Developer Guide: Managing Attributes

This system derives its security from the attributes collected in the browser.

### 1. Adding New Attributes
1.  Open `creep_extractor.js`.
2.  Add a new extraction function (or modify `getNavigatorFingerprint`).
3.  Ensure the new metric is included in the JSON payload sent to the backend.
4.  **Note**: In a Zero-Trust implementation, you must decide if this attribute is **Static** (contributes to the crypto key), **Dynamic** (encrypted via Paillier), or **Volatile** (hashed).

### 2. Removing Attributes
- Simply remove the relevant data point from the payload in `index.html` or the extraction script. 
- **Warning**: Removing a **Static** attribute will change the generated keys and invalidate all previously registered identities for that device.

### 3. Modifying Crypto Behavior
- The `PaillierManager` in `server.js` uses static attributes to generate deterministic keys. If you want to change the entropy source, modify `PaillierManager.generateKeys`.

---

## API Overview
- `POST /api/generate-token`: Generates an identity token from a set of attributes.
- `POST /api/verify-decrypt`: Performs forensic analysis and decrypts dynamic attributes using hardware-bound keys.
- `GET /api/fingerprint`: Retrieves local storage history of recorded identities.
