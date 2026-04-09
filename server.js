/**
 * FaRhash Identity Engine
 * Author: Shashank Tripathi
 * Description: Standalone Node.js server for homomorphic encryption (Paillier) 
 *              and hardware-bound browser fingerprinting.
 */
import express from 'express';
import os from 'os';
import crypto from 'crypto';
import cors from 'cors';
import path from 'path';
import fs from 'fs/promises';
import { fileURLToPath } from 'url';
import { PaillierManager } from './stateless_paillier.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;
const STORE_FILE = path.join(__dirname, 'fingerprint_store.json');

app.use(cors());
app.use(express.json({ limit: '10mb' })); // Allow larger payloads for fingerprint data

// Helper to read store
async function readStore() {
    try {
        const data = await fs.readFile(STORE_FILE, 'utf8');
        return JSON.parse(data);
    } catch (error) {
        // If file doesn't exist or is invalid, return empty array
        return [];
    }
}

// Helper to write store
async function writeStore(data) {
    await fs.writeFile(STORE_FILE, JSON.stringify(data, null, 2), 'utf8');
}

// API ROUTES (must come BEFORE static file serving)

// --- Paillier Crypto System (Delegated to PaillierManager) ---
// No global keys. Keys are generated per-request based on Static Attributes.

// Helper: Encode arbitrary data to BigInt (Reversible)
function encodeData(data) {
    if (data === undefined || data === null) return 0n;
    // 1. Serialize to JSON string
    // 2. Convert to Buffer -> Hex -> BigInt
    // Note: We strip quotes for simple strings if possible? 
    // No, strictly use JSON to handle numbers vs strings vs objects correctly.
    const json = JSON.stringify(data);
    const buf = Buffer.from(json, 'utf8');
    const hex = buf.toString('hex');
    const bi = BigInt('0x' + hex);
    return bi;
}

// Helper: Decode BigInt back to original data
function decodeData(bi) {
    try {
        if (bi === 0n) return null;
        let hex = bi.toString(16);
        if (hex.length % 2 !== 0) hex = '0' + hex;
        const buf = Buffer.from(hex, 'hex');
        const json = buf.toString('utf8');
        return JSON.parse(json);
    } catch (e) {
        // console.warn("Decode failed:", e.message);
        return "Error: Decode Failed";
    }
}
// In-memory identity cache (Resets on server restart)
const knownIdentities = new Map();

app.post('/api/generate-token', async (req, res) => {
    try {
        const attributes = req.body;
        // Check query param for Randomness toggle (Default True)
        const useRandom = req.query.useRandom !== 'false';

        // 1. Classification
        const staticAttrs = {};
        const dynamicAttrs = {};
        const volatileAttrs = {};

        for (const [key, item] of Object.entries(attributes)) {
            if (!item.type) throw new Error(`Attribute ${key} missing type`);
            if (item.type === 'static') staticAttrs[key] = item.val;
            else if (item.type === 'dynamic') dynamicAttrs[key] = item.val;
            else if (item.type === 'volatile') volatileAttrs[key] = item.val;
        }

        // 2. Generate Deterministic Keys from Static Attributes
        // keys = { pub, priv, seedStr }
        const keys = PaillierManager.generateKeys(staticAttrs);

        // Calculate Seed Hex for Volatile Hashing
        const seedHex = crypto.createHash('sha256').update(keys.seedStr).digest('hex');

        // --- Identity / Session Tracking ---
        let identityCtx = knownIdentities.get(seedHex);
        if (!identityCtx) {
            identityCtx = { count: 1, firstSeen: new Date().toISOString() };
            knownIdentities.set(seedHex, identityCtx);
        } else {
            identityCtx.count++;
        }
        console.log(`[Token Gen] SeedHash: ${seedHex.substring(0, 8)}... Random: ${useRandom} | Visit #${identityCtx.count}`);

        // 3. Dynamic Attribute Processing (Paillier Encrypt)
        const dynamicTokens = [];
        const sortedDynamicKeys = Object.keys(dynamicAttrs).sort();

        for (const key of sortedDynamicKeys) {
            let val = encodeData(dynamicAttrs[key]);

            // Overflow Check (m < n)
            if (val >= keys.pub.n) {
                const h = crypto.createHash('sha256').update(JSON.stringify(dynamicAttrs[key])).digest('hex');
                val = encodeData("SHA256:" + h);
            }

            // Encrypt using PaillierManager
            // Pass useRandom flag and seedStr (for deterministic R generation)
            const cBigInt = PaillierManager.encrypt(val, keys.pub, useRandom, keys.seedStr);

            dynamicTokens.push({
                id: key,
                val: cBigInt.toString(16), // Store as Hex
                type: 'dynamic',
                algo: useRandom ? 'paillier-probabilistic-v2' : 'paillier-deterministic-v2'
            });
        }

        // 4. Volatile (Same as before)
        const volatileTokens = [];
        const sortedVolatileKeys = Object.keys(volatileAttrs).sort();
        for (const key of sortedVolatileKeys) {
            const val = volatileAttrs[key];
            const hashedVal = crypto.createHash('sha256').update(String(val) + seedHex).digest('hex');
            volatileTokens.push({
                id: key,
                val: hashedVal,
                type: 'volatile',
                algo: 'sha256'
            });
        }

        const finalTokens = [...dynamicTokens, ...volatileTokens].sort((a, b) => a.id.localeCompare(b.id));

        res.json({
            seed: seedHex,
            subTokens: finalTokens,
            meta: {
                staticCount: Object.keys(staticAttrs).length
            },
            identity: {
                matchesExisting: identityCtx.count > 1,
                visitCount: identityCtx.count,
                firstSeen: identityCtx.firstSeen,
                uniquenessDrivers: Object.keys(staticAttrs).sort() // The static attributes that determined this identity
            }
        });

    } catch (error) {
        console.error("Token Gen Error:", error);
        res.status(500).json({ error: "Token Generation Failed: " + error.message });
    }
});

// Endpoint to get fingerprint history
app.get('/api/fingerprint', async (req, res) => {
    console.log('GET /api/fingerprint - Loading history');
    const history = await readStore();
    res.json(history);
});

// Endpoint to save new fingerprint
app.post('/api/fingerprint', async (req, res) => {
    try {
        console.log('POST /api/fingerprint - Saving new entry');
        const newEntry = {
            timestamp: new Date().toISOString(),
            ...req.body
        };

        const history = await readStore();
        // Prepend new entry
        history.unshift(newEntry);

        // Optional: Limit history size (e.g., keep last 50)
        if (history.length > 50) {
            history.length = 50;
        }

        await writeStore(history);
        res.json({ success: true, message: "Fingerprint saved", entry: newEntry });
    } catch (error) {
        console.error("Failed to save fingerprint:", error);
        res.status(500).json({ error: "Failed to save fingerprint" });
    }
});

// Endpoint to get Client IP
app.get('/api/my-ip', (req, res) => {
    // Check standard headers for proxy or direct connection
    const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
    res.json({ ip: ip || 'Unknown' });
});

// Endpoint to reflect HTTP Headers (Fingerprinting)
app.get('/api/client-headers', (req, res) => {
    const interesting = [
        'accept', 'accept-language', 'accept-encoding',
        'user-agent', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform', 'sec-ch-ua-bitness',
        'upgrade-insecure-requests', 'dnt', 'device-memory', 'rtt', 'downlink', 'ect'
    ];

    const result = {};
    // Capture standard headers
    for (const k of Object.keys(req.headers)) {
        if (interesting.includes(k.toLowerCase())) {
            result[k] = req.headers[k];
        }
    }
    // Reflect IP here too
    result['x-client-ip'] = req.headers['x-forwarded-for'] || req.socket.remoteAddress;

    res.json(result);
});

// Verification / Forensic Analysis Endpoint
app.post('/api/verify-decrypt', async (req, res) => {
    try {
        const { subTokens, currentValues, staticValues, currentSeed } = req.body;
        // Note: 'currentSeed' is unused for Key Gen, assuming we recalculate from staticValues.
        // It's used for Volatile check if needed.

        if (!subTokens || !Array.isArray(subTokens)) throw new Error("Invalid subTokens");
        if (!staticValues) throw new Error("Missing staticValues for Key Regeneration");

        // 1. Regenerate Keys from CURRENT Static Values
        const keys = PaillierManager.generateKeys(staticValues);

        const results = subTokens.map(t => {
            let item = { id: t.id, type: t.type, enc: t.val };
            const currentRaw = (currentValues && currentValues[t.id] !== undefined) ? currentValues[t.id] : undefined;

            if (t.type === 'dynamic') {
                // Decrypt using Regenerated Private Key
                try {
                    const cBigInt = BigInt('0x' + t.val);
                    const mBigInt = PaillierManager.decrypt(cBigInt, keys.priv, keys.pub);
                    item.dec = decodeData(mBigInt);
                } catch (e) {
                    item.dec = "Err: Decryption Failed";
                }

                if (currentRaw !== undefined) {
                    let newVal = currentRaw;

                    // Handle Overflow Hash check
                    if (typeof item.dec === 'string' && item.dec.startsWith('SHA256:')) {
                        const h = crypto.createHash('sha256').update(JSON.stringify(currentRaw)).digest('hex');
                        newVal = "SHA256:" + h;
                    }

                    item.newVal = newVal;
                    // Strict Match Check (Implicit Verification)
                    // If Keys are wrong (Static changed), item.dec will be garbage and won't match.
                    item.match = (JSON.stringify(item.dec) === JSON.stringify(newVal));

                    // Debug
                    // console.log(`[Verify] ${t.id}: ${item.match ? 'MATCH' : 'FAIL'} (Dec: ${JSON.stringify(item.dec).substring(0,20)}...)`);
                }
            } else {
                // Volatile
                item.dec = "[Irreversible Hash]";
                if (currentRaw !== undefined && currentSeed) {
                    // For Volatile, we continue using the seed passed by client (Hash of current static) OR recalculate?
                    // User said: "The use of static seed for volatile remains unchanged."
                    // Client passes 'currentSeed'.
                    const hNew = crypto.createHash('sha256').update(String(currentRaw) + currentSeed).digest('hex');
                    item.newVal = hNew;
                    item.match = (t.val === hNew);
                } else {
                    item.match = "unknown";
                }
            }
            return item;
        });
        res.json({ results });
    } catch (e) {
        console.error("Verify Error:", e);
        res.status(500).json({ error: e.message });
    }
});

// --- In-Memory Database for Authentication Handshake ---
const userDatabase = new Map(); // Maps userId -> tokenBlob

app.post('/api/auth-challenge', async (req, res) => {
    try {
        const { userId, token, checksum } = req.body;
        if (!userId || !token || !checksum) {
            return res.status(400).json({ status: 'Error', error: 'Missing parameters' });
        }

        // Verify Server-Side Checksum to ensure transmission integrity
        if (checksum.length !== 64) {
            return res.status(400).json({ status: 'Error', error: 'Invalid checksum format' });
        }
        const serverChecksum = crypto.createHash('sha256').update(token).digest('hex');
        if (serverChecksum !== checksum) {
            return res.status(400).json({ status: 'Error', error: 'Checksum Failed! Payload tampered.' });
        }

        // Check if User exists
        if (!userDatabase.has(userId)) {
            // First time seeing this user: Register them
            userDatabase.set(userId, token);
            console.log(`[Auth] Registered New User: ${userId}`);
            return res.json({ status: 'Registered' });
        } else {
            // Returning User: Verify Token
            const storedToken = userDatabase.get(userId);

            // Because the Paillier crypto was run deterministically on the client using 
            // the hardware-derived Static Keys, if the hardware hasn't changed, 
            // the generated ciphertext token will match identically.
            if (storedToken === token) {
                console.log(`[Auth] User ${userId} Authenticated successfully.`);
                return res.json({ status: 'Authenticated' });
            } else {
                console.warn(`[Auth] User ${userId} DENIED. Hardware footprint changed.`);
                return res.json({ status: 'Denied' });
            }
        }

    } catch (e) {
        console.error(e);
        res.status(500).json({ status: 'Error', error: e.message });
    }
});

// STATIC FILE SERVING (must come AFTER API routes)
app.use(express.static('.')); // Serve static files (index.html, etc.)

app.listen(PORT, '0.0.0.0', () => {
    const nets = os.networkInterfaces();
    let localIP = 'localhost';

    for (const name of Object.keys(nets)) {
        for (const net of nets[name]) {
            if (net.family === 'IPv4' && !net.internal) {
                localIP = net.address;
                break;
            }
        }
    }

    console.log(`\n==================================================`);
    console.log(` FaRHash Identity Engine Running`);
    console.log(`--------------------------------------------------`);
    console.log(` Local:   http://localhost:${PORT}/index.html`);
    console.log(` Network: http://${localIP}:${PORT}/index.html`);
    console.log(`==================================================\n`);
});
