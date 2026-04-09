// stateless_paillier_web.js
// Client-side implementation of FaRhash Paillier using WebCrypto API (window.crypto.subtle)

// --- Utility: ArrayBuffer & Hex Conversions ---
function bufToHex(buffer) {
    return Array.from(new Uint8Array(buffer))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

function hexToBuf(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
    }
    return bytes.buffer;
}

function strToBuf(str) {
    return new TextEncoder().encode(str);
}

// --- Math Helpers (BigInt native in modern browsers) ---
function modPow(base, exp, mod) {
    let res = 1n;
    base %= mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) res = (res * base) % mod;
        base = (base * base) % mod;
        exp /= 2n;
    }
    return res;
}

function gcd(a, b) {
    while (b) { [a, b] = [b, a % b]; }
    return a;
}

function modInv(a, m) {
    let m0 = m, x0 = 0n, x1 = 1n;
    if (m === 1n) return 0n;
    while (a > 1n) {
        let q = a / m;
        let t = m;
        m = a % m;
        a = t;
        t = x0;
        x0 = x1 - q * x0;
        x1 = t;
    }
    if (x1 < 0n) x1 += m0;
    return x1;
}

// --- Deterministic Primality Test (Miller-Rabin) ---
const BASES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71].map(BigInt);

function isProbablyPrime(n) {
    if (n < 2n) return false;
    if (n === 2n || n === 3n) return true;
    if (n % 2n === 0n) return false;

    let d = n - 1n;
    let s = 0n;
    while (d % 2n === 0n) {
        d /= 2n;
        s++;
    }

    for (const a of BASES) {
        if (n <= a) break;
        let x = modPow(a, d, n);
        if (x === 1n || x === n - 1n) continue;
        let composite = true;
        for (let r = 1n; r < s; r++) {
            x = (x * x) % n;
            if (x === n - 1n) {
                composite = false;
                break;
            }
        }
        if (composite) return false;
    }
    return true;
}

// --- Key Generation WebCrypto ---
async function derivePrimeWeb(seedStr, infoStr) {
    // 1. Import raw seed into WebCrypto HKDF Key format
    const ikm = await window.crypto.subtle.importKey(
        "raw",
        strToBuf(seedStr),
        "HKDF",
        false,
        ["deriveBits"]
    );

    // 2. Derive 1024 bits (128 bytes) using HKDF-SHA256
    const derivedBits = await window.crypto.subtle.deriveBits(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt: new Uint8Array(0), // empty salt as per backend
            info: strToBuf(infoStr)
        },
        ikm,
        1024 // bits
    );

    let candidate = BigInt('0x' + bufToHex(derivedBits));

    // Ensure odd
    if (candidate % 2n === 0n) candidate += 1n;

    // Search for prime
    while (!isProbablyPrime(candidate)) {
        candidate += 2n;
    }
    return candidate;
}

export class WebPaillierManager {
    static async generateKeys(staticAttrsObj) {
        const seedStr = Object.keys(staticAttrsObj).sort().map(k => `${k}:${String(staticAttrsObj[k])}`).join('|');
        console.log(`[WebPaillier] Generating Keys locally from seed: ${seedStr.substring(0, 32)}...`);

        const p = await derivePrimeWeb(seedStr, 'Paillier-P');
        const q = await derivePrimeWeb(seedStr, 'Paillier-Q');

        const n = p * q;
        const n2 = n * n;
        const g = n + 1n;
        const lambda = (p - 1n) * (q - 1n);
        const mu = modInv(lambda, n);

        return {
            pub: { n, n2, g },
            priv: { lambda, mu },
            seedStr
        };
    }

    static async getDeterministicR(seedStr, valueBigInt, n) {
        const input = seedStr + ":DeterministicR:" + valueBigInt.toString();
        const hashBuf = await window.crypto.subtle.digest('SHA-512', strToBuf(input));
        let r = BigInt('0x' + bufToHex(hashBuf)) % n;
        while (r <= 0n || gcd(r, n) !== 1n) {
            r = (r + 1n) % n;
        }
        return r;
    }

    static async encrypt(valueBigInt, pubKey, useRandom = true, seedStr = "") {
        const { n, n2, g } = pubKey;
        let r;

        if (useRandom) {
            do {
                const buf = new Uint8Array(256); // 2048 bit randomness
                window.crypto.getRandomValues(buf);
                r = BigInt('0x' + bufToHex(buf)) % n;
            } while (r <= 0n || gcd(r, n) !== 1n);
        } else {
            r = await this.getDeterministicR(seedStr, valueBigInt, n);
        }

        const gm = modPow(g, valueBigInt, n2);
        const rn = modPow(r, n, n2);
        const c = (gm * rn) % n2;
        return c;
    }

    // Decryption is technically not needed purely on the client for Auth!
    // But keeping it for completeness / testing locally.
    static decrypt(cBigInt, privKey, pubKey) {
        const { lambda, mu } = privKey;
        const { n, n2 } = pubKey;

        const cLambda = modPow(cBigInt, lambda, n2);
        const L = (cLambda - 1n) / n;
        const m = (L * mu) % n;
        return m;
    }

    // Data Packing Strategy 1 Helper
    // Packs an object into a single delimited string and converts to BigInt
    // Ex: {tz: 120, lang: "en"} -> "tz:120|lang:en" -> Hex -> BigInt
    static packDataToBigInt(dynamicVars) {
        const str = Object.keys(dynamicVars).sort().map(k => `${k}:${String(dynamicVars[k])}`).join('|');
        const hex = bufToHex(strToBuf(str));
        return {
            bigIntVal: BigInt('0x' + hex),
            rawStr: str
        };
    }
}
