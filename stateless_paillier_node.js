import crypto from 'crypto';

// --- Math Helpers ---
function modPow(base, exp, mod) {
    let res = 1n;
    base %= mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) res = (res * base) % mod;
        base = (base * base) % mod;
        exp /= 2n; // integer division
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

    // Write n-1 = 2^r * d
    let d = n - 1n;
    let s = 0n;
    while (d % 2n === 0n) {
        d /= 2n;
        s++;
    }

    // Deterministic checks using fixed BASES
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

// --- Key Generation ---

function derivePrime(seedStr, infoStr) {
    // HKDF to get candidate bytes (128 bytes = 1024 bits)
    // Use seed as IKM. Salt is empty.
    const key = crypto.hkdfSync('sha256', seedStr, Buffer.alloc(0), infoStr, 128); // 1024 bits
    let candidate = BigInt('0x' + Buffer.from(key).toString('hex'));

    // Ensure odd
    if (candidate % 2n === 0n) candidate += 1n;

    // Search for next prime
    // Note: This might take time.
    while (!isProbablyPrime(candidate)) {
        candidate += 2n;
    }
    return candidate;
}

export class PaillierManager {
    static generateKeys(staticAttrsObj) {
        // Deterministic Seed Construction
        // Ensure consistent sorting and formatting
        const seedStr = Object.keys(staticAttrsObj).sort().map(k => `${k}:${String(staticAttrsObj[k])}`).join('|');

        console.log(`[Paillier] Generating Deterministic Keys from Seed: ${seedStr.substring(0, 32)}...`);
        const p = derivePrime(seedStr, 'Paillier-P');
        const q = derivePrime(seedStr, 'Paillier-Q');

        if (p === q) {
            console.warn("Derived p === q. This is extremely unlikely.");
        }

        const n = p * q;
        const n2 = n * n;
        const g = n + 1n; // Simple generator (n+1)
        const lambda = (p - 1n) * (q - 1n);
        const mu = modInv(lambda, n);

        return {
            pub: { n, n2, g },
            priv: { lambda, mu },
            seedStr
        };
    }

    // Encrypt with configurable randomness (Probabilistic vs Deterministic)
    static encrypt(valueBigInt, pubKey, useRandom = true, seedStr = "") {
        const { n, n2, g } = pubKey;

        let r;
        if (useRandom) {
            // GEN RANDOM r using crypto.randomBytes
            do {
                const buf = crypto.randomBytes(256);
                r = BigInt('0x' + buf.toString('hex')) % n;
            } while (r <= 0n || gcd(r, n) !== 1n);
        } else {
            // Deterministic R based on Seed and Value
            const input = seedStr + ":DeterministicR:" + valueBigInt.toString();
            const hash = crypto.createHash('sha512').update(input).digest('hex');
            r = BigInt('0x' + hash) % n;
            while (r <= 0n || gcd(r, n) !== 1n) {
                r = (r + 1n) % n;
            }
        }

        const gm = modPow(g, valueBigInt, n2);
        const rn = modPow(r, n, n2);
        const c = (gm * rn) % n2;
        return c;
    }

    // Standard Decrypt
    static decrypt(cBigInt, privKey, pubKey) {
        const { lambda, mu } = privKey;
        const { n, n2 } = pubKey;

        const cLambda = modPow(cBigInt, lambda, n2);
        const L = (cLambda - 1n) / n;
        const m = (L * mu) % n;
        return m;
    }
}
