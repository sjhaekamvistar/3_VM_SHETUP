const crypto = require('crypto');
const IdentityService = require('./identity.service');

const MASTER_SECRET = process.env.ENCRYPTION_SECRET;
if (!MASTER_SECRET) {
    throw new Error('FATAL: ENCRYPTION_SECRET environment variable is not set.');
}
const LEGACY_ALGORITHM = 'aes-256-cbc';
const LEGACY_MASTER_SECRET = process.env.LEGACY_ENCRYPTION_SECRET || MASTER_SECRET;

class CryptoService {

    // Computes SHA-256 hash of normalized JSON payload
    static hashData(jsonData) {
        const normalized = this.normalizeData(jsonData);
        const hash = crypto.createHash('sha256');
        hash.update(JSON.stringify(normalized));
        return hash.digest('hex');
    }

    static normalizeToString(value) {
        const normalized = this.normalizeData(value);
        return (typeof normalized === 'object' && normalized !== null)
            ? JSON.stringify(normalized)
            : normalized;
    }

    // Normalizes strings, numbers, ligatures, whitespace, blanks, and formats for deterministic output
    static normalizeData(data) {
        if (data === null || data === undefined) {
            return '';
        }

        if (typeof data !== 'object') {
            data = String(data);
        }

        if (typeof data === 'string') {
            let str = data
                .normalize('NFKC')
                .replace(/[\uFEFF\u200B-\u200F]/g, '')
                .replace(/[\u2018\u2019`]/g, "'")
                .replace(/[\u201C\u201D]/g, '"')
                .replace(/[\u2013\u2014\u2212]/g, '-')
                .replace(/^[:\-–—|]+\s*/, '')
                .replace(/\r\n|\r/g, '\n')
                .replace(/\\n/g, '\n')
                .replace(/[\t\u00A0\u2000-\u200A\u202F\u205F\u3000]/g, ' ')
                .replace(/[ \t]+$/gm, '')
                .replace(/[ \t]+/g, ' ')
                .replace(/\n{3,}/g, '\n\n')
                .trim()
                .toLowerCase();

            if (['-', 'n/a', 'na', 'nil', 'none'].includes(str)) {
                return '';
            }

            const cleanNum = str.replace(/(?<=\d),(?=\d)/g, '');
            if (/^-?\d+\.\d+$/.test(cleanNum)) {
                str = cleanNum.replace(/\.0+$/, '').replace(/(\.\d*?[1-9])0+$/, '$1');
            } else {
                str = cleanNum;
            }

            return str;
        }

        if (Array.isArray(data)) {
            return data
                .map(item => this.normalizeData(item))
                .sort((a, b) => {
                    const strA = typeof a === 'object' ? JSON.stringify(a) : String(a);
                    const strB = typeof b === 'object' ? JSON.stringify(b) : String(b);
                    return strA.localeCompare(strB);
                });
        }

        const normalized = {};
        const sortedKeys = Object.keys(data).sort();
        for (const key of sortedKeys) {
            normalized[key] = this.normalizeData(data[key]);
        }

        return normalized;
    }

    // Computes domain-separated HMAC-SHA256 keyed hash for a field value
    static keyedHashValue(value, bindingId, dataHash, fieldName) {
        const payload = JSON.stringify([
            String(bindingId || ''),
            String(dataHash || ''),
            String(fieldName || ''),
            String(value ?? '')
        ]);
        return crypto.createHmac('sha256', MASTER_SECRET).update(payload).digest('hex');
    }

    static hashesMatch(a, b) {
        if (typeof a !== 'string' || typeof b !== 'string') return false;
        const bufA = Buffer.from(a, 'utf8');
        const bufB = Buffer.from(b, 'utf8');
        return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
    }

    // Legacy normalization (case- and decimal-preserving) for pre-migration ipfsData.encrypted === true certs
    static normalizeLegacyData(data) {
        const walk = (v) => {
            if (v === null || v === undefined) return null;
            if (typeof v === 'string') {
                return v
                    .normalize('NFC')
                    .replace(/[\u200B-\u200D\uFEFF\u00AD]/g, '')
                    .replace(/\r\n?|[\u2028\u2029\u0085]/g, '\n')
                    .replace(/[\t\u00A0\u2000-\u200A\u202F\u205F\u3000]/g, ' ')
                    .replace(/^ *-{3,} *$/gm, '')
                    .replace(/ +$/gm, '')
                    .replace(/ {2,}/g, ' ')
                    .replace(/\n{3,}/g, '\n\n')
                    .trim();
            }
            if (typeof v === 'number' || typeof v === 'boolean') return v;
            if (typeof v === 'bigint') return v.toString();
            if (v instanceof Date) return v.toISOString();
            if (Buffer.isBuffer(v)) return v.toString('hex');
            if (Array.isArray(v)) return v.map(walk);
            if (typeof v === 'object') {
                return Object.fromEntries(
                    Object.keys(v).sort().filter(k => v[k] !== undefined).map(k => [k, walk(v[k])])
                );
            }
            return String(v);
        };
        return walk(data);
    }

    static normalizeLegacyToString(value) {
        const normalized = this.normalizeLegacyData(value);
        return (typeof normalized === 'object' && normalized !== null)
            ? JSON.stringify(normalized)
            : String(normalized ?? '');
    }

    static deriveLegacyKey(certificateId, dataHash) {
        return crypto.pbkdf2Sync(LEGACY_MASTER_SECRET, certificateId + dataHash, 100000, 32, 'sha256');
    }

    // Legacy deterministic AES-256-CBC field encryption for pre-migration verification
    static encryptValueDeterministic(value, certificateId, dataHash, fieldName, derivedKey = null) {
        const uniqueKey = derivedKey || this.deriveLegacyKey(certificateId, dataHash);
        const iv = crypto.createHash('sha256').update(fieldName).digest().slice(0, 16);
        const cipher = crypto.createCipheriv(LEGACY_ALGORITHM, uniqueKey, iv);
        return cipher.update(String(value ?? ''), 'utf8', 'hex') + cipher.final('hex');
    }

    // Signs SHA-256 hash with institution's Fabric wallet private key
    static async hyperledgerSigner(hash, institutionId, orgId) {
        const { wallet } = await IdentityService.getCAClientAndWallet(orgId);
        const walletId = `institution_${institutionId}`;
        const identity = await wallet.get(walletId);

        if (!identity) {
            throw new Error(`Institution identity not found in wallet: ${walletId}`);
        }

        const signature = crypto.sign(
            'sha256',
            Buffer.from(hash, 'hex'),
            identity.credentials.privateKey
        );

        return {
            signature: signature.toString('base64'),
            certificate: identity.credentials.certificate
        };
    }
}

module.exports = CryptoService;
