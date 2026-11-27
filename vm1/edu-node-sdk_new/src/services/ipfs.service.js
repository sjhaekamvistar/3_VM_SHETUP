const axios = require('axios');
const FormData = require('form-data');

const IPFS_API_URL = (process.env.IPFS_API_URL || 'http://127.0.0.1:5001').replace(/\/+$/, '');

class IPFSService {

    /**
     * Uploads an encrypted string to local Kubo IPFS.
     * @param {string} encryptedDataStr - The AES-256 encrypted string.
     * @returns {string} The IPFS CID (Content Identifier)
     */
    static async uploadToIPFS(encryptedDataStr) {
        try {
            console.log("[IPFS Service] Uploading encrypted payload to local IPFS...");

            const form = new FormData();
            form.append('file', Buffer.from(JSON.stringify({ payload: encryptedDataStr })), {
                filename: `certgen-encrypted-${Date.now()}.json`,
                contentType: 'application/json',
            });

            const response = await axios.post(
                `${IPFS_API_URL}/api/v0/add?pin=true`,
                form,
                { headers: form.getHeaders() }
            );

            console.log(`[IPFS Service] Upload successful. CID: ${response.data.Hash}`);
            return response.data.Hash;
        } catch (error) {
            console.error("[IPFS Service] Upload Error:", error.response?.data || error.message);
            throw new Error(`IPFS Upload Failed: ${error.message}`);
        }
    }

    /**
     * Retrieves encrypted data from local Kubo IPFS.
     * @param {string} cid - The IPFS Content Identifier
     * @returns {string} The encrypted string
     */
    static async fetchFromIPFS(cid) {
        try {
            console.log(`[IPFS Service] Fetching CID ${cid} from local IPFS...`);

            const response = await axios.post(
                `${IPFS_API_URL}/api/v0/cat?arg=${encodeURIComponent(cid)}`
            );

            const body = typeof response.data === 'string'
                ? JSON.parse(response.data)
                : response.data;

            if (!body || !body.payload) {
                throw new Error("Invalid payload format received from IPFS");
            }

            return body.payload;
        } catch (error) {
            console.error(`[IPFS Service] Fetch Error for CID ${cid}:`, error.message);
            throw new Error(`IPFS Fetch Failed: ${error.message}`);
        }
    }

    /**
     * Unpins data from local Kubo IPFS.
     * @param {string} cid - The IPFS Content Identifier
     */
    static async deleteFromIPFS(cid) {
        try {
            console.log(`[IPFS Service] Unpinning CID ${cid} from local IPFS...`);
            await axios.post(
                `${IPFS_API_URL}/api/v0/pin/rm?arg=${encodeURIComponent(cid)}`
            );
            console.log(`[IPFS Service] Successfully unpinned CID ${cid}`);
        } catch (error) {
            console.error(`[IPFS Service] Delete Error for CID ${cid}:`, error.response?.data || error.message);
        }
    }
}

module.exports = IPFSService;