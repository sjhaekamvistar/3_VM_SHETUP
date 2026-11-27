const CryptoService = require('../services/crypto.service');

class SignatureController {
    
    /**
     * Endpoint to remotely sign PDF CMS SignedAttributes from Django
     * POST /api/signatures/sign-data
     * Body: { orgId, institutionId, dataHex }
     */
    static async signPdfData(req, res) {
        try {
            const { orgId, institutionId, dataHex } = req.body;

            if (!orgId || !institutionId || !dataHex) {
                return res.status(400).json({ error: 'orgId, institutionId, and dataHex are required.' });
            }

            // The hyperledgerSigner method does the heavy lifting: 
            // fetching the wallet, signing the data, and returning the base64 signature and cert.
            const result = await CryptoService.hyperledgerSigner(dataHex, institutionId, orgId);

            return res.status(200).json(result);

        } catch (error) {
            console.error(`[SignatureController] Error signing data: ${error.message}`);
            return res.status(500).json({ error: 'Failed to sign data remotely.' });
        }
    }
}

module.exports = SignatureController;

