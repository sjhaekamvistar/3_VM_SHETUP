const IdentityService = require('../services/identity.service');

class IdentityController {

    /**
     * Handles the onboarding of a new Institution.
     * Automatically enrolls the orgAdmin if they don't already exist in the wallet.
     */
    static async registerInstitution(req, res) {
        try {
            const { orgId, institutionId } = req.body;

            if (!orgId || !institutionId) {
                return res.status(400).json({ error: 'Missing mandatory fields: orgId and institutionId are required' });
            }

            // Register the institution. The service handles admin auto-enrollment if missing.
            const walletId = await IdentityService.registerInstitution(orgId, institutionId);

            return res.status(201).json({
                success: true,
                message: `Successfully onboarded institution ${institutionId} for ${orgId}`,
                walletId: walletId
            });

        } catch (error) {
            console.error(`Error registering institution ${req.body.institutionId}:`, error);
            return res.status(500).json({ error: error.message });
        }
    }
}

module.exports = IdentityController;
