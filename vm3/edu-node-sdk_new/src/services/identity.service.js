const FabricCAServices = require('fabric-ca-client');
const { Wallets } = require('fabric-network');
const fs = require('fs');
const path = require('path');

class IdentityService {

    /**
     * Get the configured CA client and Wallet instance dynamically based on orgId
     */
    static async getCAClientAndWallet(orgId) {
        // Fallback to local connection profile if FABRIC_NETWORK_PATH is not set
        const ccpPath = process.env.FABRIC_NETWORK_PATH 
            ? path.join(process.env.FABRIC_NETWORK_PATH, 'organizations', 'peerOrganizations', `${orgId.toLowerCase()}.example.com`, `connection-${orgId.toLowerCase()}.json`)
            : path.join(__dirname, '..', 'config', 'connection.json');

        if (!fs.existsSync(ccpPath)) {
            throw new Error(`Connection profile not found at ${ccpPath}`);
        }

        const ccpJSON = fs.readFileSync(ccpPath, 'utf8');
        const ccp = JSON.parse(ccpJSON);

        // Get CA info dynamically (assumes CA name matches ca.orgId.example.com)
        const caDomain = `ca.${orgId.toLowerCase()}.example.com`;
        const caInfo = ccp.certificateAuthorities[caDomain];
        
        if (!caInfo) {
            throw new Error(`CA info not found for ${caDomain} in connection profile`);
        }

        const caTLSCACerts = caInfo.tlsCACerts.pem;
        const ca = new FabricCAServices(caInfo.url, { trustedRoots: caTLSCACerts, verify: false }, caInfo.caName);

        // Create a new file system based wallet for managing identities specific to this org
        const walletPath = path.join(__dirname, '..', '..', 'wallet', orgId);
        const wallet = await Wallets.newFileSystemWallet(walletPath);
        
        return { ca, wallet, ccp };
    }

    /**
     * Enrolls the Organization's root Admin. 
     * This identity is used ONLY to register intermediate institutions.
     */
    static async enrollOrgAdmin(orgId, adminId = 'admin', adminSecret = 'adminpw') {
        try {
            const { ca, wallet, ccp } = await this.getCAClientAndWallet(orgId);

            // Check to see if we've already enrolled the admin user.
            const identity = await wallet.get(adminId);
            if (identity) {
                console.log(`An identity for the admin user "${adminId}" already exists in the wallet for ${orgId}`);
                return;
            }

            // Enroll the admin user, and import the new identity into the wallet.
            const enrollment = await ca.enroll({ enrollmentID: adminId, enrollmentSecret: adminSecret });
            
            // Get the proper MSP ID from the connection profile based on orgId
            // If the key is 'Org1', we use it, otherwise we try to match it dynamically
            const orgKey = Object.keys(ccp.organizations).find(key => key.toLowerCase() === orgId.toLowerCase()) || orgId;
            const mspId = ccp.organizations[orgKey].mspid;
            
            const x509Identity = {
                credentials: {
                    certificate: enrollment.certificate,
                    privateKey: enrollment.key.toBytes(),
                },
                mspId: mspId,
                type: 'X.509',
            };
            
            await wallet.put(adminId, x509Identity);
            console.log(`Successfully enrolled org admin user "${adminId}" and imported it into the wallet for ${orgId}`);
        } catch (error) {
            console.error(`Failed to enroll admin user "${adminId}" for ${orgId}: ${error}`);
            throw error;
        }
    }

    /**
     * Registers and enrolls an intermediate identity for a specific Institution under the Org.
     * Uses the orgAdmin to perform the registration.
     */
    static async registerInstitution(orgId, institutionId, orgAdminId = 'admin') {
        try {
            const { ca, wallet, ccp } = await this.getCAClientAndWallet(orgId);

            // Identity naming convention for the wallet
            const walletId = `institution_${institutionId}`;

            // Check to see if we've already enrolled this institution.
            const identity = await wallet.get(walletId);
            if (identity) {
                console.log(`An identity for the institution "${walletId}" already exists in the wallet for ${orgId}`);
                return walletId;
            }

            // Must use an admin to register a new user
            let adminIdentity = await wallet.get(orgAdminId);
            if (!adminIdentity) {
                console.log(`An identity for the admin user "${orgAdminId}" does not exist in the wallet for ${orgId}. Enrolling admin first...`);
                // Assume default admin credentials 'admin' and 'adminpw' if not provided (as per standard Fabric test setups)
                // In production, these should be passed via environment variables
                await this.enrollOrgAdmin(orgId, orgAdminId, process.env.ORG_ADMIN_SECRET || 'adminpw');
                adminIdentity = await wallet.get(orgAdminId);
                
                if (!adminIdentity) {
                    throw new Error(`Failed to auto-enroll admin user "${orgAdminId}"`);
                }
            }

            // Build a user object for authenticating with the CA
            const provider = wallet.getProviderRegistry().getProvider(adminIdentity.type);
            const adminUser = await provider.getUserContext(adminIdentity, orgAdminId);

            // Register the user, enroll the user, and import the new identity into the wallet.
            const secret = await ca.register({
                affiliation: `${orgId.toLowerCase()}.users`,
                enrollmentID: walletId,
                role: 'client',
                attrs: [{ name: 'institutionId', value: institutionId, ecert: true }]
            }, adminUser);

            const enrollment = await ca.enroll({
                enrollmentID: walletId,
                enrollmentSecret: secret
            });

            const orgKey = Object.keys(ccp.organizations).find(key => key.toLowerCase() === orgId.toLowerCase()) || orgId;
            const mspId = ccp.organizations[orgKey].mspid;

            const x509Identity = {
                credentials: {
                    certificate: enrollment.certificate,
                    privateKey: enrollment.key.toBytes(),
                },
                mspId: mspId,
                type: 'X.509',
            };

            await wallet.put(walletId, x509Identity);
            console.log(`Successfully registered and enrolled institution "${walletId}" and imported it into the wallet for ${orgId}`);
            
            return walletId;

        } catch (error) {
            console.error(`Failed to register institution "${institutionId}" for ${orgId}: ${error}`);
            throw error;
        }
    }
}

module.exports = IdentityService;
