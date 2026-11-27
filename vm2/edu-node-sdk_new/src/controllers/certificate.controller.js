const CryptoService = require('../services/crypto.service');
const IPFSService = require('../services/ipfs.service');
const FabricService = require('../services/fabric.service');

const isObj = (v) => Boolean(v && typeof v === 'object' && !Array.isArray(v));

class CertificateController {

    // Issues new certificate or records a correction on Fabric and IPFS
    static async issueCertificate(req, res) {
        try {
            const {
                certificateId,
                documentName,
                issuer,
                recipient = '',
                certificateData,
                approvalData = {},
                institutionId,
                orgId = 'Org1',
                isCorrection,
                correctsCertificateId,
                previousCertificateId
            } = req.body;

            if (!issuer || !isObj(certificateData) || !institutionId) {
                return res.status(400).json({
                    error: 'Missing mandatory fields: issuer, certificateData, and institutionId are required.'
                });
            }

            const docName = documentName || certificateId;
            if (!docName) {
                return res.status(400).json({
                    error: 'Either documentName or certificateId must be provided.'
                });
            }

            const formData = isObj(certificateData.formData) ? certificateData.formData : certificateData;
            const ocrLayoutMetadata = isObj(certificateData.ocrLayoutMetadata) ? certificateData.ocrLayoutMetadata : {};

            const dataHash = CryptoService.hashData(formData);
            const hashedCertificateFields = {};
            const dataKeys = [];
            // Must match L2 verify salt; stored on ledger as metadata.saltId
            const saltId = certificateId || docName;

            for (const key of Object.keys(formData)) {
                const val = formData[key];

                if (Array.isArray(val)) {
                    val.forEach((cellValue, rowIndex) => {
                        const flatKey = `__table_${rowIndex}_${key}`;
                        const stringVal = CryptoService.normalizeToString(cellValue);

                        hashedCertificateFields[flatKey] = CryptoService.keyedHashValue(
                            stringVal,
                            saltId,
                            dataHash,
                            flatKey
                        );
                        dataKeys.push(flatKey);
                    });
                } else {
                    const stringVal = CryptoService.normalizeToString(val);

                    hashedCertificateFields[key] = CryptoService.keyedHashValue(
                        stringVal,
                        saltId,
                        dataHash,
                        key
                    );
                    dataKeys.push(key);
                }
            }

            const hashedApprovalFields = {};
            for (const key of Object.keys(approvalData)) {
                const stringVal = CryptoService.normalizeToString(approvalData[key]);
                hashedApprovalFields[key] = CryptoService.keyedHashValue(
                    stringVal,
                    saltId,
                    dataHash,
                    key
                );
            }

            const dataToStore = {
                certificateData: {
                    formData: hashedCertificateFields,
                    ocrLayoutMetadata
                },
                approvalData: hashedApprovalFields
            };
            const ipfsPayload = JSON.stringify(dataToStore);
            const cid = await IPFSService.uploadToIPFS(ipfsPayload);

            // issuer.issuerId must equal wallet institutionId (ecert attr) for chaincode auth
            const issuerName = typeof issuer === 'object'
                ? (issuer.name || issuer.issuerId || '')
                : String(issuer);
            const ledgerPayload = {
                documentName: docName,
                issuer: {
                    issuerId: institutionId,
                    name: issuerName
                },
                recipient,
                ipfsData: {
                    cid: cid,
                    encrypted: false
                },
                metadata: {
                    dataHash: dataHash,
                    dataKeys: dataKeys,
                    saltId: saltId,
                    issueTimestamp: new Date().toISOString()
                }
            };

            const isCorrectionReq = Boolean(isCorrection || correctsCertificateId || previousCertificateId);
            const certToCorrect = correctsCertificateId || previousCertificateId || (isCorrection ? certificateId : null);

            if (isCorrectionReq && certToCorrect) {
                ledgerPayload.certificateId = certToCorrect;
            }

            const fabricResponse = await FabricService.submitTransaction(
                orgId,
                'issueCertificate',
                institutionId,
                JSON.stringify(ledgerPayload)
            );

            if (fabricResponse.status !== 'SUCCESS') {
                await IPFSService.deleteFromIPFS(cid);
                return res.status(400).json({
                    success: false,
                    message: fabricResponse.result
                });
            }

            let chaincodeResult = {};
            try {
                chaincodeResult = JSON.parse(fabricResponse.result);
            } catch (e) {
                chaincodeResult = { certificateId: fabricResponse.txId };
            }

            return res.status(201).json({
                success: true,
                message: chaincodeResult.message || 'Certificate is successfully issued and stored on the blockchain.',
                certificateId: chaincodeResult.certificateId || fabricResponse.txId,
                documentName: chaincodeResult.documentName || docName,
                version: chaincodeResult.version || 1,
                status: chaincodeResult.status || 'ACTIVE',
                ipfsCid: cid,
                fabricTxId: fabricResponse.txId
            });

        } catch (error) {
            console.error('Error issuing certificate:', error);
            return res.status(500).json({ error: error.message });
        }
    }

    // Revokes a certificate on Fabric with a reason
    static async revokeCertificate(req, res) {
        try {
            const {
                certificateId,
                reason = '',
                institutionId,
                orgId = 'Org1'
            } = req.body;

            if (!certificateId || !institutionId) {
                return res.status(400).json({
                    error: 'certificateId and institutionId are required.'
                });
            }

            const fabricResponse = await FabricService.submitTransaction(
                orgId,
                'revokeCertificate',
                institutionId,
                certificateId,
                reason
            );

            if (fabricResponse.status !== 'SUCCESS') {
                return res.status(400).json({
                    success: false,
                    message: fabricResponse.result
                });
            }

            let resultData = {};
            try {
                resultData = JSON.parse(fabricResponse.result);
            } catch (e) {
                resultData = { certificateId, status: 'REVOKED' };
            }

            return res.status(200).json({
                success: true,
                message: resultData.message || 'Certificate revoked',
                certificateId,
                fabricTxId: fabricResponse.txId,
                data: resultData
            });
        } catch (error) {
            console.error('Error revoking certificate:', error);
            return res.status(500).json({ error: error.message });
        }
    }

    // Reads certificate by certificateId from Fabric
    static async getCertificate(req, res) {
        try {
            const certificateId = req.params.certificateId || req.query.certificateId;
            const orgId = req.query.orgId || 'Org1';

            if (!certificateId) {
                return res.status(400).json({ error: 'certificateId is required.' });
            }

            const ledgerResultStr = await FabricService.evaluateTransaction(orgId, 'readCertificate', certificateId);
            return res.status(200).json({
                success: true,
                certificate: JSON.parse(ledgerResultStr)
            });
        } catch (error) {
            const errorMsg = error.message || error.toString();
            if (errorMsg.includes('does not exist') || errorMsg.includes('not found')) {
                return res.status(404).json({
                    success: false,
                    message: `Certificate ${req.params.certificateId} does not exist on the blockchain.`
                });
            }
            return res.status(500).json({ error: error.message });
        }
    }

    // Reads latest certificate by issuerId and documentName from Fabric
    static async getCertificateByDocumentName(req, res) {
        try {
            const { issuerId, documentName } = req.params;
            const orgId = req.query.orgId || 'Org1';

            if (!issuerId || !documentName) {
                return res.status(400).json({ error: 'issuerId and documentName are required.' });
            }

            const ledgerResultStr = await FabricService.evaluateTransaction(
                orgId,
                'readCertificateByDocumentName',
                issuerId,
                documentName
            );

            return res.status(200).json({
                success: true,
                certificate: JSON.parse(ledgerResultStr)
            });
        } catch (error) {
            const errorMsg = error.message || error.toString();
            if (errorMsg.includes('No certificate is anchored') || errorMsg.includes('does not exist')) {
                return res.status(404).json({
                    success: false,
                    message: `No certificate found for document ${req.params.documentName}.`
                });
            }
            return res.status(500).json({ error: error.message });
        }
    }

    // L1 (ledger check) and L2 (zero-knowledge IPFS field match) verification
    static async verifyCertificate(req, res) {
        try {
            const certificateId = req.params.certificateId || (req.body && req.body.certificateId) || (req.query && req.query.certificateId);
            if (!certificateId) {
                return res.status(400).json({ error: 'certificateId is required.' });
            }

            const orgId = req.query.orgId || (req.body && req.body.orgId) || 'Org1';
            const level = String(req.query.level || (req.body && req.body.level) || '2').toLowerCase();

            let pdfData = (req.body && req.body.pdfData) || (req.query && req.query.pdfData);
            if (typeof pdfData === 'string') {
                try {
                    pdfData = JSON.parse(pdfData);
                } catch (e) {
                    console.error('Failed to parse pdfData:', e);
                }
            }

            let ledgerResultStr;
            try {
                ledgerResultStr = await FabricService.evaluateTransaction(orgId, 'readCertificate', certificateId);
            } catch (fabricError) {
                const errorMsg = fabricError.message || fabricError.toString();
                if (errorMsg.includes('does not exist') || errorMsg.includes('not found')) {
                    return res.status(404).json({
                        success: false,
                        exists: false,
                        message: `Certificate ${certificateId} does not exist on the blockchain.`
                    });
                }
                throw fabricError;
            }

            const ledgerData = JSON.parse(ledgerResultStr);
            const baseResponse = {
                success: true,
                exists: true,
                status: ledgerData.status || 'ACTIVE',
                certificateId: ledgerData.certificateId,
                documentName: ledgerData.documentName,
                version: ledgerData.version,
                reason: ledgerData.reason || '',
                replacedBy: ledgerData.replacedBy || '',
                ledgerMetadata: ledgerData
            };

            if (level === '1' || (level !== 'v2' && !pdfData)) {
                return res.status(200).json({
                    ...baseResponse,
                    verificationLevel: 1
                });
            }

            if (!ledgerData.ipfsData || !ledgerData.ipfsData.cid) {
                return res.status(400).json({
                    success: false,
                    exists: true,
                    message: 'Certificate has no IPFS data linked.'
                });
            }

            const ipfsStoredStr = await IPFSService.fetchFromIPFS(ledgerData.ipfsData.cid);
            const ipfsStoredData = JSON.parse(ipfsStoredStr);

            if (level === 'v2') {
                const ocrLayoutMetadata = ipfsStoredData.certificateData?.ocrLayoutMetadata || {};

                return res.status(200).json({
                    ...baseResponse,
                    verificationLevel: 'v2',
                    ocrLayoutMetadata
                });
            }

            const ipfsCertFields = ipfsStoredData.certificateData?.formData
                || ipfsStoredData.certificateData
                || {};
            const authenticHash = ledgerData.metadata?.dataHash;
            const dataKeys = ledgerData.metadata?.dataKeys || [];
            const isLegacyEncrypted = ledgerData.ipfsData?.encrypted === true;
            const legacyKey = isLegacyEncrypted
                ? CryptoService.deriveLegacyKey(certificateId, authenticHash)
                : null;
            const saltId = ledgerData.metadata?.saltId
                || ledgerData.documentName
                || certificateId;

            const comparisonReport = {};
            let isAllMatch = true;

            for (const key of dataKeys) {
                const pdfVal = pdfData[key];
                if (pdfVal === undefined) {
                    comparisonReport[key] = {
                        value: null,
                        match: false
                    };
                    isAllMatch = false;
                    continue;
                }

                const stringVal = isLegacyEncrypted
                    ? CryptoService.normalizeLegacyToString(pdfVal)
                    : CryptoService.normalizeToString(pdfVal);
                const computedDigest = isLegacyEncrypted
                    ? CryptoService.encryptValueDeterministic(stringVal, certificateId, authenticHash, key, legacyKey)
                    : CryptoService.keyedHashValue(stringVal, saltId, authenticHash, key);
                const storedDigest = ipfsCertFields[key] ?? null;

                const isMatch = CryptoService.hashesMatch(computedDigest, storedDigest);
                if (!isMatch) {
                    isAllMatch = false;
                }

                comparisonReport[key] = {
                    value: pdfVal,
                    match: isMatch
                };
            }

            return res.status(200).json({
                success: true,
                exists: true,
                verificationLevel: 2,
                isAllMatch: isAllMatch,
                status: ledgerData.status || 'ACTIVE',
                reason: ledgerData.reason || '',
                replacedBy: ledgerData.replacedBy || '',
                ledgerMetadata: ledgerData,
                comparisonReport: comparisonReport
            });

        } catch (error) {
            console.error('Error verifying certificate:', error);
            return res.status(500).json({ error: error.message });
        }
    }
}

module.exports = CertificateController;
