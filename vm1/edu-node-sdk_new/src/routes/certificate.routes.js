const express = require('express');
const router = express.Router();
const CertificateController = require('../controllers/certificate.controller');

// Route to issue a new certificate or correct an existing one
router.post('/issue', CertificateController.issueCertificate);

// Route to revoke a certificate
router.post('/revoke', CertificateController.revokeCertificate);

// Route to verify an existing certificate (supports L1 and L2)
router.post('/verify', CertificateController.verifyCertificate);
router.get('/verify/:certificateId', CertificateController.verifyCertificate);
router.post('/verify/:certificateId', CertificateController.verifyCertificate);

// Route to read certificate by documentName and issuerId
router.get('/document/:issuerId/:documentName', CertificateController.getCertificateByDocumentName);

// Route to read certificate by certificateId
router.get('/:certificateId', CertificateController.getCertificate);

module.exports = router;
