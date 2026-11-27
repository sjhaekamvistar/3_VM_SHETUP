const express = require('express');
const router = express.Router();
const SignatureController = require('../controllers/signature.controller');

// Route for remote PDF cryptographic sealing
// This expects a POST request with { orgId, institutionId, dataHex }
router.post('/sign-data', SignatureController.signPdfData);

module.exports = router;