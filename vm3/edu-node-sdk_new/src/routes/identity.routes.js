const express = require('express');
const router = express.Router();
const IdentityController = require('../controllers/identity.controller');

// Route to onboard an institution (will auto-enroll admin if needed)
router.post('/register-institution', IdentityController.registerInstitution);

module.exports = router;
