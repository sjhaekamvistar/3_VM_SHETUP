require('dotenv').config();
const express = require('express');
const cors = require('cors');
const certificateRoutes = require('./src/routes/certificate.routes');
const identityRoutes = require('./src/routes/identity.routes');
const signatureRoutes = require('./src/routes/signature.route');
const healthNet = require('node:net');

const app = express();
const PORT = process.env.PORT || 4000;

app.use(cors());
app.use(express.json());

// API Routes
app.use('/api/certificates', certificateRoutes);
app.use('/api/identities', identityRoutes);
app.use('/api/signatures', signatureRoutes);

app.get('/health', (req, res) => {
    res.json({ status: 'UP', service: 'Blockchain SDK' });
});

function checkPeerPort(host, port) {
    return new Promise((resolve) => {
        const socket = healthNet.createConnection({ host, port });
        let finished = false;

        function finish(healthy) {
            if (finished) return;
            finished = true;
            socket.destroy();
            resolve(healthy);
        }

        socket.setTimeout(1000);
        socket.once('connect', () => finish(true));
        socket.once('timeout', () => finish(false));
        socket.once('error', () => finish(false));
    });
}

app.get('/readyz', async (req, res) => {
    res.set('Cache-Control', 'no-store');

    const host = process.env.FABRIC_HEALTH_HOST;
    const port = Number(process.env.FABRIC_HEALTH_PORT);

    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
        return res.status(503).json({
            status: 'not_ready',
            vm: process.env.INSTANCE_NAME || 'unknown',
            reason: 'Peer health endpoint is not configured'
        });
    }

    const peerReachable = await checkPeerPort(host, port);

    return res.status(peerReachable ? 200 : 503).json({
        status: peerReachable ? 'ready' : 'not_ready',
        vm: process.env.INSTANCE_NAME || 'unknown',
        checks: {
            peerTcp: peerReachable ? 'reachable' : 'unreachable'
        }
    });
});

app.get('/healthz', (req, res) => {
    res.set('Cache-Control', 'no-store');

    res.status(200).json({
        status: 'ok',
        vm: process.env.INSTANCE_NAME || 'unknown'
    });
});

app.listen(PORT, () => {
    console.log(`Blockchain SDK is running on port ${PORT}`);
});