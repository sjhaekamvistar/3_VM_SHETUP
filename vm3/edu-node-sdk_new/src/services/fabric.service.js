const crypto = require('crypto');
const fs = require('fs');
const { Gateway } = require('fabric-network');
const IdentityService = require('./identity.service');

let _grpc = null;
let _fabricGateway = null;
function loadGatewaySdk() {
    if (!_grpc) _grpc = require('@grpc/grpc-js');
    if (!_fabricGateway) _fabricGateway = require('@hyperledger/fabric-gateway');
    return { grpc: _grpc, ..._fabricGateway };
}

const CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_CACHED_GATEWAYS = 50;
const RETRY_DELAYS_MS = [500, 1500, 3000];

const grpcClients = new Map();
const gatewayCache = new Map();
const pendingConnects = new Map();

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function isTransientGrpcError(error) {
    const msg = (error?.message || String(error || '')).toLowerCase();
    return (
        error?.code === 14 ||
        msg.includes('unavailable') ||
        msg.includes('connection dropped') ||
        msg.includes('stream removed') ||
        msg.includes('econnreset') ||
        msg.includes('connect econnrefused') ||
        msg.includes('deadline_exceeded')
    );
}

function useFabricGateway() {
    return Boolean(process.env.FABRIC_GATEWAY_ENDPOINT);
}

function getOrCreateGrpcClient(orgId, ccp) {
    if (grpcClients.has(orgId)) {
        return grpcClients.get(orgId);
    }

    const endpoint = process.env.FABRIC_GATEWAY_ENDPOINT;
    const sslTargetOverride = process.env.FABRIC_SSL_TARGET_OVERRIDE || 'localhost';

    let tlsCaPem;
    if (process.env.FABRIC_TLS_CA_PATH && fs.existsSync(process.env.FABRIC_TLS_CA_PATH)) {
        tlsCaPem = fs.readFileSync(process.env.FABRIC_TLS_CA_PATH);
    } else if (ccp?.peers) {
        const firstPeer = Object.values(ccp.peers)[0];
        if (firstPeer?.tlsCACerts?.pem) {
            tlsCaPem = Buffer.from(firstPeer.tlsCACerts.pem);
        }
    }

    if (!tlsCaPem) {
        throw new Error('TLS CA certificate not found. Set FABRIC_TLS_CA_PATH or provide tlsCACerts in connection profile.');
    }

    const { grpc } = loadGatewaySdk();
    const client = new grpc.Client(
        endpoint,
        grpc.credentials.createSsl(tlsCaPem),
        {
            'grpc.ssl_target_name_override': sslTargetOverride,
            'grpc.keepalive_time_ms': 120_000,
            'grpc.keepalive_timeout_ms': 20_000,
            'grpc.keepalive_permit_without_calls': 0,
        }
    );

    grpcClients.set(orgId, client);
    return client;
}

function resetGrpcClient(orgId) {
    const client = grpcClients.get(orgId);
    if (client) {
        try { client.close(); } catch (_) {}
        grpcClients.delete(orgId);
    }
    for (const [key, entry] of gatewayCache.entries()) {
        if (key.startsWith(`${orgId}:`) && entry.mode === 'gateway') {
            try { entry.gateway.close(); } catch (_) {}
            gatewayCache.delete(key);
        }
    }
}

async function getContractEntry(orgId, walletId) {
    const key = `${orgId}:${walletId}`;
    const existing = gatewayCache.get(key);
    if (existing) {
        existing.lastUsed = Date.now();
        return existing;
    }

    if (pendingConnects.has(key)) {
        return pendingConnects.get(key);
    }

    const connectPromise = (async () => {
        const { wallet, ccp } = await IdentityService.getCAClientAndWallet(orgId);
        const identity = await wallet.get(walletId);
        if (!identity) {
            return null;
        }

        const channelName = process.env.CHANNEL_NAME || 'mychannel';
        const chaincodeName = process.env.CHAINCODE_NAME || 'certificate-chaincode';

        let entry;
        if (useFabricGateway()) {
            const { connect, hash, signers } = loadGatewaySdk();
            const client = getOrCreateGrpcClient(orgId, ccp);
            const privateKey = crypto.createPrivateKey(identity.credentials.privateKey);
            const gateway = connect({
                client,
                identity: {
                    mspId: identity.mspId,
                    credentials: Buffer.from(identity.credentials.certificate),
                },
                signer: signers.newPrivateKeySigner(privateKey),
                hash: hash.sha256,
                evaluateOptions: () => ({ deadline: Date.now() + 10_000 }),
                endorseOptions: () => ({ deadline: Date.now() + 20_000 }),
                submitOptions: () => ({ deadline: Date.now() + 10_000 }),
                commitStatusOptions: () => ({ deadline: Date.now() + 60_000 }),
            });
            const contract = gateway.getNetwork(channelName).getContract(chaincodeName);
            entry = { mode: 'gateway', gateway, contract, lastUsed: Date.now() };
        } else {
            const gateway = new Gateway();
            await gateway.connect(ccp, {
                wallet,
                identity: walletId,
                discovery: {
                    enabled: true,
                    asLocalhost: process.env.FABRIC_AS_LOCALHOST === 'true',
                },
            });
            const contract = (await gateway.getNetwork(channelName)).getContract(chaincodeName);
            entry = { mode: 'legacy', gateway, contract, lastUsed: Date.now() };
        }

        if (gatewayCache.size >= MAX_CACHED_GATEWAYS) {
            let oldestKey = null;
            let oldestTs = Infinity;
            for (const [k, v] of gatewayCache.entries()) {
                if (v.lastUsed < oldestTs) {
                    oldestTs = v.lastUsed;
                    oldestKey = k;
                }
            }
            if (oldestKey) {
                evictByKey(oldestKey);
            }
        }

        gatewayCache.set(key, entry);
        return entry;
    })();

    pendingConnects.set(key, connectPromise);
    try {
        return await connectPromise;
    } finally {
        pendingConnects.delete(key);
    }
}

function evictByKey(key) {
    const entry = gatewayCache.get(key);
    if (!entry) return;
    try {
        if (entry.mode === 'gateway') entry.gateway.close();
        else entry.gateway.disconnect();
    } catch (_) {}
    gatewayCache.delete(key);
}

function evictGateway(orgId, walletId) {
    evictByKey(`${orgId}:${walletId}`);
}

setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of gatewayCache.entries()) {
        if (now - entry.lastUsed > CACHE_TTL_MS) {
            evictByKey(key);
        }
    }
}, 60 * 1000).unref();

class FabricService {
    static async submitTransaction(orgId, functionName, institutionId, ...args) {
        const walletId = `institution_${institutionId}`;
        const stringArgs = args.map((a) => String(a));
        let lastError;

        for (let attempt = 0; attempt <= RETRY_DELAYS_MS.length; attempt++) {
            let txId = null;
            try {
                const entry = await getContractEntry(orgId, walletId);
                if (!entry) {
                    return {
                        status: 'FAILED',
                        result: 'Institution is not registered for Blockchain Services.',
                    };
                }

                if (entry.mode === 'gateway') {
                    const proposal = entry.contract.newProposal(functionName, { arguments: stringArgs });
                    txId = proposal.getTransactionId();
                    const endorsed = await proposal.endorse();
                    const submitted = await endorsed.submit();
                    const status = await submitted.getStatus();
                    if (!status.successful) {
                        throw new Error(`Transaction ${txId} failed to commit with status code ${status.code}`);
                    }
                    const resultBytes = endorsed.getResult();
                    return {
                        status: 'SUCCESS',
                        txId,
                        result: resultBytes ? Buffer.from(resultBytes).toString('utf8') : '',
                    };
                }

                const transaction = entry.contract.createTransaction(functionName);
                txId = transaction.getTransactionId();
                const result = await transaction.submit(...stringArgs);
                return {
                    status: 'SUCCESS',
                    txId,
                    result: result ? result.toString() : '',
                };
            } catch (error) {
                lastError = error;
                console.error(`[Fabric Service] Attempt ${attempt + 1} failed (${functionName}):`, error.message);

                if (isTransientGrpcError(error)) {
                    if (useFabricGateway()) resetGrpcClient(orgId);
                    else evictGateway(orgId, walletId);
                } else {
                    throw error;
                }

                if (attempt === RETRY_DELAYS_MS.length) {
                    throw error;
                }

                await sleep(RETRY_DELAYS_MS[attempt]);

                if (functionName === 'issueCertificate' && txId) {
                    try {
                        const committed = await this.evaluateTransaction(orgId, 'readCertificate', txId);
                        if (committed) {
                            return { status: 'SUCCESS', txId, result: committed };
                        }
                    } catch (_) {
                        // Not on ledger yet; proceed with retry
                    }
                }
            }
        }

        throw lastError;
    }

    static async evaluateTransaction(orgId, functionName, ...args) {
        const stringArgs = args.map((a) => String(a));
        for (let attempt = 0; attempt <= RETRY_DELAYS_MS.length; attempt++) {
            try {
                const entry = await getContractEntry(orgId, 'admin');
                if (!entry) {
                    throw new Error(`Admin identity not found in wallet for ${orgId}`);
                }
                const result = await entry.contract.evaluateTransaction(functionName, ...stringArgs);
                return result ? Buffer.from(result).toString('utf8') : '';
            } catch (error) {
                console.error(`[Fabric Service] Evaluate attempt ${attempt + 1} failed (${functionName}):`, error.message);
                if (isTransientGrpcError(error)) {
                    if (useFabricGateway()) resetGrpcClient(orgId);
                    else evictGateway(orgId, 'admin');
                } else {
                    throw error;
                }

                if (attempt === RETRY_DELAYS_MS.length) {
                    throw error;
                }
                await sleep(RETRY_DELAYS_MS[attempt]);
            }
        }
    }
}

module.exports = FabricService;
