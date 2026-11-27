#!/usr/bin/env bash
set -euo pipefail

# Automatically generates/updates edu-node-sdk_new/src/config/connection.json
# from the Fabric network's crypto materials, configtx.yaml, and VM IPs.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEFAULT_NETWORK_ROOT="$(cd "${SDK_DIR}/.." && pwd)"

NETWORK_ROOT="${NETWORK_ROOT:-$DEFAULT_NETWORK_ROOT}"
OUTPUT_PATH="${OUTPUT_PATH:-${SDK_DIR}/src/config/connection.json}"
ORG_NAME="${ORG_NAME:-Org1}"
MSP_ID="${MSP_ID:-Org1MSP}"
ORG_DOMAIN="${ORG_DOMAIN:-org1.example.com}"
ORDERER_DOMAIN="${ORDERER_DOMAIN:-example.com}"
CA_NAME="${CA_NAME:-ca-org1}"
CA_URL="${CA_URL:-https://localhost:7054}"
LOCAL_PEER="${LOCAL_PEER:-peer0.org1.example.com}"
USE_LOCALHOST_FOR_LOCAL_PEER="${USE_LOCALHOST_FOR_LOCAL_PEER:-true}"
PEER_SPECS="${PEER_SPECS:-}"
ORDERER_SPECS="${ORDERER_SPECS:-}"
DRY_RUN="false"
BACKUP="true"

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Updates connection.json with current TLS/CA PEM certificates and VM IPs
discovered from the Fabric network directory.

Options:
  --network-root PATH   Fabric network root (default: ${DEFAULT_NETWORK_ROOT})
  --output PATH         Output connection.json path (default: ${SDK_DIR}/src/config/connection.json)
  --org NAME            Organization name in profile (default: ${ORG_NAME})
  --msp-id ID           Organization MSP ID (default: ${MSP_ID})
  --domain DOMAIN       Peer organization domain (default: ${ORG_DOMAIN})
  --orderer-domain DOM  Orderer organization domain (default: ${ORDERER_DOMAIN})
  --ca-name NAME        Fabric CA name (default: ${CA_NAME})
  --ca-url URL          Fabric CA URL (default: ${CA_URL})
  --local-peer FQDN     Local peer to connect via localhost unless --no-localhost (default: ${LOCAL_PEER})
  --no-localhost        Use the local peer's VM IP instead of localhost in URL
  --peers LIST          Comma-separated peer overrides:
                        fqdn=ip:port[,fqdn=ip:port...]
                        (e.g. peer0.org1.example.com=10.0.0.1:7051,peer1.org1.example.com=10.0.0.2:8051)
  --orderers LIST       Comma-separated orderer overrides:
                        tls_fqdn=ip:port[,tls_fqdn=ip:port...]
                        (e.g. orderer.example.com=10.0.0.1:7050,orderer2.example.com=10.0.0.2:8050)
  --dry-run             Print generated JSON to stdout without modifying files
  --no-backup           Skip creating <output>.bak before overwriting
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --network-root) NETWORK_ROOT="$2"; shift 2 ;;
        --output) OUTPUT_PATH="$2"; shift 2 ;;
        --org) ORG_NAME="$2"; shift 2 ;;
        --msp-id) MSP_ID="$2"; shift 2 ;;
        --domain) ORG_DOMAIN="$2"; shift 2 ;;
        --orderer-domain) ORDERER_DOMAIN="$2"; shift 2 ;;
        --ca-name) CA_NAME="$2"; shift 2 ;;
        --ca-url) CA_URL="$2"; shift 2 ;;
        --local-peer) LOCAL_PEER="$2"; shift 2 ;;
        --no-localhost) USE_LOCALHOST_FOR_LOCAL_PEER="false"; shift ;;
        --peers) PEER_SPECS="$2"; shift 2 ;;
        --orderers) ORDERER_SPECS="$2"; shift 2 ;;
        --dry-run) DRY_RUN="true"; shift ;;
        --no-backup) BACKUP="false"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

command -v node >/dev/null 2>&1 || { echo "Error: node is required." >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "Error: openssl is required." >&2; exit 1; }

PEER_ORG_DIR="${NETWORK_ROOT}/organizations/peerOrganizations/${ORG_DOMAIN}"
ORDERER_ORG_DIR="${NETWORK_ROOT}/organizations/ordererOrganizations/${ORDERER_DOMAIN}"
CONFIGTX_PATH="${NETWORK_ROOT}/config/configtx.yaml"
COMPOSE_VM1_PATH="${NETWORK_ROOT}/compose/compose-vm1.yaml"

[[ -d "${PEER_ORG_DIR}" ]] || { echo "Error: Peer org directory not found: ${PEER_ORG_DIR}" >&2; exit 1; }

export NETWORK_ROOT OUTPUT_PATH ORG_NAME MSP_ID ORG_DOMAIN ORDERER_DOMAIN \
       CA_NAME CA_URL LOCAL_PEER USE_LOCALHOST_FOR_LOCAL_PEER \
       PEER_SPECS ORDERER_SPECS PEER_ORG_DIR ORDERER_ORG_DIR \
       CONFIGTX_PATH COMPOSE_VM1_PATH DRY_RUN BACKUP

node <<'NODE_SCRIPT'
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const env = process.env;

function readPem(filePath, label) {
    if (!fs.existsSync(filePath)) {
        throw new Error(`Missing ${label} PEM file: ${filePath}`);
    }
    const pem = fs.readFileSync(filePath, 'utf8').trim();
    // Validate X.509 certificate structure before embedding
    new crypto.X509Certificate(pem);
    return pem;
}

function getCertSans(certPath) {
    if (!fs.existsSync(certPath)) return { dns: [], ips: [] };
    try {
        const out = execFileSync('openssl', ['x509', '-in', certPath, '-noout', '-ext', 'subjectAltName'], {
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore']
        });
        const dns = [];
        const ips = [];
        for (const match of out.matchAll(/DNS:([^,\s]+)/g)) dns.push(match[1]);
        for (const match of out.matchAll(/IP Address:([^,\s]+)/g)) ips.push(match[1]);
        return { dns, ips };
    } catch (_) {
        return { dns: [], ips: [] };
    }
}

function parseHostsMap() {
    const map = new Map();
    const sources = [];
    if (fs.existsSync('/etc/hosts')) {
        sources.push(fs.readFileSync('/etc/hosts', 'utf8'));
    }
    if (fs.existsSync(env.COMPOSE_VM1_PATH)) {
        sources.push(fs.readFileSync(env.COMPOSE_VM1_PATH, 'utf8'));
    }
    for (const content of sources) {
        for (const line of content.split(/\r?\n/)) {
            // Match compose extra_hosts: - "host:ip"
            const composeMatch = line.match(/^\s*-\s*["']?([a-zA-Z0-9.-]+):(\d+\.\d+\.\d+\.\d+)["']?\s*$/);
            if (composeMatch) {
                map.set(composeMatch[1], composeMatch[2]);
                continue;
            }
            // Match /etc/hosts: ip host1 host2
            const clean = line.replace(/#.*$/, '').trim();
            if (!clean) continue;
            const parts = clean.split(/\s+/);
            if (parts.length >= 2 && /^\d+\.\d+\.\d+\.\d+$/.test(parts[0])) {
                for (let i = 1; i < parts.length; i++) {
                    map.set(parts[i], parts[0]);
                }
            }
        }
    }
    return map;
}

function parseOverrideSpecs(specStr) {
    const list = [];
    if (!specStr || !specStr.trim()) return list;
    for (const raw of specStr.split(',')) {
        const item = raw.trim();
        if (!item) continue;
        const eqIdx = item.indexOf('=');
        if (eqIdx === -1) {
            throw new Error(`Invalid override entry "${item}". Expected format: fqdn=ip:port`);
        }
        const fqdn = item.slice(0, eqIdx).trim();
        const hostPort = item.slice(eqIdx + 1).trim();
        const colonIdx = hostPort.lastIndexOf(':');
        if (colonIdx === -1) {
            throw new Error(`Invalid host:port in "${item}". Expected format: fqdn=ip:port`);
        }
        const ip = hostPort.slice(0, colonIdx).trim();
        const port = hostPort.slice(colonIdx + 1).trim();
        list.push({ fqdn, ip, port });
    }
    return list;
}

function defaultPeerPort(fqdn) {
    const m = fqdn.match(/^peer(\d+)\./i);
    if (m) return String(7051 + Number(m[1]) * 1000);
    return '7051';
}

function parseConfigtxConsenters(configtxPath) {
    const consenters = [];
    if (!fs.existsSync(configtxPath)) return consenters;
    const text = fs.readFileSync(configtxPath, 'utf8');
    const lines = text.split(/\r?\n/);
    let inConsenters = false;
    let current = null;

    for (const line of lines) {
        if (/^\s*Consenters:\s*$/.test(line)) {
            inConsenters = true;
            continue;
        }
        if (inConsenters) {
            if (/^\s{0,2}[A-Za-z]/.test(line) || /^\s{0,2}\w+:/.test(line) && !/^\s+-/.test(line) && !/^\s+(Host|Port|ClientTLSCert|ServerTLSCert):/.test(line)) {
                if (current) consenters.push(current);
                current = null;
                inConsenters = false;
                continue;
            }
            const hostMatch = line.match(/^\s*-\s*Host:\s*(.+?)\s*$/);
            if (hostMatch) {
                if (current) consenters.push(current);
                current = { host: hostMatch[1].replace(/^["']|["']$/g, '') };
                continue;
            }
            if (!current) continue;
            const portMatch = line.match(/^\s*Port:\s*(\d+)\s*$/);
            if (portMatch) current.port = portMatch[1];
            const certMatch = line.match(/^\s*(?:ClientTLSCert|ServerTLSCert):\s*(.+?)\s*$/);
            if (certMatch && !current.certPath) {
                current.certPath = certMatch[1].replace(/^["']|["']$/g, '');
            }
        }
    }
    if (current) consenters.push(current);
    return consenters;
}

const hostsMap = parseHostsMap();

// 1. CA certificate
const orgCaCandidates = [
    path.join(env.PEER_ORG_DIR, 'ca', `ca.${env.ORG_DOMAIN}-cert.pem`),
    path.join(env.PEER_ORG_DIR, 'tlsca', `tlsca.${env.ORG_DOMAIN}-cert.pem`),
    path.join(env.NETWORK_ROOT, 'organizations', 'fabric-ca', env.ORG_NAME.toLowerCase(), 'ca-cert.pem'),
];
const caCertPath = orgCaCandidates.find((p) => fs.existsSync(p));
if (!caCertPath) {
    throw new Error(`Could not find Org CA certificate in: ${orgCaCandidates.join(', ')}`);
}
const caPem = readPem(caCertPath, 'Org CA');

const orgTlsFallbackPath = path.join(env.PEER_ORG_DIR, 'tlsca', `tlsca.${env.ORG_DOMAIN}-cert.pem`);
const orgTlsFallbackPem = fs.existsSync(orgTlsFallbackPath) ? readPem(orgTlsFallbackPath, 'Org TLS CA') : caPem;

// 2. Peers (explicit --peers override or auto-discovered from organizations/peerOrganizations/<domain>/peers/*)
const peerOverrides = parseOverrideSpecs(env.PEER_SPECS);
const peersObj = {};
const peerNames = [];

if (peerOverrides.length > 0) {
    for (const p of peerOverrides) {
        const peerTlsCa = path.join(env.PEER_ORG_DIR, 'peers', p.fqdn, 'tls', 'ca.crt');
        const pem = fs.existsSync(peerTlsCa) ? readPem(peerTlsCa, `${p.fqdn} TLS CA`) : orgTlsFallbackPem;
        const connectHost = (p.fqdn === env.LOCAL_PEER && env.USE_LOCALHOST_FOR_LOCAL_PEER === 'true')
            ? 'localhost'
            : p.ip;
        peerNames.push(p.fqdn);
        peersObj[p.fqdn] = {
            url: `grpcs://${connectHost}:${p.port}`,
            tlsCACerts: { pem },
            grpcOptions: {
                'ssl-target-name-override': p.fqdn,
                hostnameOverride: p.fqdn
            }
        };
    }
} else {
    const peersDir = path.join(env.PEER_ORG_DIR, 'peers');
    const discoveredPeers = fs.existsSync(peersDir)
        ? fs.readdirSync(peersDir).filter((d) => fs.statSync(path.join(peersDir, d)).isDirectory()).sort()
        : [];

    if (discoveredPeers.length === 0) {
        throw new Error(`No peer directories found under ${peersDir}`);
    }

    for (const fqdn of discoveredPeers) {
        const peerTlsDir = path.join(peersDir, fqdn, 'tls');
        const peerTlsCa = path.join(peerTlsDir, 'ca.crt');
        const peerServerCert = path.join(peerTlsDir, 'server.crt');
        const pem = fs.existsSync(peerTlsCa) ? readPem(peerTlsCa, `${fqdn} TLS CA`) : orgTlsFallbackPem;
        const sans = getCertSans(peerServerCert);
        const ip = hostsMap.get(fqdn) || sans.ips[0] || fqdn;
        const port = defaultPeerPort(fqdn);
        const connectHost = (fqdn === env.LOCAL_PEER && env.USE_LOCALHOST_FOR_LOCAL_PEER === 'true')
            ? 'localhost'
            : ip;

        peerNames.push(fqdn);
        peersObj[fqdn] = {
            url: `grpcs://${connectHost}:${port}`,
            tlsCACerts: { pem },
            grpcOptions: {
                'ssl-target-name-override': fqdn,
                hostnameOverride: fqdn
            }
        };
    }
}

// 3. Orderers (explicit --orderers override or auto-discovered from configtx.yaml + ordererOrganizations)
const ordererTlsCandidates = [
    path.join(env.ORDERER_ORG_DIR, 'tlsca', `tlsca.${env.ORDERER_DOMAIN}-cert.pem`),
    path.join(env.ORDERER_ORG_DIR, 'msp', 'tlscacerts', `tlsca.${env.ORDERER_DOMAIN}-cert.pem`),
    path.join(env.NETWORK_ROOT, 'organizations', 'fabric-ca', 'ordererOrg', 'ca-cert.pem'),
];
const ordererTlsPath = ordererTlsCandidates.find((p) => fs.existsSync(p));
const ordererOverrides = parseOverrideSpecs(env.ORDERER_SPECS);
const orderersObj = {};

if (ordererOverrides.length > 0 && ordererTlsPath) {
    const ordererPem = readPem(ordererTlsPath, 'Orderer TLS CA');
    for (const o of ordererOverrides) {
        const key = `${o.ip}:${o.port}`;
        orderersObj[key] = {
            url: `grpcs://${o.ip}:${o.port}`,
            tlsCACerts: { pem: ordererPem },
            grpcOptions: {
                'ssl-target-name-override': o.fqdn,
                hostnameOverride: o.fqdn
            }
        };
    }
} else if (ordererTlsPath) {
    const ordererPem = readPem(ordererTlsPath, 'Orderer TLS CA');
    const consenters = parseConfigtxConsenters(env.CONFIGTX_PATH);

    for (const c of consenters) {
        let certAbs = null;
        if (c.certPath) {
            certAbs = path.isAbsolute(c.certPath)
                ? c.certPath
                : path.resolve(path.dirname(env.CONFIGTX_PATH), c.certPath);
        }
        const sans = certAbs ? getCertSans(certAbs) : { dns: [], ips: [] };
        const tlsOverride = sans.dns.find((d) => d.includes('.')) || sans.dns[0] || c.host;
        const port = c.port || '7050';
        const key = `${c.host}:${port}`;
        orderersObj[key] = {
            url: `grpcs://${c.host}:${port}`,
            tlsCACerts: { pem: ordererPem },
            grpcOptions: {
                'ssl-target-name-override': tlsOverride,
                hostnameOverride: tlsOverride
            }
        };
    }
}

// 4. Assemble final connection profile (preserving existing client timeout settings if present)
let existingClient = {
    organization: env.ORG_NAME,
    connection: {
        timeout: {
            peer: {
                endorser: '300'
            }
        }
    }
};
let profileName = 'certgen-network';
let profileVersion = '1.0.0';

if (fs.existsSync(env.OUTPUT_PATH)) {
    try {
        const prev = JSON.parse(fs.readFileSync(env.OUTPUT_PATH, 'utf8'));
        if (prev.name) profileName = prev.name;
        if (prev.version) profileVersion = prev.version;
        if (prev.client) existingClient = prev.client;
    } catch (_) {}
}

const caKey = `ca.${env.ORG_DOMAIN}`;
const profile = {
    name: profileName,
    version: profileVersion,
    client: existingClient,
    organizations: {
        [env.ORG_NAME]: {
            mspid: env.MSP_ID,
            peers: peerNames,
            certificateAuthorities: [caKey]
        }
    },
    peers: peersObj,
    certificateAuthorities: {
        [caKey]: {
            url: env.CA_URL,
            caName: env.CA_NAME,
            tlsCACerts: {
                pem: [caPem]
            },
            httpOptions: {
                verify: false
            }
        }
    }
};

if (Object.keys(orderersObj).length > 0) {
    profile.orderers = orderersObj;
}

const jsonOut = JSON.stringify(profile, null, 4) + '\n';

if (env.DRY_RUN === 'true') {
    process.stdout.write(jsonOut);
    process.exit(0);
}

fs.mkdirSync(path.dirname(env.OUTPUT_PATH), { recursive: true });
if (env.BACKUP === 'true' && fs.existsSync(env.OUTPUT_PATH)) {
    fs.copyFileSync(env.OUTPUT_PATH, `${env.OUTPUT_PATH}.bak`);
}

const tmpPath = `${env.OUTPUT_PATH}.tmp.${process.pid}`;
fs.writeFileSync(tmpPath, jsonOut, 'utf8');
fs.renameSync(tmpPath, env.OUTPUT_PATH);

console.log(`Updated ${env.OUTPUT_PATH}`);
console.log(`  CA       : ${caKey} -> ${env.CA_URL} (cert: ${path.relative(env.NETWORK_ROOT, caCertPath)})`);
console.log(`  Peers    : ${peerNames.map((n) => `${n} (${peersObj[n].url})`).join(', ')}`);
if (Object.keys(orderersObj).length > 0) {
    console.log(`  Orderers : ${Object.entries(orderersObj).map(([k, v]) => `${k} [override=${v.grpcOptions['ssl-target-name-override']}]`).join(', ')}`);
}
NODE_SCRIPT
 