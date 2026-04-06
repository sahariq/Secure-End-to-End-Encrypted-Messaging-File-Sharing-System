# Secure End-to-End Encrypted Messaging and File Sharing System

Short description: A full-stack secure communication platform that uses signed ECDH key exchange and AES-GCM end-to-end encryption for private messaging and encrypted file sharing.

This repository contains a full-stack secure messaging prototype with:

- Authenticated end-to-end encrypted messaging
- Encrypted file sharing
- Replay attack defenses
- Audit logging and security testing scripts
- A React-based client and Express/MongoDB backend

The project is implemented as a practical security-focused system rather than only a UI demo. This README documents architecture, cryptographic flow, data model, APIs, setup, testing, known limitations, and deployment notes.

## Table of Contents

1. System Overview
2. Security Architecture
3. End-to-End Protocol Flow
4. Backend Design
5. Frontend Design
6. Data Model
7. API Reference
8. Setup and Run
9. Test and Validation
10. GitHub Pages
11. Known Limitations and Risks
12. Improvement Roadmap

## 1. System Overview

### 1.1 Goals

- Keep message plaintext off the server.
- Protect key exchange against man-in-the-middle attacks.
- Detect and reject replayed or stale messages.
- Support encrypted file transfer using the same session key model.

### 1.2 High-Level Stack

- Client: React + Vite + Web Crypto API + IndexedDB
- Server: Node.js + Express + Mongoose
- Database: MongoDB
- Auth: JWT (HS256)
- Password storage: bcrypt (12 salt rounds)

### 1.3 Repository Layout

```
.
|- client/                    # React frontend (Vite)
|  |- src/components/         # App shell, chat panel, sidebar, message list
|  |- src/crypto/             # Key generation, key exchange, encryption, signatures
|  |- src/pages/              # Login, register, chat, files pages
|  `- src/utils/api.js        # Authenticated axios client
|
|- server/                    # Express backend
|  |- config/db.js            # MongoDB connection
|  |- middleware/             # JWT auth middleware
|  |- models/                 # User, Message, File, ReplayLog, AuditLog, etc.
|  |- routes/                 # auth, keys, messages, files, logs APIs
|  |- scripts/                # MITM/replay demos + log inspection
|  `- utils/                  # JWT utils, logger, signature verification
|
|- docs/                      # GitHub Pages site
|- SETUP.md
|- TESTING_GUIDE.md
|- Project_Report.md
`- Stride.md
```

## 2. Security Architecture

### 2.1 Confidentiality

- Messages are encrypted client-side with AES-GCM 256.
- Files are encrypted client-side using AES-GCM and uploaded as encrypted blobs.
- Server stores ciphertext, IV, nonce, signature, and metadata only.

### 2.2 Key Agreement and Authentication

- Ephemeral ECDH keys are used to derive a shared secret.
- ECDSA signatures authenticate exchanged ephemeral public keys.
- Public identity keys are uploaded to server and used for signature verification.

### 2.3 Replay and Ordering Defenses

Server-side checks on message submit:

- Timestamp window check (expired/future messages are rejected).
- Nonce uniqueness check using ReplayLog (TTL index).
- Strictly increasing sequence number per sender->receiver direction.

### 2.4 Integrity and Authenticity

- Message payload is signed client-side.
- Server verifies signature against sender public key before storing.
- Client also verifies incoming signatures before decrypting.

### 2.5 Operational Security Controls

- Helmet, CORS policy, route-level JWT auth, and API rate limiting.
- Security events logged to AuditLog (including replay/signature failures).

## 3. End-to-End Protocol Flow

### 3.1 Identity Setup

1. User logs in.
2. Client loads or generates device keys in IndexedDB:
     - ECDH identity pair
     - ECDSA signing pair
3. User uploads identity public key to server.

### 3.2 Signed ECDH Session Establishment

1. Initiator creates ephemeral ECDH key pair and signs ephemeral public key bytes.
2. Initiator sends signed ephemeral public key via /api/keys/exchange/initiate.
3. Responder verifies signature, derives session key with HKDF, signs own ephemeral key, returns key confirmation.
4. Initiator verifies responder signature, derives same session key, verifies key confirmation.
5. Both store session key in IndexedDB under peerId.

### 3.3 Secure Message Send

1. Client obtains session key for recipient.
2. Client generates nonce + timestamp + next sequence number.
3. Client encrypts plaintext using AES-GCM.
4. Client signs canonical payload object.
5. Server verifies anti-replay conditions and signature, then stores ciphertext record.

### 3.4 Secure Message Receive

1. Client fetches ciphertext history from server.
2. Client verifies sender signature.
3. Client decrypts ciphertext using stored session key.
4. For file messages, metadata payload triggers encrypted file download/decrypt flow.

## 4. Backend Design

### 4.1 Core Responsibilities

- User registration/login and token issuance.
- Public key upload/retrieval and temporary key-exchange relay.
- Message storage with replay/signature enforcement.
- Encrypted file blob upload/download with authorization checks.
- Security event logging and audit querying support scripts.

### 4.2 Main Backend Routes

- /api/auth
    - register/login/users
- /api/keys
    - upload/retrieve/delete public identity keys
    - initiate/get/purge exchange data
- /api/messages
    - store ciphertext, retrieve conversation history, clear conversation
- /api/files
    - upload encrypted blob, download encrypted blob
- /api/logs
    - client-side security/error reporting

### 4.3 Security Middleware and Utilities

- JWT verification middleware attaches req.user.userId.
- cryptoUtils verifies ECDSA signatures from JWK keys.
- logger writes security events to console and MongoDB.

## 5. Frontend Design

### 5.1 Core Screens

- Register page
- Login page
- Chat page (primary production flow)
- Files page (legacy/skeleton route, see limitations)

### 5.2 Crypto Modules

- keyManager.js: generate/load/save identity keys
- keyExchange.js: signed ECDH exchange + HKDF derivation
- encryption.js: AES-GCM message/file encryption and decryption
- signing.js: ECDSA sign/verify helpers
- sessionStore.js: session key and sequence storage in IndexedDB
- secureMessaging.js: high-level send/receive secure pipeline

### 5.3 Storage Strategy

- localStorage: JWT token + basic user metadata
- IndexedDB: CryptoKey objects and per-peer session state

## 6. Data Model

### 6.1 User

- username (unique)
- passwordHash (bcrypt)
- timestamps

### 6.2 PublicKey

- userId (unique)
- publicKeyJwk (stringified JWK)
- createdAt/updatedAt

### 6.3 Message

- senderId, receiverId
- ciphertext, iv
- nonce (unique)
- sequenceNumber
- signature
- timestamp

### 6.4 ConversationState

- senderId + receiverId unique pair
- lastSequenceNumber

### 6.5 ReplayLog

- nonce (unique)
- senderId
- createdAt with TTL expiry (5 minutes)

### 6.6 File

- senderId, receiverId
- filename, filesize
- storagePath
- timestamp

### 6.7 AuditLog

- eventType, status, severity
- userId/username snapshot
- details, ipAddress, timestamp

## 7. API Reference

All protected routes require:

Authorization: Bearer <token>

### 7.1 Authentication

- POST /api/auth/register
    - body: { username, password }
- POST /api/auth/login
    - body: { username, password }
- GET /api/auth/users
    - returns other users

### 7.2 Key Management and Exchange

- POST /api/keys/upload
    - body: { userId, publicKeyJwk }
- GET /api/keys/:userId
- DELETE /api/keys/:userId
- POST /api/keys/exchange/initiate
    - body: { targetUserId, ephemeralPublicKeyJwk, signature, keyConfirmation? }
- GET /api/keys/exchange/:fromUserId
- DELETE /api/keys/exchange/purge

### 7.3 Messaging

- POST /api/messages
    - body: { receiverId, ciphertext, iv, nonce, timestamp, sequenceNumber, signature }
- GET /api/messages/:conversationId
    - conversationId format: userId1_userId2
- DELETE /api/messages/:conversationId

### 7.4 Files

- POST /api/files/upload
    - multipart/form-data:
        - file: encrypted blob
        - receiverId
- GET /api/files/:id

### 7.5 Logs

- POST /api/logs/client
    - body: { eventType, details, severity }
    - allowed eventType values include DECRYPTION_FAILURE and CLIENT_ERROR

## 8. Setup and Run

### 8.1 Prerequisites

- Node.js 18+
- MongoDB (local or Atlas)

### 8.2 Backend

```bash
cd server
npm install
```

Create server/.env:

```env
MONGODB_URI=mongodb://localhost:27017/secure-messaging
PORT=5000
NODE_ENV=development
JWT_SECRET=change-this-to-a-long-random-value
CLIENT_URL=http://localhost:5173
```

Run backend:

```bash
npm run dev
```

### 8.3 Frontend

```bash
cd client
npm install
npm run dev
```

Open:

- http://localhost:5173

## 9. Test and Validation

### 9.1 Manual End-to-End Test

1. Start backend and frontend.
2. Register two users.
3. Login both users in separate browser contexts.
4. Upload identity keys for both users.
5. Execute key exchange.
6. Send encrypted messages.
7. Send encrypted file and verify decrypt/download.

### 9.2 Security Script Tests

From server directory:

```bash
node scripts/mitm_attack.js
node scripts/replay_attack.js
node scripts/check_logs.js
```

### 9.3 Additional Documents

- Project report: Project_Report.md
- Setup quick guide: SETUP.md
- Testing guide: TESTING_GUIDE.md
- Threat model notes: Stride.md

## 10. GitHub Pages

A dedicated static project site is provided in docs/.

### 10.1 Publish Steps

1. Push repository to GitHub.
2. Open Settings -> Pages.
3. Source: Deploy from a branch.
4. Branch: main (or master), folder: /docs.
5. Save and wait for deployment.

### 10.2 Local Preview of Pages Site

Open docs/index.html directly in browser, or serve from root:

```bash
# Example using Python
python -m http.server 8080
```

Then visit:

- http://localhost:8080/docs/

## 11. Known Limitations and Risks

1. Key exchange relay storage is in-memory (Map), so restart clears pending exchanges.
2. Message polling is interval-based; no WebSocket real-time channel.
3. JWT is stored in localStorage (XSS risk tradeoff for prototype simplicity).
4. The Files page route uses a legacy endpoint (/files/metadata) not implemented on current backend.
5. Uploaded encrypted blobs are stored on local disk without object storage abstraction.
6. No automated unit/integration test suite is included yet.

## 12. Improvement Roadmap

1. Replace in-memory key exchange relay with persistent, expiring MongoDB documents.
2. Add WebSocket layer for live message updates and delivery receipts.
3. Move auth tokens to secure cookie strategy with CSRF protections.
4. Add key rotation and revocation flows with explicit trust model UI.
5. Integrate object storage for encrypted files (S3-compatible backend).
6. Add full automated testing (crypto contract tests, API tests, UI tests).

