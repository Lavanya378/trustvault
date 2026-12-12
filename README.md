# TrustVault — runnable full-stack starter

A local development implementation of the TrustVault document-sharing brief.

## Requirements
- Node.js 22.13 or newer (uses built-in SQLite, no C++ build tools needed)
- npm

## Run in VS Code
1. Extract this ZIP.
2. Open the `trustvault` folder in VS Code.
3. Open Terminal → New Terminal.
4. Run `npm install`.
5. Run `npm run install:all`.
6. Run `npm run dev`.
7. Open http://localhost:5173

The API runs at http://localhost:4000.

## Demo accounts
The server creates these accounts on first start:
- Admin: `admin@trustvault.local` / `Admin123!`
- Alice: `alice@trustvault.local` / `Alice123!`
- Bob: `bob@trustvault.local` / `Bob123!`

Use Alice to upload and share a document with Bob. Sign in as Bob in another browser/incognito window to test the shared view.

## What is included
- Signup and login using server-side sessions and bcrypt password hashes
- Private-by-default file uploads
- Owner-only share, revoke, and delete endpoints
- View and download permissions enforced on every server request
- No public file URLs; files are stored outside the client directory
- Shared-with-me and owned-document lists
- Audit events for login, upload, share, revoke, view, download and denied access
- Hash-chained audit records and SQLite triggers blocking update/delete through normal SQL operations
- Admin audit view

## Important security notes
This is a development starter, not a production security certification. Before deployment:
- Use HTTPS and secure cookies behind a correctly configured reverse proxy.
- Set a long random `SESSION_SECRET`.
- Use managed secrets, rate limiting, CSRF protection, strict CORS, antivirus/file scanning, file-size/type policy, backups and monitoring.
- For strong tamper evidence against a database administrator, periodically anchor audit-chain hashes in an independently controlled immutable store (WORM/object-lock or external signed log). A hash chain stored only in the same database is tamper-evident, not impossible for a privileged operator to rewrite.
- A browser cannot prevent a recipient from copying or photographing content they are authorized to view. Revocation blocks future server access; it cannot retract content already downloaded, captured, or cached by a recipient.
- PDF inline viewing is supported. Other file types can be downloaded only if the permission allows it.
