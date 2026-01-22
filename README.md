# Ciliegio Backend

Express + MongoDB (Mongoose) API for content management and admin authentication (JWT + optional TOTP 2FA).

## Requirements
- Node.js 20+ recommended
- MongoDB (Atlas or local)

## Setup
```bash
npm install
```

Create `.env` from `.env.example` and fill values.

## Run (local)
```bash
npm start
```

## Health
- `GET /health`

## Notes
- Do NOT commit `.env` (secrets).
