# Management API used by the UI

The contract is the server's `docs/API.md` and `docs/api.schema.json` (branch `mgmt-api`).
`src/lib/api.ts` and `src/lib/types.ts` follow it exactly, and the in-browser mock (`src/lib/mock`)
answers in the same wire shapes, error envelope (`{"error": {"code", "message"}}`) and status codes.
This file used to hold the UI's draft contract, which is superseded.
