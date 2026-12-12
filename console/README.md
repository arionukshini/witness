# console

The web app for the three organisations: incidents, the chain of custody, evidence, hand-offs and the check against the blockchain. React, Vite, TypeScript and Tailwind.

```
cd console
npm ci
npm run dev
```

Open http://localhost:5173. The backend has to run. The port is fixed, because the backend only answers pages from there.

- **Acting as** stands in for a login. Each organisation signs with its own key on the backend. The choice is saved per browser.
- The list and the incident page ask the backend for news every 2 seconds.
- `VITE_API_URL` and `VITE_VERIFY_URL` in the root `.env` change the addresses.

| Folder | |
|---|---|
| `src/api/` | Types from [docs/CONTRACT.md](../docs/CONTRACT.md) and the calls |
| `src/pages/` | The two pages |
| `src/incident/` | The parts of the incident page |
| `src/components/`, `src/lib/` | Shared parts |

`npm run build` checks the types and writes `dist/`.
