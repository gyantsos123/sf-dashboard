# SF Dashboard

A lightweight Salesforce CRM dashboard powered by the Model Context Protocol (MCP). Query your Salesforce data directly using SOQL or natural language.

## Features

- **MCP Integration** — Direct connection to Salesforce via Model Context Protocol
- **SOQL Query Interface** — Run queries against your Salesforce org
- **CLI Token Injection** — Seamlessly uses your `sf` CLI authentication
- **Real-Time Results** — Instant query execution and display
- **Minimal Dependencies** — Express + MCP SDK only

## Architecture

```
┌─────────────────┐      ┌─────────────────┐      ┌─────────────────┐
│   Browser UI    │ ───▶ │  Express API    │ ───▶ │   Salesforce    │
│   (index.html)  │      │  (Node.js)      │      │   MCP Gateway   │
└─────────────────┘      └─────────────────┘      └─────────────────┘
                                │
                                ▼
                         ┌─────────────────┐
                         │   SF CLI Auth   │
                         │   (token inject)│
                         └─────────────────┘
```

### Authentication

This app uses **SF CLI token injection** — it reads your existing CLI session token and passes it to the MCP gateway. This means:

1. You must be authenticated via `sf org login` first
2. The app inherits your CLI user's permissions
3. No separate OAuth configuration needed

> **Observability Note:** Because MCP uses External Client App (ECA) authentication internally, real-time event monitoring has limited visibility. `LoginEvent` fires, but `ApiEvent` does not fire for MCP-routed queries.

## Prerequisites

- **Node.js** 18+
- **Salesforce CLI** (`sf`) installed and authenticated
- **Salesforce Org** with API access

## Quick Start

### 1. Clone and Install

```bash
git clone https://github.com/gyantsos123/sf-dashboard.git
cd sf-dashboard
npm install
```

### 2. Authenticate with Salesforce CLI

```bash
sf org login web -a my-org
```

### 3. Configure Environment

```bash
cp .env.example .env
```

Edit `.env`:

```env
# Salesforce MCP Server URL
MCP_SERVER_URL=https://api.salesforce.com/platform/mcp/v1/custom/TestMCP

# Salesforce org alias (must match your sf CLI auth)
SF_ORG_ALIAS=my-org

# Server port
PORT=3333
```

### 4. Run the Application

```bash
npm run dev
```

Open **http://localhost:3333** in your browser.

## Usage

### Running SOQL Queries

Enter any valid SOQL query in the query box:

```sql
SELECT Id, Name, Amount, StageName FROM Opportunity WHERE IsClosed = false LIMIT 10
```

### Token Injection

The `inject-token.sh` script extracts your CLI token:

```bash
./inject-token.sh my-org
```

This is called automatically by the server when needed.

## Project Structure

```
sf-dashboard/
├── server.js          # Express backend with MCP client
├── public/
│   └── index.html     # Dashboard UI
├── inject-token.sh    # CLI token extraction script
├── .env.example       # Environment template
└── package.json
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Dashboard UI |
| `/api/query` | POST | Execute SOQL query via MCP |
| `/api/token` | GET | Get current auth status |

## Security Notes

- **Never commit `.env`** — Contains org references
- **Never commit `certs/`** — May contain certificates
- **Token is session-scoped** — Expires with your CLI session
- **Inherits CLI permissions** — Same access as your authenticated user

## Troubleshooting

### "Not authenticated" Error

1. Verify CLI auth: `sf org display -o my-org`
2. Re-authenticate if needed: `sf org login web -a my-org`
3. Check `SF_ORG_ALIAS` matches your authenticated org

### MCP Connection Issues

- Verify the MCP URL is correct for your org
- Check that your user has API access
- Ensure the MCP server is enabled in your org

## License

MIT

---

Built with Salesforce MCP and Express.
