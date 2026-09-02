# Canter CLI

The public, provider-neutral CLI for [Canter](https://canter.dev). It connects a
durable agent installation, persists its rotating credentials explicitly, and
reconstructs workspace state in a fresh conversation.

```sh
go install github.com/canter0/canter-cli/cmd/canter@latest

canter discover
canter connect --env-file .canter/agent.env --name 'Codex on my Mac'
canter bootstrap --env-file .canter/agent.env
canter mcp --env-file .canter/agent.env
canter refresh --env-file .canter/agent.env
```

Credential files are written atomically with mode `0600`. Refresh holds a local
lock across read, server rotation, and persistence so concurrent conversations
sharing one explicit file do not replay a rotated token.

The CLI cannot authorize its own Changes and contains no HostVDS, R2, raw VM,
or provider credential interface. Agents use the MCP capabilities discovered at
`/.well-known/canter` for System inspection, typed Change drafting, standing
policy evaluation, and focused human approval requests.
