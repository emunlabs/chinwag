// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
import { createArtifactsClient } from '@cloudflare/artifacts'
import { createCloudflareTransport } from '@cloudflare/artifacts/server'
import { execFileSync } from 'node:child_process'

function auth(...args) {
  return JSON.parse(execFileSync('wrangler', [...args, '--json'], {
    timeout: 20000, stdio: ['ignore', 'pipe', 'ignore'],
    env: { ...process.env, WRANGLER_SEND_METRICS: 'false' }
  }))
}

export function connect() {
  const { accounts } = auth('whoami')
  if (accounts.length !== 1) throw Error('Select a single account')
  const accountId = accounts[0].id
  if (!/^[a-f0-9]{32}$/.test(accountId)) throw Error()
  const transport = createCloudflareTransport({ accountId, apiToken: auth('auth', 'token').token })
  return { client: createArtifactsClient({ transport }), accountId }
}
