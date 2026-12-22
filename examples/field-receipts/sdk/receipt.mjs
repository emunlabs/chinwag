// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
// Chinwag's onboarding adapter, restricted to fingerprint storage on a trusted operator host.
import { connect } from './client.mjs'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as wait } from 'node:timers/promises'

async function main() {
  const [namespace, repo, digest, expected] = process.argv.slice(2)
  if (![namespace, repo].every(s => typeof s === 'string' && /^[a-z0-9][a-z0-9.-]{1,62}$/.test(s))) throw Error()
  if (!/^[a-f0-9]{64}$/.test(digest)) throw Error()
  const { client, accountId } = connect()
  const branch = 'field-' + digest
  const path = 'receipt.sha256'
  const data = Buffer.from(digest + '\n')
  const verify = async ref => {
    if (!/^[a-f0-9]{40}$/.test(ref)) throw Error()
    const { bytes } = await client.getRawFile(namespace, repo, { path, ref, maxBytes: 128 })
    if (!data.equals(bytes)) throw Error('receipt mismatch')
    return ref
  }
  if (expected !== undefined) return verify(expected)

  const { remote } = await client.getRepo(namespace, repo)
  if (remote !== `https://${accountId}.artifacts.cloudflare.net/git/${namespace}/${repo}.git`) throw Error('unexpected remote')
  // A previous publisher could have stopped after the push but before readback.
  const { branches } = await client.listRefs(namespace, repo)
  const prior = branches.find(b => b.name === branch)
  if (prior) return verify(prior.hash)

  const cwd = mkdtempSync(join(tmpdir(), 'cw-receipt-'))
  try {
    const env = {
      PATH: '/usr/bin:/bin', HOME: cwd, GIT_TERMINAL_PROMPT: '0',
      GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null'
    }
    const git = (...args) => execFileSync('/usr/bin/git', args, {
      cwd, env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 18000, encoding: 'utf8'
    }).trim()
    git('init', '-q', '-b', 'main')
    writeFileSync(join(cwd, path), data, { flag: 'wx' })
    git('add', '--', path)
    git('-c', 'user.name=Chinwag', '-c', 'user.email=receipt@localhost.invalid',
        'commit', '-qm', 'Field receipt fingerprint')
    const ref = git('rev-parse', 'HEAD')
    const token = await client.createToken(namespace, { repo, scope: 'write', ttlSeconds: 90 })
    try {
      if (!token.plaintext || /[\r\n]/.test(token.plaintext)) throw Error()
      Object.assign(env, {
        GIT_CONFIG_COUNT: '2',
        GIT_CONFIG_KEY_0: 'http.extraHeader', GIT_CONFIG_VALUE_0: 'Authorization: Bearer ' + token.plaintext,
        GIT_CONFIG_KEY_1: 'http.followRedirects', GIT_CONFIG_VALUE_1: 'false'
      })
      git('push', '--quiet', remote, 'HEAD:refs/heads/' + branch)
    } finally {
      await client.revokeToken(namespace, repo, token.id)
    }
    for (let i = 0; i < 4; i++) {
      try {
        return await verify(ref)
      } catch (e) {
        if (i === 3) throw e
        await wait(500)
      }
    }
  } finally {
    rmSync(cwd, { recursive: true, force: true })
  }
}
main().then(console.log).catch(() => {
  // Keep headers, raw exceptions and remote details out of logs.
  console.error('Artifacts operation unconfirmed')
  process.exitCode = 1
})
